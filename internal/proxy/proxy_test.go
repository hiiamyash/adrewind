package proxy

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/hiiamyash/adrewind/internal/directory"
	"github.com/hiiamyash/adrewind/internal/journal"
	"github.com/hiiamyash/adrewind/internal/ldapwire"
	"github.com/hiiamyash/adrewind/internal/mockdc"
	"github.com/hiiamyash/adrewind/internal/rollback"
)

const rbcd = "msDS-AllowedToActOnBehalfOfOtherIdentity"

// harness wires a mock DC, a journal and a proxy, and returns a connected
// LDAP client pointing at the proxy.
type harness struct {
	dir  *directory.Fake
	srv  *mockdc.Server
	j    *journal.Journal
	prox *Proxy
}

func newHarness(t *testing.T, allow func(*ldapwire.Write) (bool, string)) *harness {
	t.Helper()
	dir := directory.NewFake()
	dir.Put("CN=ws01,DC=lab", directory.Values{
		"objectClass": [][]byte{[]byte("computer")}, "cn": [][]byte{[]byte("ws01")},
		"description": [][]byte{[]byte("original")},
	})
	srv, err := mockdc.Start(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })

	j, err := journal.Open(filepath.Join(t.TempDir(), "j.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	capture, err := directory.Connect(directory.Config{URL: srv.URL()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { capture.Close() })

	p := &Proxy{
		Listen: "127.0.0.1:0", Target: srv.URL(), Journal: j,
		Capture: capture, Client: "test", AllowWrite: allow, Logf: func(string, ...any) {},
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	go p.Serve() //nolint:errcheck
	t.Cleanup(func() { p.Close() })
	waitListen(t, p.Addr())
	return &harness{dir: dir, srv: srv, j: j, prox: p}
}

func (h *harness) client(t *testing.T) *ldap.Conn {
	t.Helper()
	c, err := ldap.DialURL("ldap://" + h.prox.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UnauthenticatedBind(""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func waitListen(t *testing.T, addr string) {
	t.Helper()
	for i := 0; i < 150; i++ {
		if c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("proxy never came up at %s", addr)
}

func (h *harness) only(t *testing.T) journal.Change {
	t.Helper()
	// The result record is written from the response goroutine, so allow a
	// moment for it to land after the client call returns.
	for i := 0; i < 100; i++ {
		changes, err := h.j.Changes()
		if err != nil {
			t.Fatal(err)
		}
		if len(changes) == 1 && changes[0].Status != journal.StatusPending {
			return changes[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	changes, _ := h.j.Changes()
	if len(changes) != 1 {
		t.Fatalf("got %d changes, want 1", len(changes))
	}
	return changes[0]
}

func TestProxyCapturesAndRollsBackModify(t *testing.T) {
	h := newHarness(t, nil)
	c := h.client(t)

	mod := ldap.NewModifyRequest("CN=ws01,DC=lab", nil)
	mod.Replace(rbcd, []string{"SDVALUE"})
	if err := c.Modify(mod); err != nil {
		t.Fatalf("modify through proxy: %v", err)
	}

	ch := h.only(t)
	if ch.Status != journal.StatusApplied {
		t.Fatalf("status = %s, want applied", ch.Status)
	}
	if ch.Before == nil || !ch.Before.Captured {
		t.Fatalf("before-image not captured")
	}
	if ch.Technique == "" || ch.Attack != "T1098" {
		t.Errorf("classification wrong: %q / %q", ch.Technique, ch.Attack)
	}
	// Attack really landed on the DC.
	if v, _, _ := h.dir.Read("CN=ws01,DC=lab", []string{rbcd}); len(v.Get(rbcd)) != 1 {
		t.Fatalf("attack did not reach DC")
	}

	// Roll back through a fresh connection to the DC.
	undo, _ := directory.Connect(directory.Config{URL: h.srv.URL()})
	defer undo.Close()
	results, err := rollback.Undo(undo, h.j, rollback.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Outcome != rollback.OutcomeReverted {
		t.Fatalf("rollback = %+v", results)
	}
	if v, _, _ := h.dir.Read("CN=ws01,DC=lab", []string{rbcd}); len(v.Get(rbcd)) != 0 {
		t.Errorf("attribute still present after rollback")
	}
}

func TestProxyRecordsRejectedWrite(t *testing.T) {
	h := newHarness(t, nil)
	c := h.client(t)
	// Modify a non-existent object: the DC rejects it.
	mod := ldap.NewModifyRequest("CN=missing,DC=lab", nil)
	mod.Replace("description", []string{"x"})
	if err := c.Modify(mod); err == nil {
		t.Fatalf("expected the DC to reject the modify")
	}
	ch := h.only(t)
	if ch.Status != journal.StatusRejected {
		t.Errorf("status = %s, want rejected", ch.Status)
	}
	if ch.ResultCode != directory.CodeNoSuchObject {
		t.Errorf("result code = %d, want %d", ch.ResultCode, directory.CodeNoSuchObject)
	}
}

func TestProxyAllowWriteRefuses(t *testing.T) {
	refused := false
	h := newHarness(t, func(w *ldapwire.Write) (bool, string) {
		refused = true
		return false, "CN=ws01 is out of scope"
	})
	c := h.client(t)
	mod := ldap.NewModifyRequest("CN=ws01,DC=lab", nil)
	mod.Replace("description", []string{"evil"})
	err := c.Modify(mod)
	if err == nil {
		t.Fatalf("refused write should return an error to the client")
	}
	if !refused {
		t.Errorf("AllowWrite was not consulted")
	}
	// The DC must be untouched and nothing recorded as a change.
	if v, _, _ := h.dir.Read("CN=ws01,DC=lab", []string{"description"}); string(v.Get("description")[0]) != "original" {
		t.Errorf("refused write still reached the DC: %q", v.Get("description"))
	}
	changes, _ := h.j.Changes()
	if len(changes) != 0 {
		t.Errorf("refused write should not be journaled, got %d", len(changes))
	}
}

func TestProxyAddAndDelete(t *testing.T) {
	h := newHarness(t, nil)
	c := h.client(t)

	add := ldap.NewAddRequest("CN=evil,DC=lab", nil)
	add.Attribute("objectClass", []string{"computer"})
	add.Attribute("sAMAccountName", []string{"evil$"})
	if err := c.Add(add); err != nil {
		t.Fatalf("add through proxy: %v", err)
	}
	if _, ok, _ := h.dir.Read("CN=evil,DC=lab", nil); !ok {
		t.Fatalf("add did not reach DC")
	}

	undo, _ := directory.Connect(directory.Config{URL: h.srv.URL()})
	defer undo.Close()
	results, err := rollback.Undo(undo, h.j, rollback.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Outcome != rollback.OutcomeReverted {
		t.Fatalf("rollback of add = %+v", results)
	}
	if _, ok, _ := h.dir.Read("CN=evil,DC=lab", nil); ok {
		t.Errorf("created object not deleted by rollback")
	}
}

func TestProxyForwardsNonWriteUnchanged(t *testing.T) {
	h := newHarness(t, nil)
	c := h.client(t)
	// A search must work through the proxy and not be journaled.
	req := ldap.NewSearchRequest("CN=ws01,DC=lab", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"description"}, nil)
	res, err := c.Search(req)
	if err != nil {
		t.Fatalf("search through proxy: %v", err)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("got %d entries", len(res.Entries))
	}
	changes, _ := h.j.Changes()
	if len(changes) != 0 {
		t.Errorf("a search was journaled as a change")
	}
}
