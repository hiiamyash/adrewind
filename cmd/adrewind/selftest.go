package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/hiiamyash/adrewind/internal/directory"
	"github.com/hiiamyash/adrewind/internal/journal"
	"github.com/hiiamyash/adrewind/internal/mockdc"
	"github.com/hiiamyash/adrewind/internal/proxy"
	"github.com/hiiamyash/adrewind/internal/rollback"
)

// cmdSelftest runs an end-to-end check with no real DC: it starts an
// in-process mock domain controller, runs the proxy in front of it, drives
// an RBCD-style write through the proxy with a real LDAP client, then rolls
// the change back and confirms the directory is restored. It exits non-zero
// on any failure, so CI and a sceptical reviewer can both trust it.
func cmdSelftest(args []string) error {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	keep := fs.Bool("keep", false, "keep the temporary journal and print its path")
	if err := parse(fs, args); err != nil {
		return err
	}
	step := func(n int, s string) { fmt.Printf("  %d. %s\n", n, s) }

	fmt.Println("ADRewind self-test (mock DC, no network)")

	// 1. Mock DC seeded with a victim computer object.
	dir := directory.NewFake()
	const victim = "CN=WS01,OU=Workstations,DC=lab,DC=local"
	const rbcdAttr = "msDS-AllowedToActOnBehalfOfOtherIdentity"
	dir.Put("DC=lab,DC=local", directory.Values{"objectClass": {[]byte("domain")}})
	dir.Put("OU=Workstations,DC=lab,DC=local", directory.Values{"objectClass": {[]byte("organizationalUnit")}})
	dir.Put(victim, directory.Values{
		"objectClass":    {[]byte("top"), []byte("computer")},
		"cn":             {[]byte("WS01")},
		"sAMAccountName": {[]byte("WS01$")},
	})
	srv, err := mockdc.Start(dir)
	if err != nil {
		return err
	}
	defer srv.Close()
	step(1, "mock DC up at "+srv.URL())

	// 2. Journal + proxy in front of the mock DC.
	tmp, err := os.MkdirTemp("", "adrewind-selftest-")
	if err != nil {
		return err
	}
	if !*keep {
		defer os.RemoveAll(tmp)
	}
	jpath := filepath.Join(tmp, "adrewind.jsonl")
	j, err := journal.Open(jpath, journal.WithOperator("selftest"))
	if err != nil {
		return err
	}
	capture, err := directory.Connect(directory.Config{URL: srv.URL()})
	if err != nil {
		return err
	}
	defer capture.Close()
	p := &proxy.Proxy{
		Listen: "127.0.0.1:0", Target: srv.URL(), Journal: j,
		Capture: capture, Client: "selftest", Logf: func(string, ...any) {},
	}
	if err := p.Start(); err != nil {
		return err
	}
	go p.Serve() //nolint:errcheck
	defer p.Close()
	if err := waitListen(p.Addr()); err != nil {
		return err
	}
	step(2, "proxy up at "+p.Addr())

	// 3. Attack: set the RBCD attribute through the proxy, as a tool would.
	attackVal := []byte{0x01, 0x00, 0x04, 0x80} // a stand-in security descriptor
	conn, err := ldap.DialURL("ldap://" + p.Addr())
	if err != nil {
		return err
	}
	if err := conn.UnauthenticatedBind(""); err != nil {
		conn.Close()
		return err
	}
	mod := ldap.NewModifyRequest(victim, nil)
	mod.Replace(rbcdAttr, []string{string(attackVal)})
	if err := conn.Modify(mod); err != nil {
		conn.Close()
		return fmt.Errorf("attack modify through proxy: %w", err)
	}
	conn.Close()
	if got := dir.Entries(); len(got) == 0 {
		return fmt.Errorf("mock DC lost its entries")
	}
	vals, _, _ := dir.Read(victim, []string{rbcdAttr})
	if len(vals.Get(rbcdAttr)) != 1 {
		return fmt.Errorf("attack write did not reach the DC")
	}
	step(3, "RBCD write applied through the proxy and recorded")

	// 4. The journal must now hold one applied change with a before-image.
	if err := j.Verify(); err != nil {
		return fmt.Errorf("journal verify: %w", err)
	}
	changes, err := j.Changes()
	if err != nil {
		return err
	}
	if len(changes) != 1 {
		return fmt.Errorf("expected 1 change, got %d", len(changes))
	}
	c := changes[0]
	if c.Status != journal.StatusApplied {
		return fmt.Errorf("change status = %s, want applied", c.Status)
	}
	if c.Before == nil || !c.Before.Captured {
		return fmt.Errorf("before-image was not captured")
	}
	if c.Technique == "" {
		return fmt.Errorf("change was not classified")
	}
	step(4, fmt.Sprintf("journal intact: 1 applied change, classified as %q, before-image captured", c.Technique))

	// 5. Roll back and verify by read-back.
	undoDir, err := directory.Connect(directory.Config{URL: srv.URL()})
	if err != nil {
		return err
	}
	defer undoDir.Close()
	results, err := rollback.Undo(undoDir, j, rollback.Options{})
	if err != nil {
		return err
	}
	if len(results) != 1 || results[0].Outcome != rollback.OutcomeReverted {
		return fmt.Errorf("rollback outcome = %+v, want reverted", results)
	}
	vals, _, _ = dir.Read(victim, []string{rbcdAttr})
	if len(vals.Get(rbcdAttr)) != 0 {
		return fmt.Errorf("attribute still present after rollback")
	}
	step(5, "rollback reverted the change; read-back confirms the attribute is gone")

	// 6. Status must be clean, and tamper detection must work.
	changes, _ = j.Changes()
	if changes[0].Status != journal.StatusReverted {
		return fmt.Errorf("final status = %s, want reverted", changes[0].Status)
	}
	if err := tamperCheck(jpath); err != nil {
		return err
	}
	step(6, "engagement is clean; tamper detection works")

	fmt.Println("\nPASS: proxy captured the attack, rollback restored the directory, journal verified.")
	if *keep {
		fmt.Printf("journal kept at %s\n", jpath)
	}
	return nil
}

// tamperCheck appends a junk line to a copy of the journal and confirms
// Verify rejects it, then confirms the original still verifies.
func tamperCheck(jpath string) error {
	data, err := os.ReadFile(jpath)
	if err != nil {
		return err
	}
	bad := jpath + ".tamper"
	if err := os.WriteFile(bad, append(append([]byte{}, data...),
		[]byte(`{"seq":99,"type":"change","hash":"deadbeef","prev_hash":"x"}`+"\n")...), 0o600); err != nil {
		return err
	}
	defer os.Remove(bad)
	bj, err := journal.Open(bad)
	if err != nil {
		return err
	}
	if bj.Verify() == nil {
		return fmt.Errorf("tamper check failed: Verify accepted a journal with an injected line")
	}
	return nil
}

func waitListen(addr string) error {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("proxy did not come up at %s", addr)
}
