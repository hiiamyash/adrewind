// Package proxy is ADRewind's LDAP proxy. It sits between an attack tool and
// a domain controller, forwarding the exact bytes of every request and
// response. When it recognises a write (Modify, Add, Delete, ModifyDN) it
// reads the object's current state through its own connection, records that
// before-image in the journal, and only then lets the write through. The
// journal is what the rollback command later replays.
//
// Inspection needs plaintext LDAP. If a connection turns into TLS (StartTLS)
// or a SASL signing/sealing layer, the proxy can no longer read the traffic;
// it stops inspecting that connection and tunnels the rest untouched, so the
// tool keeps working while the operator is warned that changes on it are not
// being captured.
package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hiiamyash/adrewind/internal/classify"
	"github.com/hiiamyash/adrewind/internal/directory"
	"github.com/hiiamyash/adrewind/internal/journal"
	"github.com/hiiamyash/adrewind/internal/ldapwire"
	"github.com/hiiamyash/adrewind/internal/rollback"
)

// Proxy forwards LDAP between a listener and a target domain controller.
type Proxy struct {
	// Listen is the local address to accept tools on, e.g. 127.0.0.1:389.
	Listen string
	// Target is the DC's data-path address: host, host:port, or an
	// ldap[s]:// URL. Inspection works only over plaintext LDAP.
	Target string
	// Journal records every intercepted write. Required.
	Journal *journal.Journal
	// Capture reads before-images. When nil, writes are logged without a
	// before-image and cannot be rolled back; the proxy warns at start.
	Capture directory.Directory
	// Client names the operator or tool, stamped on each change.
	Client string
	// AllowWrite, when set, is asked before every write is forwarded.
	// Returning false refuses the write: the proxy answers the tool with an
	// error and does not touch the directory. Used to enforce scope.
	AllowWrite func(w *ldapwire.Write) (ok bool, reason string)
	// Logf logs operational messages. Defaults to no-op.
	Logf func(format string, args ...any)

	ln       net.Listener
	wg       sync.WaitGroup
	closed   atomic.Bool
	captured sync.Once
}

func (p *Proxy) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// targetAddr returns the host:port to dial and whether it is LDAPS.
func targetAddr(target string) (addr string, ldaps bool, err error) {
	if strings.Contains(target, "://") {
		u, perr := url.Parse(target)
		if perr != nil {
			return "", false, perr
		}
		host := u.Host
		ldaps = u.Scheme == "ldaps"
		if u.Port() == "" {
			if ldaps {
				host += ":636"
			} else {
				host += ":389"
			}
		}
		return host, ldaps, nil
	}
	if !strings.Contains(target, ":") {
		return target + ":389", false, nil
	}
	return target, false, nil
}

// Start begins listening. Call Serve to accept connections.
func (p *Proxy) Start() error {
	if p.Journal == nil {
		return errors.New("proxy: a journal is required")
	}
	addr, ldaps, err := targetAddr(p.Target)
	if err != nil {
		return fmt.Errorf("proxy: bad target %q: %w", p.Target, err)
	}
	p.Target = addr
	if ldaps {
		p.logf("WARNING: target is LDAPS; the proxy will tunnel it but cannot inspect or capture changes")
	}
	if p.Capture == nil {
		p.logf("WARNING: no capture connection; writes will be logged without a before-image and cannot be rolled back")
	}
	ln, err := net.Listen("tcp", p.Listen)
	if err != nil {
		return fmt.Errorf("proxy: listen %s: %w", p.Listen, err)
	}
	p.ln = ln
	p.Listen = ln.Addr().String()
	return nil
}

// Addr is the listener's address.
func (p *Proxy) Addr() string { return p.Listen }

// Serve accepts connections until Close. It returns nil after a clean Close.
func (p *Proxy) Serve() error {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			if p.closed.Load() {
				return nil
			}
			return err
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.handle(c)
		}()
	}
}

// Close stops accepting and waits for open connections to drain.
func (p *Proxy) Close() error {
	p.closed.Store(true)
	var err error
	if p.ln != nil {
		err = p.ln.Close()
	}
	p.wg.Wait()
	return err
}

func (p *Proxy) handle(client net.Conn) {
	defer client.Close()
	target, err := net.DialTimeout("tcp", p.Target, 15*time.Second)
	if err != nil {
		p.logf("dial target %s: %v", p.Target, err)
		return
	}
	defer target.Close()

	st := &session{
		p:      p,
		client: client,
		target: target,
		cr:     bufio.NewReaderSize(client, 64*1024),
		tr:     bufio.NewReaderSize(target, 64*1024),
		pend:   map[int64]pending{},
		peer:   client.RemoteAddr().String(),
	}
	// Close both when either direction ends, so the other unblocks.
	closeBoth := func() {
		client.Close()
		target.Close()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); defer closeBoth(); st.pumpRequests() }()
	go func() { defer wg.Done(); defer closeBoth(); st.pumpResponses() }()
	wg.Wait()
}

type pending struct {
	changeID string
	op       string
	dn       string
}

type session struct {
	p              *proxyRef
	client, target net.Conn
	cr, tr         *bufio.Reader
	tunnel         atomic.Bool
	peer           string

	mu   sync.Mutex
	pend map[int64]pending
}

// proxyRef is just *Proxy; named so session's field reads clearly.
type proxyRef = Proxy

func (s *session) setPending(id int64, pw pending) {
	s.mu.Lock()
	s.pend[id] = pw
	s.mu.Unlock()
}

func (s *session) takePending(id int64) (pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pw, ok := s.pend[id]
	if ok {
		delete(s.pend, id)
	}
	return pw, ok
}

// pumpRequests copies client->target, inspecting writes until inspection
// is no longer possible, then tunnels the rest.
func (s *session) pumpRequests() {
	for {
		raw, err := ldapwire.ReadMessage(s.cr)
		if err != nil {
			if errors.Is(err, ldapwire.ErrNotLDAP) {
				s.startTunnel("client sent non-LDAP data")
			}
			break
		}
		if m, perr := ldapwire.Parse(raw); perr == nil {
			if forwarded, stop := s.inspectRequest(m, raw); stop {
				return // write refused; response already sent, keep connection
			} else if !forwarded {
				continue // consumed (e.g. refused), nothing to forward
			}
		}
		if _, err := s.target.Write(raw); err != nil {
			break
		}
	}
	// Tunnel whatever is left (buffered bytes included).
	io.Copy(s.target, s.cr) //nolint:errcheck
}

func (s *session) pumpResponses() {
	for {
		raw, err := ldapwire.ReadMessage(s.tr)
		if err != nil {
			if errors.Is(err, ldapwire.ErrNotLDAP) {
				s.startTunnel("target sent non-LDAP data")
			}
			break
		}
		if m, perr := ldapwire.Parse(raw); perr == nil {
			s.inspectResponse(m)
		}
		if _, err := s.client.Write(raw); err != nil {
			break
		}
	}
	io.Copy(s.client, s.tr) //nolint:errcheck
}

func (s *session) startTunnel(why string) {
	if s.tunnel.Swap(true) {
		return
	}
	s.p.logf("[%s] inspection stopped (%s); tunnelling the rest of this connection uncaptured", s.peer, why)
}

// inspectRequest handles one parsed client message. It returns forward=true
// when the caller should forward raw to the target. stop=true means the
// request was answered by the proxy and the connection should keep reading.
func (s *session) inspectRequest(m *ldapwire.Message, raw []byte) (forward bool, stop bool) {
	if m.Tag == ldapwire.AppExtendedRequest && ldapwire.ExtendedName(m) == ldapwire.OIDStartTLS {
		s.p.logf("[%s] StartTLS requested; inspection will stop once TLS begins", s.peer)
		return true, false
	}
	if !ldapwire.IsWrite(m.Tag) {
		return true, false
	}
	w, err := ldapwire.ParseWrite(m)
	if err != nil {
		s.p.logf("[%s] could not parse write (forwarding uninspected): %v", s.peer, err)
		return true, false
	}

	if s.p.AllowWrite != nil {
		if ok, reason := s.p.AllowWrite(w); !ok {
			s.p.logf("[%s] REFUSED %s %s: %s", s.peer, w.Op, w.DN, reason)
			resp := ldapwire.EncodeResult(m.ID, ldapwire.ResponseTag(m.Tag),
				directory.CodeUnwillingToPerform, "ADRewind: out of scope: "+reason)
			s.client.Write(resp) //nolint:errcheck
			return false, true
		}
	}

	rec := s.recordChange(w)
	s.setPending(m.ID, pending{changeID: rec.ChangeID, op: w.Op, dn: w.DN})
	return true, false
}

// recordChange captures the before-image and appends the TypeChange record.
func (s *session) recordChange(w *ldapwire.Write) journal.Record {
	rec := journal.Record{
		Type:     journal.TypeChange,
		ChangeID: journal.NewChangeID(),
		Op:       w.Op,
		DN:       w.DN,
		Client:   s.p.Client,
		NewRDN:   w.NewRDN, DeleteOldRDN: w.DeleteOldRDN, NewSuperior: w.NewSuperior,
	}
	for _, md := range w.Mods {
		rec.Changes = append(rec.Changes, journal.Modification{
			Op: md.Op, Attr: md.Attr, Values: rollback.Encode(md.Values),
		})
	}
	tech := classify.Classify(w.Op, rec.Changes, w.ObjectClasses())
	rec.Technique = tech.Name
	rec.Attack = tech.Attack

	if s.p.Capture != nil {
		rollback.Capture(s.p.Capture, &rec)
	} else {
		rec.Before = &journal.BeforeImage{Error: "no capture connection configured"}
	}

	out, err := s.p.Journal.Append(rec)
	if err != nil {
		s.p.logf("[%s] JOURNAL WRITE FAILED for %s %s: %v (change forwarded but NOT recorded)", s.peer, w.Op, w.DN, err)
		return rec
	}
	captured := out.Before != nil && out.Before.Captured
	s.p.logf("[%s] %s  %s %s  [%s]  before-image:%v", s.peer, out.ChangeID, w.Op, w.DN, tech.Name, captured)
	if tech.Note != "" {
		s.p.logf("[%s]   note: %s", s.peer, tech.Note)
	}
	return out
}

func (s *session) inspectResponse(m *ldapwire.Message) {
	if !ldapwire.IsWriteResponse(m.Tag) {
		return
	}
	pw, ok := s.takePending(m.ID)
	if !ok {
		return
	}
	res, err := ldapwire.ParseResult(m)
	if err != nil {
		s.p.logf("[%s] could not parse result for %s: %v", s.peer, pw.changeID, err)
		return
	}
	success := res.Code == directory.CodeSuccess
	detail := ""
	if !success {
		detail = fmt.Sprintf("LDAP result %d: %s", res.Code, res.Diagnostic)
	}
	if _, err := s.p.Journal.Append(journal.Record{
		Type:       journal.TypeResult,
		ChangeID:   pw.changeID,
		ResultCode: res.Code,
		Success:    success,
		Detail:     detail,
	}); err != nil {
		s.p.logf("[%s] JOURNAL WRITE FAILED for result of %s: %v", s.peer, pw.changeID, err)
		return
	}
	outcome := "applied"
	if !success {
		outcome = "rejected by DC: " + detail
	}
	s.p.logf("[%s] %s  %s %s  -> %s", s.peer, pw.changeID, pw.op, pw.dn, outcome)
}
