package proxy

import (
	"bufio"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/hiiamyash/adrewind/internal/journal"
)

// echoServer accepts one connection and echoes everything back.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }() //nolint:errcheck
		}
	}()
	return ln.Addr().String()
}

// TestProxyTunnelsNonLDAP proves that when the stream is not plain LDAP (as
// after StartTLS or a SASL seal), the proxy passes bytes through untouched
// instead of breaking the connection.
func TestProxyTunnelsNonLDAP(t *testing.T) {
	target := echoServer(t)
	j, err := journal.Open(filepath.Join(t.TempDir(), "j.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{Listen: "127.0.0.1:0", Target: target, Journal: j, Logf: func(string, ...any) {}}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	go p.Serve() //nolint:errcheck
	t.Cleanup(func() { p.Close() })
	waitListen(t, p.Addr())

	c, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Bytes that are not an LDAP SEQUENCE (first byte != 0x30).
	payload := []byte("\x16\x03\x01not ldap at all, like a TLS record")
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(bufio.NewReader(c), got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != string(payload) {
		t.Errorf("tunnelled bytes differ:\n got %q\nwant %q", got, payload)
	}
	changes, _ := j.Changes()
	if len(changes) != 0 {
		t.Errorf("non-LDAP traffic should not be journaled, got %d", len(changes))
	}
}
