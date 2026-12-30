package ntlm

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/hiiamyash/adrewind/internal/ldapwire"
)

// The password the captured bloodyAD session in testdata authenticated with.
const capturePassword = "P@ssw0rd123!"

func TestNTHashKnownVector(t *testing.T) {
	// RFC/[MS-NLMP] worked example: NT hash of "Password".
	got := ntHash("Password")
	want := []byte{0xa4, 0xf4, 0x9c, 0x40, 0x65, 0x10, 0xbd, 0xca,
		0xb6, 0x82, 0x4e, 0xe7, 0xc3, 0x0f, 0xd8, 0x52}
	if !bytes.Equal(got[:], want) {
		t.Fatalf("ntHash(Password) = %x, want %x", got, want)
	}
}

// walkToSealed reads LDAP bind messages from r, returns the AUTHENTICATE blob
// found in a BindRequest's SASL credentials (if dir is client), and leaves r
// positioned at the first sealed SASL buffer.
func walkToSealed(t *testing.T, r *bufio.Reader) (authBlob []byte) {
	t.Helper()
	for {
		raw, err := ldapwire.ReadMessage(r)
		if errors.Is(err, ldapwire.ErrNotLDAP) {
			return authBlob
		}
		if err != nil {
			if err == io.EOF {
				return authBlob
			}
			t.Fatalf("ReadMessage: %v", err)
		}
		m, perr := ldapwire.Parse(raw)
		if perr != nil {
			continue
		}
		if _, cred, ok := ldapwire.SASLCredentials(m); ok {
			if blob, ok := ExtractNTLM(cred); ok && MessageType(blob) == TypeAuthenticate {
				authBlob = blob
			}
		}
	}
}

func readSASLBuffer(t *testing.T, r *bufio.Reader) []byte {
	t.Helper()
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		t.Fatalf("read SASL length: %v", err)
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > 1<<24 {
		t.Fatalf("implausible SASL buffer length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("read SASL buffer: %v", err)
	}
	return buf
}

// TestDecryptRealCapture is the decisive test: it decrypts the first sealed
// LDAP PDU from a real bloodyAD session (captured in testdata) using only the
// AUTHENTICATE message and the known password, and asserts the plaintext is a
// valid LDAP message. If the key math or keystream handling were wrong, the
// bytes would be garbage and would not parse.
func TestDecryptRealCapture(t *testing.T) {
	c2s, err := os.ReadFile("testdata/bloody.c2s.bin")
	if err != nil {
		t.Skipf("no capture fixture: %v", err)
	}
	s2c, err := os.ReadFile("testdata/bloody.s2c.bin")
	if err != nil {
		t.Fatal(err)
	}

	cr := bufio.NewReader(bytes.NewReader(c2s))
	authBlob := walkToSealed(t, cr)
	if authBlob == nil {
		t.Fatal("no AUTHENTICATE message found in client capture")
	}
	auth, err := ParseAuthenticate(authBlob)
	if err != nil {
		t.Fatal(err)
	}
	if !auth.Sealed() {
		t.Fatalf("capture is not sealed+extended (flags=0x%08x)", auth.Flags)
	}
	t.Logf("AUTHENTICATE: user=%q domain=%q flags=0x%08x", auth.User, auth.Domain, auth.Flags)

	exported, err := auth.ExportedSessionKey(CredsFromPassword(capturePassword))
	if err != nil {
		t.Fatal(err)
	}

	// Client-to-server: decrypt the first sealed PDU and require valid LDAP.
	cUnseal, err := NewUnsealer(exported, auth.Flags, true)
	if err != nil {
		t.Fatal(err)
	}
	cbuf := readSASLBuffer(t, cr)
	sigLeading, pt := decryptEitherWay(t, cUnseal, exported, auth.Flags, true, cbuf)
	if _, err := ldapwire.Parse(pt); err != nil {
		t.Fatalf("decrypted client PDU is not LDAP: %v\n% x", err, pt[:min(32, len(pt))])
	}
	t.Logf("decrypted first client PDU (sigLeading=%v): % x ...", sigLeading, pt[:min(16, len(pt))])

	// Server-to-client: same key, server direction, same signature layout.
	sr := bufio.NewReader(bytes.NewReader(s2c))
	walkToSealed(t, sr)
	sUnseal, err := NewUnsealer(exported, auth.Flags, false)
	if err != nil {
		t.Fatal(err)
	}
	sbuf := readSASLBuffer(t, sr)
	spt, err := sUnseal.Open(sbuf, sigLeading)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ldapwire.Parse(spt); err != nil {
		t.Fatalf("decrypted server PDU is not LDAP: %v\n% x", err, spt[:min(32, len(spt))])
	}
	t.Logf("decrypted first server PDU: % x ...", spt[:min(16, len(spt))])
}

// decryptEitherWay tries both signature layouts on a fresh keystream and
// returns the one whose plaintext looks like an LDAP SEQUENCE.
func decryptEitherWay(t *testing.T, _ *Unsealer, exported []byte, flags uint32, client bool, buf []byte) (bool, []byte) {
	t.Helper()
	for _, sigLeading := range []bool{true, false} {
		u, err := NewUnsealer(exported, flags, client)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := u.Open(buf, sigLeading)
		if err != nil {
			continue
		}
		if len(pt) > 1 && pt[0] == 0x30 {
			return sigLeading, pt
		}
	}
	t.Fatalf("neither signature layout produced an LDAP PDU; first bytes leading=% x trailing=% x",
		buf[:min(24, len(buf))], buf[max(0, len(buf)-24):])
	return false, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// senderState keeps one continuous sender keystream per (flags,client).
var senderState = map[string]*Unsealer{}

// sealAs mimics an NTLM sender: it RC4-seals pdu with the direction's sealing
// key and advances the keystream for the checksum exactly as MAC does, then
// frames it signature-leading. The signature bytes are not a valid checksum
// (Open does not verify it), but keystream consumption matches a real sender.
func sealAs(t *testing.T, exported []byte, flags uint32, client bool, pdu []byte, msg int) []byte {
	t.Helper()
	k := fmt.Sprintf("%x-%v", flags, client)
	if msg == 0 {
		u, err := NewUnsealer(exported, flags, client)
		if err != nil {
			t.Fatal(err)
		}
		senderState[k] = u
	}
	u := senderState[k]
	ct := make([]byte, len(pdu))
	u.rc4.XORKeyStream(ct, pdu)
	if u.keyExch {
		var cksum [8]byte
		u.rc4.XORKeyStream(cksum[:], cksum[:])
	}
	sig := make([]byte, SignatureSize) // version/checksum/seqnum: value irrelevant to Open
	return append(sig, ct...)
}

func TestSealUnsealRoundTrip(t *testing.T) {
	exported := make([]byte, 16)
	for i := range exported {
		exported[i] = byte(i * 7)
	}
	for _, flags := range []uint32{
		flagSeal | flagExtendedSecSec | flag128 | flagKeyExch,
		flagSeal | flagExtendedSecSec | flag128, // no key exchange
		flagSeal | flagExtendedSecSec | flag56 | flagKeyExch,
	} {
		for _, client := range []bool{true, false} {
			pdus := [][]byte{
				{0x30, 0x03, 0x02, 0x01, 0x05},
				{0x30, 0x05, 0x02, 0x01, 0x06, 0x42, 0x00},
				{0x30, 0x02, 0x60, 0x00},
			}
			recv, _ := NewUnsealer(exported, flags, client)
			for i, pdu := range pdus {
				buf := sealAs(t, exported, flags, client, pdu, i)
				got, err := recv.Open(buf, true)
				if err != nil {
					t.Fatalf("flags=0x%x client=%v msg=%d: %v", flags, client, i, err)
				}
				if !bytes.Equal(got, pdu) {
					t.Fatalf("flags=0x%x client=%v msg=%d: got % x want % x", flags, client, i, got, pdu)
				}
			}
		}
	}
}
