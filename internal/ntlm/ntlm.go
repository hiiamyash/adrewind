// Package ntlm recovers the NTLM session-security keys from an observed
// NTLMSSP exchange plus an operator-supplied credential, and uses them to
// passively decrypt sealed LDAP traffic.
//
// ADRewind never modifies the stream: it forwards the sealed bytes verbatim
// and runs its own RC4 keystream, in lock-step with the sender, over a copy.
// That is possible because NTLM connection-oriented session security uses
// one continuous RC4 state per direction (MS-NLMP 3.1), and the session key
// is derivable from the AUTHENTICATE message's NTProofStr once the user's NT
// hash (or password) is known — exactly the credential the operator is
// already using to run the engagement.
//
// Scope: NTLMv2 with extended session security (what Active Directory
// negotiates), sealing via RC4. Kerberos (AES) sealing is not handled here.
//
// References: [MS-NLMP] 3.4.5.2 SEALKEY, 3.4.5.3 KXKEY, 3.4.4 MAC,
// 2.2.1.3 AUTHENTICATE_MESSAGE.
package ntlm

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/md4" //nolint:staticcheck // MD4 is required by NTLM
	"golang.org/x/text/encoding/unicode"
)

// NTLMSSP negotiate flags used here (MS-NLMP 2.2.2.5).
const (
	flagUnicode        = 0x00000001
	flagSeal           = 0x00000020
	flagExtendedSecSec = 0x00080000 // NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
	flagKeyExch        = 0x40000000
	flag128            = 0x20000000
	flag56             = 0x80000000
)

var signature = []byte("NTLMSSP\x00")

// Message types (MS-NLMP 2.2).
const (
	TypeNegotiate    = 1
	TypeChallenge    = 2
	TypeAuthenticate = 3
)

// Creds is the operator-supplied credential used to recover the session key.
// Exactly one of Password or NTHash (32 hex chars) is needed.
type Creds struct {
	Password string
	NTHash   [16]byte
	haveHash bool
}

// CredsFromPassword builds Creds from a cleartext password.
func CredsFromPassword(pw string) Creds { return Creds{Password: pw} }

// CredsFromNTHash builds Creds from a 16-byte NT hash.
func CredsFromNTHash(h [16]byte) Creds { return Creds{NTHash: h, haveHash: true} }

func utf16le(s string) []byte {
	enc := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewEncoder()
	b, err := enc.Bytes([]byte(s))
	if err != nil {
		// Fall back to a naive encoding; inputs here are ASCII in practice.
		out := make([]byte, 0, len(s)*2)
		for _, r := range s {
			out = append(out, byte(r), byte(r>>8))
		}
		return out
	}
	return b
}

// ntHash returns MD4(UTF16LE(password)).
func ntHash(password string) [16]byte {
	h := md4.New()
	h.Write(utf16le(password))
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (c Creds) nt() [16]byte {
	if c.haveHash {
		return c.NTHash
	}
	return ntHash(c.Password)
}

// ntlmv2Hash = HMAC_MD5(NTHash, UTF16LE(UPPER(user) + domain)).
func ntlmv2Hash(nt [16]byte, user, domain string) []byte {
	mac := hmac.New(md5.New, nt[:])
	mac.Write(utf16le(upper(user) + domain))
	return mac.Sum(nil)
}

func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}

// Authenticate holds the fields ADRewind needs from an AUTHENTICATE_MESSAGE.
type Authenticate struct {
	Flags        uint32
	Domain       string
	User         string
	NTProofStr   []byte // first 16 bytes of NtChallengeResponse
	EncRandomKey []byte // EncryptedRandomSessionKey (may be empty)
	raw          []byte
}

// MessageType returns the NTLMSSP message type of a blob, or 0.
func MessageType(blob []byte) uint32 {
	if len(blob) < 12 || !bytes.Equal(blob[:8], signature) {
		return 0
	}
	return binary.LittleEndian.Uint32(blob[8:12])
}

// ExtractNTLM returns the NTLMSSP message embedded in a SASL/SPNEGO/GSS
// credential blob, by locating the "NTLMSSP\0" signature. ok is false when
// none is present.
func ExtractNTLM(blob []byte) (ntlm []byte, ok bool) {
	i := bytes.Index(blob, signature)
	if i < 0 {
		return nil, false
	}
	return blob[i:], true
}

func field(blob []byte, pos int) (data []byte, err error) {
	if len(blob) < pos+8 {
		return nil, errors.New("ntlm: truncated field descriptor")
	}
	l := binary.LittleEndian.Uint16(blob[pos:])
	off := binary.LittleEndian.Uint32(blob[pos+4:])
	if l == 0 {
		return nil, nil
	}
	if int(off)+int(l) > len(blob) {
		return nil, fmt.Errorf("ntlm: field at %d points past end (off=%d len=%d blob=%d)", pos, off, l, len(blob))
	}
	return blob[off : off+uint32(l)], nil
}

// ParseAuthenticate decodes an AUTHENTICATE_MESSAGE (MS-NLMP 2.2.1.3).
func ParseAuthenticate(blob []byte) (*Authenticate, error) {
	if MessageType(blob) != TypeAuthenticate {
		return nil, errors.New("ntlm: not an AUTHENTICATE message")
	}
	if len(blob) < 64 {
		return nil, errors.New("ntlm: AUTHENTICATE too short")
	}
	a := &Authenticate{Flags: binary.LittleEndian.Uint32(blob[60:]), raw: blob}
	unic := a.Flags&flagUnicode != 0

	nt, err := field(blob, 20) // NtChallengeResponseFields
	if err != nil {
		return nil, err
	}
	if len(nt) < 16 {
		return nil, errors.New("ntlm: NtChallengeResponse shorter than NTProofStr")
	}
	a.NTProofStr = append([]byte(nil), nt[:16]...)

	dom, err := field(blob, 28)
	if err != nil {
		return nil, err
	}
	usr, err := field(blob, 36)
	if err != nil {
		return nil, err
	}
	a.Domain = decodeName(dom, unic)
	a.User = decodeName(usr, unic)

	if a.Flags&flagKeyExch != 0 {
		ek, err := field(blob, 52) // EncryptedRandomSessionKeyFields
		if err != nil {
			return nil, err
		}
		a.EncRandomKey = append([]byte(nil), ek...)
	}
	return a, nil
}

func decodeName(b []byte, unic bool) string {
	if !unic {
		return string(b)
	}
	dec := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder()
	s, err := dec.Bytes(b)
	if err != nil {
		return string(b)
	}
	return string(s)
}

// Sealed reports whether the negotiated flags turn on sealing with extended
// session security — the only mode ADRewind can passively decrypt.
func (a *Authenticate) Sealed() bool {
	return a.Flags&flagSeal != 0 && a.Flags&flagExtendedSecSec != 0
}

// ExportedSessionKey recovers the session key from the AUTHENTICATE message
// and the operator credential (MS-NLMP 3.4.5.1 / 3.4.5.3).
func (a *Authenticate) ExportedSessionKey(creds Creds) ([]byte, error) {
	v2 := ntlmv2Hash(creds.nt(), a.User, a.Domain)
	mac := hmac.New(md5.New, v2)
	mac.Write(a.NTProofStr)
	sessionBaseKey := mac.Sum(nil) // == KeyExchangeKey for NTLMv2
	if a.Flags&flagKeyExch == 0 {
		return sessionBaseKey, nil
	}
	if len(a.EncRandomKey) != 16 {
		return nil, fmt.Errorf("ntlm: KEY_EXCH set but EncryptedRandomSessionKey is %d bytes", len(a.EncRandomKey))
	}
	c, err := rc4.NewCipher(sessionBaseKey)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	c.XORKeyStream(out, a.EncRandomKey)
	return out, nil
}

const (
	clientSealMagic = "session key to client-to-server sealing key magic constant\x00"
	serverSealMagic = "session key to server-to-client sealing key magic constant\x00"
)

// sealingKey derives the per-direction RC4 sealing key (MS-NLMP 3.4.5.2,
// extended session security branch).
func sealingKey(exported []byte, flags uint32, client bool) []byte {
	var base []byte
	switch {
	case flags&flag128 != 0:
		base = exported[:16]
	case flags&flag56 != 0:
		base = exported[:7]
	default:
		base = exported[:5]
	}
	magic := serverSealMagic
	if client {
		magic = clientSealMagic
	}
	h := md5.New()
	h.Write(base)
	h.Write([]byte(magic))
	return h.Sum(nil)
}

// Unsealer decrypts one direction of sealed NTLM traffic. It is not safe for
// concurrent use; use one per direction.
type Unsealer struct {
	rc4     *rc4.Cipher
	keyExch bool
}

// NewUnsealer builds an Unsealer for the client-to-server direction when
// client is true, else server-to-client.
func NewUnsealer(exported []byte, flags uint32, client bool) (*Unsealer, error) {
	key := sealingKey(exported, flags, client)
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &Unsealer{rc4: c, keyExch: flags&flagKeyExch != 0}, nil
}

// SignatureSize is the length of an NTLM message signature (MS-NLMP 2.2.2.9).
const SignatureSize = 16

// Open decrypts one wrapped application message and returns the plaintext
// LDAP PDU. buffer is the SASL security-layer payload (the bytes after the
// 4-byte length prefix): a 16-byte signature plus the sealed PDU. The
// signature's position (leading or trailing) is given by sigLeading.
//
// It advances the RC4 keystream by the PDU length plus, when key exchange is
// in effect, the 8 bytes the sender used to seal the signature checksum, so
// the next message stays aligned (MS-NLMP 3.4.4.1 / 3.4.3).
func (u *Unsealer) Open(buffer []byte, sigLeading bool) ([]byte, error) {
	if len(buffer) < SignatureSize {
		return nil, fmt.Errorf("ntlm: wrapped message of %d bytes is shorter than the signature", len(buffer))
	}
	var ct []byte
	if sigLeading {
		ct = buffer[SignatureSize:]
	} else {
		ct = buffer[:len(buffer)-SignatureSize]
	}
	pt := make([]byte, len(ct))
	u.rc4.XORKeyStream(pt, ct)
	if u.keyExch {
		// Consume the 8 bytes of keystream the sender spent sealing the
		// signature checksum, keeping both sides in lock-step.
		var discard [8]byte
		u.rc4.XORKeyStream(discard[:], discard[:])
	}
	return pt, nil
}
