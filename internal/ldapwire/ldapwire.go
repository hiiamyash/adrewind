// Package ldapwire reads LDAP messages off a byte stream and decodes the
// parts ADRewind needs: write requests (Modify, Add, Delete, ModifyDN) and
// their responses. It forwards the exact bytes it read, so decoding never
// changes what reaches the server.
package ldapwire

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/hiiamyash/adrewind/internal/directory"
)

// Application tags of LDAP protocol operations (RFC 4511 section 4.2+).
const (
	AppBindRequest       = 0
	AppBindResponse      = 1
	AppUnbindRequest     = 2
	AppSearchRequest     = 3
	AppSearchResultEntry = 4
	AppSearchResultDone  = 5
	AppModifyRequest     = 6
	AppModifyResponse    = 7
	AppAddRequest        = 8
	AppAddResponse       = 9
	AppDelRequest        = 10
	AppDelResponse       = 11
	AppModifyDNRequest   = 12
	AppModifyDNResponse  = 13
	AppCompareRequest    = 14
	AppCompareResponse   = 15
	AppAbandonRequest    = 16
	AppSearchResultRef   = 19
	AppExtendedRequest   = 23
	AppExtendedResponse  = 24
	AppIntermediate      = 25
)

// OIDStartTLS is the StartTLS extended operation. After it the stream turns
// into TLS, which the proxy cannot inspect.
const OIDStartTLS = "1.3.6.1.4.1.1466.20037"

// MaxMessage caps one LDAP message. AD's own default MaxReceiveBuffer is
// 10 MiB; 64 MiB leaves room for large binary attributes.
const MaxMessage = 64 << 20

// ErrNotLDAP means the stream does not start with an LDAPMessage SEQUENCE.
// It is what a SASL-signed or sealed session, or a TLS handshake, looks like
// to a plain LDAP reader.
var ErrNotLDAP = errors.New("stream is not plain LDAP (SASL signing/sealing or TLS in use?)")

// ReadMessage reads one complete BER-encoded LDAPMessage and returns its
// exact bytes.
func ReadMessage(r *bufio.Reader) ([]byte, error) {
	// Peek, don't consume: on a non-LDAP stream the bytes stay buffered so
	// the caller can tunnel them through untouched.
	head, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	if head[0] != 0x30 {
		return nil, ErrNotLDAP
	}
	first, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	lb, err := r.ReadByte()
	if err != nil {
		return nil, unexpected(err)
	}
	header := []byte{first, lb}
	var length int
	switch {
	case lb < 0x80:
		length = int(lb)
	case lb == 0x80:
		return nil, errors.New("indefinite-length LDAP message (not allowed by RFC 4511)")
	default:
		n := int(lb & 0x7f)
		if n > 4 {
			return nil, fmt.Errorf("LDAP message length field of %d bytes is too large", n)
		}
		for i := 0; i < n; i++ {
			b, err := r.ReadByte()
			if err != nil {
				return nil, unexpected(err)
			}
			header = append(header, b)
			length = length<<8 | int(b)
		}
	}
	if length > MaxMessage {
		return nil, fmt.Errorf("LDAP message of %d bytes exceeds the %d byte limit", length, MaxMessage)
	}
	buf := make([]byte, len(header)+length)
	copy(buf, header)
	if _, err := io.ReadFull(r, buf[len(header):]); err != nil {
		return nil, unexpected(err)
	}
	return buf, nil
}

func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// Message is a decoded LDAPMessage envelope.
type Message struct {
	ID     int64
	Tag    int // application tag of the protocol operation
	Op     *ber.Packet
	Packet *ber.Packet
}

// Parse decodes an LDAPMessage envelope.
func Parse(raw []byte) (*Message, error) {
	p, err := ber.DecodePacketErr(raw)
	if err != nil {
		return nil, fmt.Errorf("decode LDAP message: %w", err)
	}
	if len(p.Children) < 2 {
		return nil, errors.New("LDAP message has no protocol operation")
	}
	id, err := intOf(p.Children[0])
	if err != nil {
		return nil, fmt.Errorf("message ID: %w", err)
	}
	op := p.Children[1]
	if op.ClassType != ber.ClassApplication {
		return nil, errors.New("protocol operation is not application-tagged")
	}
	return &Message{ID: id, Tag: int(op.Tag), Op: op, Packet: p}, nil
}

func bytesOf(p *ber.Packet) []byte {
	if p == nil || p.Data == nil {
		return nil
	}
	return append([]byte(nil), p.Data.Bytes()...)
}

func strOf(p *ber.Packet) string { return string(bytesOf(p)) }

func intOf(p *ber.Packet) (int64, error) {
	if p == nil {
		return 0, errors.New("missing integer")
	}
	return ber.ParseInt64(p.Data.Bytes())
}

// IsWrite reports whether tag is a request ADRewind journals.
func IsWrite(tag int) bool {
	switch tag {
	case AppModifyRequest, AppAddRequest, AppDelRequest, AppModifyDNRequest:
		return true
	}
	return false
}

// ResponseTag returns the response tag that answers a write request tag.
func ResponseTag(reqTag int) int { return reqTag + 1 }

// IsWriteResponse reports whether tag answers a journaled write.
func IsWriteResponse(tag int) bool {
	switch tag {
	case AppModifyResponse, AppAddResponse, AppDelResponse, AppModifyDNResponse:
		return true
	}
	return false
}

// Operation names, as the journal records them.
const (
	OpModify   = "modify"
	OpAdd      = "add"
	OpDelete   = "delete"
	OpModifyDN = "modifydn"
)

// Write is a decoded write request.
type Write struct {
	Op           string
	DN           string
	Mods         []directory.Mod // Modify: the changes. Add: one "add" per attribute.
	NewRDN       string
	DeleteOldRDN bool
	NewSuperior  string
}

// ObjectClasses returns the objectClass values of an Add.
func (w *Write) ObjectClasses() []string {
	var out []string
	for _, m := range w.Mods {
		if strings.EqualFold(m.Attr, "objectClass") {
			for _, v := range m.Values {
				out = append(out, string(v))
			}
		}
	}
	return out
}

func partialAttr(p *ber.Packet) (string, [][]byte, error) {
	if len(p.Children) < 2 {
		return "", nil, errors.New("attribute has no type or values")
	}
	attr := strOf(p.Children[0])
	var vals [][]byte
	for _, v := range p.Children[1].Children {
		vals = append(vals, bytesOf(v))
	}
	return attr, vals, nil
}

// ParseWrite decodes a write request. m.Tag must satisfy IsWrite.
func ParseWrite(m *Message) (*Write, error) {
	op := m.Op
	switch m.Tag {
	case AppModifyRequest:
		if len(op.Children) < 2 {
			return nil, errors.New("modify request: missing object or changes")
		}
		w := &Write{Op: OpModify, DN: strOf(op.Children[0])}
		for i, ch := range op.Children[1].Children {
			if len(ch.Children) < 2 {
				return nil, fmt.Errorf("modify change %d: malformed", i)
			}
			code, err := intOf(ch.Children[0])
			if err != nil {
				return nil, fmt.Errorf("modify change %d: %w", i, err)
			}
			attr, vals, err := partialAttr(ch.Children[1])
			if err != nil {
				return nil, fmt.Errorf("modify change %d: %w", i, err)
			}
			var name string
			switch code {
			case 0:
				name = "add"
			case 1:
				name = "delete"
			case 2:
				name = "replace"
			case 3:
				name = "increment" // RFC 4525; AD does not support it
			default:
				return nil, fmt.Errorf("modify change %d: unknown operation %d", i, code)
			}
			w.Mods = append(w.Mods, directory.Mod{Op: name, Attr: attr, Values: vals})
		}
		return w, nil
	case AppAddRequest:
		if len(op.Children) < 2 {
			return nil, errors.New("add request: missing entry or attributes")
		}
		w := &Write{Op: OpAdd, DN: strOf(op.Children[0])}
		for i, a := range op.Children[1].Children {
			attr, vals, err := partialAttr(a)
			if err != nil {
				return nil, fmt.Errorf("add attribute %d: %w", i, err)
			}
			w.Mods = append(w.Mods, directory.Mod{Op: "add", Attr: attr, Values: vals})
		}
		return w, nil
	case AppDelRequest:
		// DelRequest ::= [APPLICATION 10] LDAPDN, a primitive.
		return &Write{Op: OpDelete, DN: strOf(op)}, nil
	case AppModifyDNRequest:
		if len(op.Children) < 3 {
			return nil, errors.New("modify DN request: missing fields")
		}
		w := &Write{
			Op:     OpModifyDN,
			DN:     strOf(op.Children[0]),
			NewRDN: strOf(op.Children[1]),
		}
		del := bytesOf(op.Children[2])
		w.DeleteOldRDN = len(del) > 0 && del[0] != 0
		if len(op.Children) > 3 {
			w.NewSuperior = strOf(op.Children[3])
		}
		return w, nil
	}
	return nil, fmt.Errorf("tag %d is not a write request", m.Tag)
}

// Result is the LDAPResult carried by a response.
type Result struct {
	Code       int
	MatchedDN  string
	Diagnostic string
}

// ParseResult decodes the LDAPResult of a response message.
func ParseResult(m *Message) (Result, error) {
	op := m.Op
	if len(op.Children) < 3 {
		return Result{}, errors.New("response: malformed LDAPResult")
	}
	code, err := intOf(op.Children[0])
	if err != nil {
		return Result{}, err
	}
	return Result{Code: int(code), MatchedDN: strOf(op.Children[1]), Diagnostic: strOf(op.Children[2])}, nil
}

// ExtendedName returns the OID of an ExtendedRequest.
func ExtendedName(m *Message) string {
	if m.Tag != AppExtendedRequest || len(m.Op.Children) == 0 {
		return ""
	}
	return strOf(m.Op.Children[0])
}

// SASLCredentials returns the SASL mechanism and credential blob of a
// BindRequest that uses SASL authentication (auth choice [3]). ok is false
// for a simple bind or a malformed request. The credential is the raw bytes
// of the SASL token (for GSS-SPNEGO, a SPNEGO/NTLM blob).
func SASLCredentials(m *Message) (mechanism string, credentials []byte, ok bool) {
	if m.Tag != AppBindRequest || len(m.Op.Children) < 3 {
		return "", nil, false
	}
	auth := m.Op.Children[2]
	if auth.ClassType != ber.ClassContext || auth.Tag != 3 {
		return "", nil, false
	}
	if len(auth.Children) < 1 {
		return "", nil, false
	}
	mechanism = strOf(auth.Children[0])
	if len(auth.Children) >= 2 {
		credentials = bytesOf(auth.Children[1])
	}
	return mechanism, credentials, true
}

// ServerSASLCreds returns the serverSaslCreds field of a BindResponse, if
// present (context tag [7] on the LDAPResult).
func ServerSASLCreds(m *Message) []byte {
	if m.Tag != AppBindResponse {
		return nil
	}
	for _, ch := range m.Op.Children {
		if ch.ClassType == ber.ClassContext && ch.Tag == 7 {
			return bytesOf(ch)
		}
	}
	return nil
}

// BindMechanism describes a BindRequest's authentication choice: "simple",
// "sasl:<MECHANISM>", "sicily" (Microsoft NTLM negotiation) or "unknown".
func BindMechanism(m *Message) string {
	if m.Tag != AppBindRequest || len(m.Op.Children) < 3 {
		return "unknown"
	}
	auth := m.Op.Children[2]
	if auth.ClassType != ber.ClassContext {
		return "unknown"
	}
	switch auth.Tag {
	case 0:
		return "simple"
	case 3:
		if len(auth.Children) > 0 {
			return "sasl:" + strOf(auth.Children[0])
		}
		return "sasl"
	case 9, 10, 11:
		return "sicily"
	}
	return "unknown"
}

// EncodeResult builds a response with the given tag, message ID and result.
// The proxy uses it to refuse a write without forwarding it.
func EncodeResult(id int64, tag int, code int, diagnostic string) []byte {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "MessageID"))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(tag), nil, "Response")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), "resultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diagnostic, "diagnosticMessage"))
	env.AppendChild(op)
	return env.Bytes()
}

// EncodeExtendedResult builds an ExtendedResponse that refuses a request.
func EncodeExtendedResult(id int64, code int, diagnostic string) []byte {
	return EncodeResult(id, AppExtendedResponse, code, diagnostic)
}
