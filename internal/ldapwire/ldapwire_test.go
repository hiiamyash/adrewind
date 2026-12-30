package ldapwire

import (
	"bufio"
	"bytes"
	"io"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// --- test-local LDAP request encoders, built straight on ber so the test
// does not depend on go-ldap's unexported request encoders. ---

func octet(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
}

func envelope(id int64, op *ber.Packet) []byte {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	env.AppendChild(op)
	return env.Bytes()
}

func encodeModify(t *testing.T, id int64, dn, op, attr string, vals []string) []byte {
	t.Helper()
	code := map[string]int64{"add": 0, "delete": 1, "replace": 2}[op]
	mr := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(AppModifyRequest), nil, "")
	mr.AppendChild(octet(dn))
	changes := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	ch := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	ch.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
	pa := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	pa.AppendChild(octet(attr))
	set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
	for _, v := range vals {
		set.AppendChild(octet(v))
	}
	pa.AppendChild(set)
	ch.AppendChild(pa)
	changes.AppendChild(ch)
	mr.AppendChild(changes)
	return envelope(id, mr)
}

func encodeAdd(id int64, dn string, attrs map[string][]string) []byte {
	ar := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(AppAddRequest), nil, "")
	ar.AppendChild(octet(dn))
	list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	for k, vs := range attrs {
		a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		a.AppendChild(octet(k))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		for _, v := range vs {
			set.AppendChild(octet(v))
		}
		a.AppendChild(set)
		list.AppendChild(a)
	}
	ar.AppendChild(list)
	return envelope(id, ar)
}

func encodeDel(id int64, dn string) []byte {
	// DelRequest is a primitive application tag whose content is the DN.
	op := ber.NewString(ber.ClassApplication, ber.TypePrimitive, ber.Tag(AppDelRequest), dn, "")
	return envelope(id, op)
}

func encodeModifyDN(id int64, dn, newRDN string, delOld bool, newSuperior string) []byte {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(AppModifyDNRequest), nil, "")
	op.AppendChild(octet(dn))
	op.AppendChild(octet(newRDN))
	op.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, delOld, ""))
	if newSuperior != "" {
		op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, newSuperior, ""))
	}
	return envelope(id, op)
}

func TestReadMessagePeeksOnNonLDAP(t *testing.T) {
	data := []byte{0x00, 0x01, 0x02, 0x03}
	r := bufio.NewReader(bytes.NewReader(data))
	if _, err := ReadMessage(r); err != ErrNotLDAP {
		t.Fatalf("err = %v, want ErrNotLDAP", err)
	}
	rest, _ := io.ReadAll(r)
	if !bytes.Equal(rest, data) {
		t.Errorf("bytes were consumed: got %v, want %v", rest, data)
	}
}

func TestReadMessageRoundTrip(t *testing.T) {
	raw := encodeModify(t, 7, "CN=a,DC=x", "replace", "description", []string{"hello"})
	r := bufio.NewReader(bytes.NewReader(append(append([]byte{}, raw...), raw...)))
	for i := 0; i < 2; i++ {
		got, err := ReadMessage(r)
		if err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if !bytes.Equal(got, raw) {
			t.Errorf("message %d bytes differ", i)
		}
	}
	if _, err := ReadMessage(r); err != io.EOF {
		t.Errorf("err at end = %v, want EOF", err)
	}
}

func TestReadMessageShortLengthField(t *testing.T) {
	raw := encodeModify(t, 1, "CN=a", "replace", "x", []string{"y"})
	// Feed the message one byte at a time to prove length handling is robust.
	r := bufio.NewReader(&dripReader{data: raw})
	got, err := ReadMessage(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("drip-fed message differs")
	}
}

type dripReader struct {
	data []byte
	pos  int
}

func (d *dripReader) Read(p []byte) (int, error) {
	if d.pos >= len(d.data) {
		return 0, io.EOF
	}
	p[0] = d.data[d.pos]
	d.pos++
	return 1, nil
}

func TestParseModify(t *testing.T) {
	raw := encodeModify(t, 1, "CN=ws01,DC=lab", "replace", "msDS-AllowedToActOnBehalfOfOtherIdentity", []string{"sd"})
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.Tag != AppModifyRequest {
		t.Fatalf("tag = %d, want %d", m.Tag, AppModifyRequest)
	}
	w, err := ParseWrite(m)
	if err != nil {
		t.Fatal(err)
	}
	if w.Op != OpModify || w.DN != "CN=ws01,DC=lab" {
		t.Errorf("got op=%s dn=%s", w.Op, w.DN)
	}
	if len(w.Mods) != 1 || w.Mods[0].Op != "replace" || w.Mods[0].Attr != "msDS-AllowedToActOnBehalfOfOtherIdentity" {
		t.Errorf("mods = %+v", w.Mods)
	}
	if string(w.Mods[0].Values[0]) != "sd" {
		t.Errorf("value = %q", w.Mods[0].Values[0])
	}
}

func TestParseAddComputer(t *testing.T) {
	raw := encodeAdd(2, "CN=evil,OU=c,DC=lab", map[string][]string{
		"objectClass":    {"top", "computer"},
		"sAMAccountName": {"evil$"},
	})
	m, _ := Parse(raw)
	if m.Tag != AppAddRequest {
		t.Fatalf("tag = %d", m.Tag)
	}
	w, err := ParseWrite(m)
	if err != nil {
		t.Fatal(err)
	}
	if w.Op != OpAdd {
		t.Errorf("op = %s", w.Op)
	}
	oc := w.ObjectClasses()
	if len(oc) != 2 {
		t.Errorf("objectClasses = %v", oc)
	}
}

func TestParseDelete(t *testing.T) {
	raw := encodeDel(3, "CN=gone,DC=lab")
	m, _ := Parse(raw)
	if m.Tag != AppDelRequest {
		t.Fatalf("tag = %d, want %d", m.Tag, AppDelRequest)
	}
	w, err := ParseWrite(m)
	if err != nil {
		t.Fatal(err)
	}
	if w.Op != OpDelete || w.DN != "CN=gone,DC=lab" {
		t.Errorf("got op=%s dn=%q", w.Op, w.DN)
	}
}

func TestParseModifyDN(t *testing.T) {
	raw := encodeModifyDN(4, "CN=a,OU=o,DC=lab", "CN=b", true, "OU=new,DC=lab")
	m, _ := Parse(raw)
	if m.Tag != AppModifyDNRequest {
		t.Fatalf("tag = %d", m.Tag)
	}
	w, err := ParseWrite(m)
	if err != nil {
		t.Fatal(err)
	}
	if w.NewRDN != "CN=b" || !w.DeleteOldRDN || w.NewSuperior != "OU=new,DC=lab" {
		t.Errorf("rdn=%q delOld=%v super=%q", w.NewRDN, w.DeleteOldRDN, w.NewSuperior)
	}
}

func TestEncodeResultRoundTrip(t *testing.T) {
	raw := EncodeResult(42, AppModifyResponse, 50, "no")
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != 42 {
		t.Errorf("id = %d", m.ID)
	}
	if !IsWriteResponse(m.Tag) {
		t.Errorf("tag %d not a write response", m.Tag)
	}
	res, err := ParseResult(m)
	if err != nil {
		t.Fatal(err)
	}
	if res.Code != 50 || res.Diagnostic != "no" {
		t.Errorf("result = %+v", res)
	}
}
