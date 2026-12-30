// Package mockdc is a small LDAP server backed by directory.Fake. It speaks
// enough of RFC 4511 for ADRewind's end-to-end tests and its `selftest`
// command: simple bind, base and subtree search (filter ignored), Modify,
// Add, Delete, ModifyDN, Abandon, Unbind. It is not a domain controller.
package mockdc

import (
	"bufio"
	"errors"
	"net"
	"strings"
	"sync"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/hiiamyash/adrewind/internal/directory"
	"github.com/hiiamyash/adrewind/internal/ldapwire"
)

// Server serves a Fake over LDAP.
type Server struct {
	Dir *directory.Fake
	// Users maps a simple-bind DN or name to its password. When empty, any
	// bind succeeds.
	Users map[string]string

	ln    net.Listener
	wg    sync.WaitGroup
	mu    sync.Mutex
	conns map[net.Conn]bool
	done  chan struct{}
}

// Start listens on 127.0.0.1 on a free port and serves until Close.
func Start(dir *directory.Fake) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{Dir: dir, ln: ln, conns: map[net.Conn]bool{}, done: make(chan struct{})}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// Addr is host:port of the listener.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// URL is ldap://host:port of the listener.
func (s *Server) URL() string { return "ldap://" + s.Addr() }

// Close stops the server and drops open connections.
func (s *Server) Close() error {
	close(s.done)
	err := s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[c] = true
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(c)
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
			c.Close()
		}()
	}
}

func str(p *ber.Packet) string {
	if p == nil || p.Data == nil {
		return ""
	}
	return string(p.Data.Bytes())
}

func envelope(id int64, op *ber.Packet) []byte {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "MessageID"))
	env.AppendChild(op)
	return env.Bytes()
}

func codeOf(err error) (int, string) {
	if err == nil {
		return directory.CodeSuccess, ""
	}
	var re *directory.ResultError
	if errors.As(err, &re) {
		return re.Code, re.Msg
	}
	return directory.CodeOperationsError, err.Error()
}

func (s *Server) handle(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		raw, err := ldapwire.ReadMessage(r)
		if err != nil {
			return
		}
		m, err := ldapwire.Parse(raw)
		if err != nil {
			return
		}
		var out [][]byte
		switch m.Tag {
		case ldapwire.AppBindRequest:
			code, msg := s.bind(m)
			out = append(out, ldapwire.EncodeResult(m.ID, ldapwire.AppBindResponse, code, msg))
		case ldapwire.AppUnbindRequest:
			return
		case ldapwire.AppAbandonRequest:
			continue
		case ldapwire.AppSearchRequest:
			out = s.search(m)
		case ldapwire.AppModifyRequest, ldapwire.AppAddRequest, ldapwire.AppDelRequest, ldapwire.AppModifyDNRequest:
			code, msg := s.write(m)
			out = append(out, ldapwire.EncodeResult(m.ID, ldapwire.ResponseTag(m.Tag), code, msg))
		case ldapwire.AppExtendedRequest:
			out = append(out, ldapwire.EncodeExtendedResult(m.ID, directory.CodeProtocolError, "extended operations are not supported by the mock DC"))
		default:
			return
		}
		for _, b := range out {
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	}
}

func (s *Server) bind(m *ldapwire.Message) (int, string) {
	if len(s.Users) == 0 {
		return directory.CodeSuccess, ""
	}
	if ldapwire.BindMechanism(m) != "simple" || len(m.Op.Children) < 3 {
		return directory.CodeInvalidCredentials, "mock DC accepts only simple binds when users are set"
	}
	name := str(m.Op.Children[1])
	pass := str(m.Op.Children[2])
	if want, ok := s.Users[name]; ok && want == pass {
		return directory.CodeSuccess, ""
	}
	return directory.CodeInvalidCredentials, "invalid credentials"
}

func (s *Server) write(m *ldapwire.Message) (int, string) {
	w, err := ldapwire.ParseWrite(m)
	if err != nil {
		return directory.CodeProtocolError, err.Error()
	}
	switch w.Op {
	case ldapwire.OpModify:
		err = s.Dir.Modify(w.DN, w.Mods)
	case ldapwire.OpAdd:
		vals := directory.Values{}
		for _, md := range w.Mods {
			vals[md.Attr] = append(vals[md.Attr], md.Values...)
		}
		err = s.Dir.Add(w.DN, vals)
	case ldapwire.OpDelete:
		err = s.Dir.Delete(w.DN)
	case ldapwire.OpModifyDN:
		err = s.Dir.ModifyDN(w.DN, w.NewRDN, w.DeleteOldRDN, w.NewSuperior)
	}
	return codeOf(err)
}

func (s *Server) search(m *ldapwire.Message) [][]byte {
	op := m.Op
	done := func(code int, msg string) []byte {
		return ldapwire.EncodeResult(m.ID, ldapwire.AppSearchResultDone, code, msg)
	}
	if len(op.Children) < 8 {
		return [][]byte{done(directory.CodeProtocolError, "malformed search request")}
	}
	base := str(op.Children[0])
	scope, _ := ber.ParseInt64(op.Children[1].Data.Bytes())
	var attrs []string
	for _, a := range op.Children[7].Children {
		attrs = append(attrs, str(a))
	}

	var dns []string
	switch scope {
	case 0: // baseObject
		dns = []string{base}
	default: // singleLevel or wholeSubtree: the mock ignores the filter
		for _, dn := range s.Dir.Entries() {
			if directory.EqualDN(dn, base) || strings.HasSuffix(strings.ToLower(dn), ","+strings.ToLower(base)) {
				dns = append(dns, dn)
			}
		}
	}

	var out [][]byte
	for _, dn := range dns {
		vals, ok, err := s.Dir.Read(dn, attrs)
		if err != nil {
			return [][]byte{done(codeOf(err))}
		}
		if !ok {
			if scope == 0 {
				return [][]byte{done(directory.CodeNoSuchObject, "no such object: "+dn)}
			}
			continue
		}
		entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldapwire.AppSearchResultEntry, nil, "Entry")
		entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "objectName"))
		list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes")
		for k, vs := range vals {
			a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attribute")
			a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, k, "type"))
			set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
			for _, v := range vs {
				set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(v), "val"))
			}
			a.AppendChild(set)
			list.AppendChild(a)
		}
		entry.AppendChild(list)
		out = append(out, envelope(m.ID, entry))
	}
	return append(out, done(directory.CodeSuccess, ""))
}
