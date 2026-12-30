// Package directory is the small slice of LDAP that ADRewind needs: read an
// object's attributes, and add, modify, delete or rename it. The Directory
// interface has a real implementation (an LDAP connection) and an in-memory
// fake used by the tests.
package directory

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Values maps an attribute name to its raw values.
type Values map[string][][]byte

// Get returns the values of attr, matching the name case-insensitively.
func (v Values) Get(attr string) [][]byte {
	for k, vals := range v {
		if strings.EqualFold(k, attr) {
			return vals
		}
	}
	return nil
}

// Mod is one change in a Modify: Op is "add", "delete" or "replace".
type Mod struct {
	Op     string
	Attr   string
	Values [][]byte
}

// Directory reads and writes directory objects.
type Directory interface {
	// Read returns the named attributes of dn, or every user attribute when
	// attrs is empty. exists is false when dn is not there.
	Read(dn string, attrs []string) (vals Values, exists bool, err error)
	Modify(dn string, mods []Mod) error
	Add(dn string, attrs Values) error
	Delete(dn string) error
	ModifyDN(dn, newRDN string, deleteOldRDN bool, newSuperior string) error
	Close() error
}

// ErrNoSuchObject is returned by writes against an object that is not there.
var ErrNoSuchObject = errors.New("no such object")

// sdFlags asks AD for the owner, group and DACL of nTSecurityDescriptor but
// not the SACL, which needs SeSecurityPrivilege. 0x1|0x2|0x4.
const sdFlags = 0x07

// isSecurityDescriptor reports whether attr holds a Windows security
// descriptor, so the SD flags control must accompany reads and writes.
func isSecurityDescriptor(attr string) bool {
	return strings.EqualFold(attr, "nTSecurityDescriptor")
}

// Config describes how to connect to a domain controller.
type Config struct {
	// URL is ldap://host:389 or ldaps://host:636.
	URL string
	// Domain enables an NTLM bind when set; otherwise a simple bind is used.
	Domain   string
	Username string
	Password string
	// NTHash binds with NTLM pass-the-hash instead of a password.
	NTHash string
	// StartTLS upgrades an ldap:// connection before binding.
	StartTLS bool
	// Insecure skips certificate checks (lab DCs often use self-signed certs).
	Insecure bool
	Timeout  time.Duration
}

// LDAP is a Directory backed by a live LDAP connection.
type LDAP struct {
	conn *ldap.Conn
}

// Connect dials and binds according to cfg.
func Connect(cfg Config) (*LDAP, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 15 * time.Second
	}
	tlsCfg := &tls.Config{InsecureSkipVerify: cfg.Insecure} //nolint:gosec // opt-in for lab DCs
	conn, err := ldap.DialURL(cfg.URL, ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", cfg.URL, err)
	}
	conn.SetTimeout(cfg.Timeout)
	if cfg.StartTLS {
		if err := conn.StartTLS(tlsCfg); err != nil {
			conn.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	switch {
	case cfg.Domain != "" && cfg.NTHash != "":
		err = conn.NTLMBindWithHash(cfg.Domain, cfg.Username, cfg.NTHash)
	case cfg.Domain != "":
		err = conn.NTLMBind(cfg.Domain, cfg.Username, cfg.Password)
	case cfg.Username != "":
		err = conn.Bind(cfg.Username, cfg.Password)
	default:
		err = conn.UnauthenticatedBind("")
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("bind: %w", err)
	}
	return &LDAP{conn: conn}, nil
}

func sdControls(attrs ...string) []ldap.Control {
	for _, a := range attrs {
		if isSecurityDescriptor(a) {
			return []ldap.Control{&ldap.ControlMicrosoftSDFlags{Criticality: true, ControlValue: sdFlags}}
		}
	}
	return nil
}

// Read implements Directory.
func (d *LDAP) Read(dn string, attrs []string) (Values, bool, error) {
	want := attrs
	if len(want) == 0 {
		want = []string{"*"}
	}
	req := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", want, sdControls(attrs...))
	res, err := d.conn.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if len(res.Entries) == 0 {
		return nil, false, nil
	}
	out := Values{}
	for _, a := range res.Entries[0].Attributes {
		out[a.Name] = a.ByteValues
	}
	return out, true, nil
}

func strs(vals [][]byte) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = string(v)
	}
	return out
}

func wrap(err error) error {
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return fmt.Errorf("%w: %v", ErrNoSuchObject, err)
	}
	return err
}

// Modify implements Directory.
func (d *LDAP) Modify(dn string, mods []Mod) error {
	var attrs []string
	for _, m := range mods {
		attrs = append(attrs, m.Attr)
	}
	req := ldap.NewModifyRequest(dn, sdControls(attrs...))
	for _, m := range mods {
		switch m.Op {
		case "add":
			req.Add(m.Attr, strs(m.Values))
		case "delete":
			req.Delete(m.Attr, strs(m.Values))
		case "replace":
			req.Replace(m.Attr, strs(m.Values))
		default:
			return fmt.Errorf("unknown modify operation %q", m.Op)
		}
	}
	return wrap(d.conn.Modify(req))
}

// Add implements Directory.
func (d *LDAP) Add(dn string, attrs Values) error {
	req := ldap.NewAddRequest(dn, nil)
	for k, v := range attrs {
		req.Attribute(k, strs(v))
	}
	return wrap(d.conn.Add(req))
}

// Delete implements Directory.
func (d *LDAP) Delete(dn string) error {
	return wrap(d.conn.Del(ldap.NewDelRequest(dn, nil)))
}

// ModifyDN implements Directory.
func (d *LDAP) ModifyDN(dn, newRDN string, deleteOldRDN bool, newSuperior string) error {
	return wrap(d.conn.ModifyDN(ldap.NewModifyDNRequest(dn, newRDN, deleteOldRDN, newSuperior)))
}

// Close implements Directory.
func (d *LDAP) Close() error { return d.conn.Close() }

// SplitDN returns the first RDN of dn and its parent DN, honouring
// backslash escapes so "CN=Smith\, John,OU=x" splits after "John".
func SplitDN(dn string) (rdn, parent string) {
	esc := false
	for i := 0; i < len(dn); i++ {
		switch {
		case esc:
			esc = false
		case dn[i] == '\\':
			esc = true
		case dn[i] == ',':
			return strings.TrimSpace(dn[:i]), strings.TrimSpace(dn[i+1:])
		}
	}
	return strings.TrimSpace(dn), ""
}

// JoinDN joins an RDN and a parent DN.
func JoinDN(rdn, parent string) string {
	if parent == "" {
		return rdn
	}
	return rdn + "," + parent
}

// EqualDN compares two DNs, ignoring case and spaces around separators.
// That is the comparison AD applies to the names ADRewind deals with.
func EqualDN(a, b string) bool {
	return normDN(a) == normDN(b)
}

func normDN(dn string) string {
	var parts []string
	for dn != "" {
		var rdn string
		rdn, dn = SplitDN(dn)
		if k, v, ok := strings.Cut(rdn, "="); ok {
			rdn = strings.TrimSpace(k) + "=" + strings.TrimSpace(v)
		}
		parts = append(parts, strings.ToLower(rdn))
	}
	return strings.Join(parts, ",")
}
