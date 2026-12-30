package directory

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// LDAP result codes the fake returns (RFC 4511 section 4.1.9).
const (
	CodeSuccess              = 0
	CodeNoSuchAttribute      = 16
	CodeAttrOrValueExists    = 20
	CodeNoSuchObject         = 32
	CodeInsufficientAccess   = 50
	CodeUnwillingToPerform   = 53
	CodeNotAllowedOnNonLeaf  = 66
	CodeEntryAlreadyExists   = 68
	CodeOperationsError      = 1
	CodeProtocolError        = 2
	CodeInvalidCredentials   = 49
	CodeConstraintViolation  = 19
	CodeObjectClassViolation = 65
)

// ResultError is an LDAP failure with its result code.
type ResultError struct {
	Code int
	Msg  string
}

func (e *ResultError) Error() string { return fmt.Sprintf("LDAP result %d: %s", e.Code, e.Msg) }

// Is lets errors.Is(err, ErrNoSuchObject) work for fake errors too.
func (e *ResultError) Is(target error) bool {
	return target == ErrNoSuchObject && e.Code == CodeNoSuchObject
}

func fail(code int, format string, a ...any) error {
	return &ResultError{Code: code, Msg: fmt.Sprintf(format, a...)}
}

type entry struct {
	dn    string
	attrs Values
}

// Fake is an in-memory Directory. It follows the LDAP semantics ADRewind
// relies on: case-insensitive attribute names, add/delete/replace value
// rules, leaf-only deletes and subtree renames. It is safe for concurrent
// use, so the mock domain controller can serve it to several connections.
type Fake struct {
	mu      sync.Mutex
	entries map[string]*entry
	// Deny, when set, is consulted before every write; returning a non-nil
	// error refuses the write. Tests use it to simulate missing rights.
	Deny func(op, dn string) error
	// Normalize, when set, rewrites values of attr on every write, the way
	// AD canonicalises security descriptors. Tests use it to check that
	// rollback does not mistake normalisation for someone else's change.
	Normalize func(attr string, v []byte) []byte
}

// NewFake returns an empty fake directory.
func NewFake() *Fake { return &Fake{entries: map[string]*entry{}} }

func cloneVals(v [][]byte) [][]byte {
	out := make([][]byte, len(v))
	for i := range v {
		out[i] = append([]byte(nil), v[i]...)
	}
	return out
}

func (f *Fake) key(dn string) string { return normDN(dn) }

func (f *Fake) findAttr(e *entry, attr string) (string, bool) {
	for k := range e.attrs {
		if strings.EqualFold(k, attr) {
			return k, true
		}
	}
	return "", false
}

func (f *Fake) norm(attr string, vals [][]byte) [][]byte {
	if f.Normalize == nil {
		return vals
	}
	out := make([][]byte, len(vals))
	for i, v := range vals {
		out[i] = f.Normalize(attr, v)
	}
	return out
}

// Put stores an object directly, bypassing write rules. For test setup.
func (f *Fake) Put(dn string, attrs Values) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := &entry{dn: dn, attrs: Values{}}
	for k, v := range attrs {
		e.attrs[k] = cloneVals(v)
	}
	f.entries[f.key(dn)] = e
}

// Read implements Directory.
func (f *Fake) Read(dn string, attrs []string) (Values, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.entries[f.key(dn)]
	if !ok {
		return nil, false, nil
	}
	out := Values{}
	all := len(attrs) == 0
	for _, a := range attrs {
		if a == "*" {
			all = true
		}
	}
	if all {
		for k, v := range e.attrs {
			out[k] = cloneVals(v)
		}
		return out, true, nil
	}
	for _, a := range attrs {
		if k, ok := f.findAttr(e, a); ok {
			out[k] = cloneVals(e.attrs[k])
		}
	}
	return out, true, nil
}

// Entries returns the DNs held, sorted. For tests.
func (f *Fake) Entries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, e := range f.entries {
		out = append(out, e.dn)
	}
	sort.Strings(out)
	return out
}

func indexOf(vals [][]byte, v []byte) int {
	for i := range vals {
		if bytes.Equal(vals[i], v) {
			return i
		}
	}
	return -1
}

// Modify implements Directory.
func (f *Fake) Modify(dn string, mods []Mod) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Deny != nil {
		if err := f.Deny("modify", dn); err != nil {
			return err
		}
	}
	e, ok := f.entries[f.key(dn)]
	if !ok {
		return fail(CodeNoSuchObject, "no such object: %s", dn)
	}
	// Apply to a copy so a failing change leaves the entry untouched, as
	// LDAP requires a Modify to be atomic.
	work := Values{}
	for k, v := range e.attrs {
		work[k] = cloneVals(v)
	}
	tmp := &entry{dn: e.dn, attrs: work}
	for _, m := range mods {
		vals := f.norm(m.Attr, m.Values)
		k, has := f.findAttr(tmp, m.Attr)
		switch m.Op {
		case "add":
			if !has {
				k = m.Attr
			}
			for _, v := range vals {
				if indexOf(tmp.attrs[k], v) >= 0 {
					return fail(CodeAttrOrValueExists, "%s: value already present", m.Attr)
				}
				tmp.attrs[k] = append(tmp.attrs[k], append([]byte(nil), v...))
			}
		case "delete":
			if !has {
				return fail(CodeNoSuchAttribute, "%s: no such attribute", m.Attr)
			}
			if len(vals) == 0 {
				delete(tmp.attrs, k)
				continue
			}
			for _, v := range vals {
				i := indexOf(tmp.attrs[k], v)
				if i < 0 {
					return fail(CodeNoSuchAttribute, "%s: value not present", m.Attr)
				}
				tmp.attrs[k] = append(tmp.attrs[k][:i], tmp.attrs[k][i+1:]...)
			}
			if len(tmp.attrs[k]) == 0 {
				delete(tmp.attrs, k)
			}
		case "replace":
			if has {
				delete(tmp.attrs, k)
			}
			if len(vals) > 0 {
				tmp.attrs[m.Attr] = cloneVals(vals)
			}
		default:
			return fail(CodeProtocolError, "unknown modify operation %q", m.Op)
		}
	}
	e.attrs = tmp.attrs
	return nil
}

// Add implements Directory.
func (f *Fake) Add(dn string, attrs Values) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Deny != nil {
		if err := f.Deny("add", dn); err != nil {
			return err
		}
	}
	if _, ok := f.entries[f.key(dn)]; ok {
		return fail(CodeEntryAlreadyExists, "already exists: %s", dn)
	}
	e := &entry{dn: dn, attrs: Values{}}
	for k, v := range attrs {
		if len(v) > 0 {
			e.attrs[k] = cloneVals(f.norm(k, v))
		}
	}
	f.entries[f.key(dn)] = e
	return nil
}

func (f *Fake) hasChildren(dn string) bool {
	suffix := "," + f.key(dn)
	for k := range f.entries {
		if strings.HasSuffix(k, suffix) {
			return true
		}
	}
	return false
}

// Delete implements Directory.
func (f *Fake) Delete(dn string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Deny != nil {
		if err := f.Deny("delete", dn); err != nil {
			return err
		}
	}
	if _, ok := f.entries[f.key(dn)]; !ok {
		return fail(CodeNoSuchObject, "no such object: %s", dn)
	}
	if f.hasChildren(dn) {
		return fail(CodeNotAllowedOnNonLeaf, "has children: %s", dn)
	}
	delete(f.entries, f.key(dn))
	return nil
}

// ModifyDN implements Directory. It renames dn and moves its subtree.
func (f *Fake) ModifyDN(dn, newRDN string, deleteOldRDN bool, newSuperior string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Deny != nil {
		if err := f.Deny("modifydn", dn); err != nil {
			return err
		}
	}
	e, ok := f.entries[f.key(dn)]
	if !ok {
		return fail(CodeNoSuchObject, "no such object: %s", dn)
	}
	oldRDN, parent := SplitDN(e.dn)
	if newSuperior != "" {
		parent = newSuperior
	}
	newDN := JoinDN(newRDN, parent)
	if _, exists := f.entries[f.key(newDN)]; exists && !EqualDN(newDN, dn) {
		return fail(CodeEntryAlreadyExists, "already exists: %s", newDN)
	}

	// Update the naming attribute (e.g. cn) to the new RDN value.
	if k, v, ok := strings.Cut(newRDN, "="); ok {
		name, has := f.findAttr(e, k)
		if !has {
			name = k
		}
		if deleteOldRDN {
			e.attrs[name] = [][]byte{[]byte(v)}
		} else if indexOf(e.attrs[name], []byte(v)) < 0 {
			e.attrs[name] = append(e.attrs[name], []byte(v))
		}
		if ok, ov := splitRDN(oldRDN); ok && deleteOldRDN && !strings.EqualFold(ov.k, k) {
			if on, has := f.findAttr(e, ov.k); has {
				delete(e.attrs, on)
			}
		}
	}

	oldDN := e.dn
	oldKey := f.key(oldDN)
	moved := map[string]*entry{}
	for k, ent := range f.entries {
		if k == oldKey || strings.HasSuffix(k, ","+oldKey) {
			moved[k] = ent
		}
	}
	for k, ent := range moved {
		delete(f.entries, k)
		if k == oldKey {
			ent.dn = newDN
		} else {
			// Replace the old suffix of the child's DN with the new one.
			n := len(ent.dn) - len(oldDN)
			if n > 0 && n <= len(ent.dn) {
				ent.dn = ent.dn[:n] + newDN
			}
		}
		f.entries[f.key(ent.dn)] = ent
	}
	return nil
}

type kv struct{ k, v string }

func splitRDN(rdn string) (bool, kv) {
	k, v, ok := strings.Cut(rdn, "=")
	return ok, kv{k: strings.TrimSpace(k), v: strings.TrimSpace(v)}
}

// Close implements Directory.
func (f *Fake) Close() error { return nil }
