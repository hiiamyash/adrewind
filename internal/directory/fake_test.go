package directory

import (
	"errors"
	"testing"
)

func bval(s string) [][]byte { return [][]byte{[]byte(s)} }

func TestFakeModifyReplaceAddDelete(t *testing.T) {
	f := NewFake()
	f.Put("CN=a,DC=x", Values{"description": bval("one")})

	// replace
	if err := f.Modify("CN=a,DC=x", []Mod{{Op: "replace", Attr: "description", Values: bval("two")}}); err != nil {
		t.Fatal(err)
	}
	v, _, _ := f.Read("CN=a,DC=x", []string{"description"})
	if string(v.Get("description")[0]) != "two" {
		t.Errorf("replace failed: %q", v.Get("description"))
	}

	// add a second value
	if err := f.Modify("CN=a,DC=x", []Mod{{Op: "add", Attr: "description", Values: bval("three")}}); err != nil {
		t.Fatal(err)
	}
	v, _, _ = f.Read("CN=a,DC=x", []string{"description"})
	if len(v.Get("description")) != 2 {
		t.Errorf("add failed: %v", v.Get("description"))
	}

	// delete whole attribute
	if err := f.Modify("CN=a,DC=x", []Mod{{Op: "delete", Attr: "description"}}); err != nil {
		t.Fatal(err)
	}
	v, _, _ = f.Read("CN=a,DC=x", []string{"description"})
	if len(v.Get("description")) != 0 {
		t.Errorf("delete-all failed: %v", v.Get("description"))
	}
}

func TestFakeModifyAtomicOnError(t *testing.T) {
	f := NewFake()
	f.Put("CN=a", Values{"a": bval("1")})
	// Second mod fails (delete missing value); first must not persist.
	err := f.Modify("CN=a", []Mod{
		{Op: "add", Attr: "a", Values: bval("2")},
		{Op: "delete", Attr: "b", Values: bval("x")},
	})
	if err == nil {
		t.Fatal("expected error")
	}
	v, _, _ := f.Read("CN=a", []string{"a"})
	if len(v.Get("a")) != 1 {
		t.Errorf("failed modify was not atomic: %v", v.Get("a"))
	}
}

func TestFakeModifyNoSuchObject(t *testing.T) {
	f := NewFake()
	err := f.Modify("CN=missing", []Mod{{Op: "replace", Attr: "a", Values: bval("1")}})
	if !errors.Is(err, ErrNoSuchObject) {
		t.Errorf("err = %v, want ErrNoSuchObject", err)
	}
}

func TestFakeAddDuplicate(t *testing.T) {
	f := NewFake()
	if err := f.Add("CN=a", Values{"x": bval("1")}); err != nil {
		t.Fatal(err)
	}
	if err := f.Add("CN=a", Values{"x": bval("1")}); err == nil {
		t.Errorf("duplicate add should fail")
	}
}

func TestFakeDeleteLeafOnly(t *testing.T) {
	f := NewFake()
	f.Put("DC=x", Values{"objectClass": bval("domain")})
	f.Put("CN=a,DC=x", Values{"objectClass": bval("user")})
	if err := f.Delete("DC=x"); err == nil {
		t.Errorf("deleting a non-leaf should fail")
	}
	if err := f.Delete("CN=a,DC=x"); err != nil {
		t.Errorf("deleting a leaf should succeed: %v", err)
	}
	if err := f.Delete("DC=x"); err != nil {
		t.Errorf("deleting now-leaf should succeed: %v", err)
	}
}

func TestFakeModifyDNRename(t *testing.T) {
	f := NewFake()
	f.Put("OU=o,DC=x", Values{"objectClass": bval("ou")})
	f.Put("CN=old,OU=o,DC=x", Values{"cn": bval("old"), "objectClass": bval("user")})
	if err := f.ModifyDN("CN=old,OU=o,DC=x", "CN=new", true, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := f.Read("CN=old,OU=o,DC=x", nil); ok {
		t.Errorf("old DN should be gone")
	}
	v, ok, _ := f.Read("CN=new,OU=o,DC=x", []string{"cn"})
	if !ok {
		t.Fatalf("new DN not found")
	}
	if string(v.Get("cn")[0]) != "new" {
		t.Errorf("cn not updated to new RDN: %q", v.Get("cn"))
	}
}

func TestFakeModifyDNMovesSubtree(t *testing.T) {
	f := NewFake()
	f.Put("OU=src,DC=x", Values{"objectClass": bval("ou")})
	f.Put("OU=dst,DC=x", Values{"objectClass": bval("ou")})
	f.Put("CN=a,OU=src,DC=x", Values{"cn": bval("a")})
	f.Put("CN=child,CN=a,OU=src,DC=x", Values{"cn": bval("child")})

	if err := f.ModifyDN("CN=a,OU=src,DC=x", "CN=a", true, "OU=dst,DC=x"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := f.Read("CN=child,CN=a,OU=dst,DC=x", nil); !ok {
		t.Errorf("child was not moved with its parent; entries=%v", f.Entries())
	}
}

func TestFakeDenyHook(t *testing.T) {
	f := NewFake()
	f.Put("CN=a", Values{"x": bval("1")})
	f.Deny = func(op, dn string) error {
		if op == "modify" {
			return fail(CodeInsufficientAccess, "denied")
		}
		return nil
	}
	err := f.Modify("CN=a", []Mod{{Op: "replace", Attr: "x", Values: bval("2")}})
	var re *ResultError
	if !errors.As(err, &re) || re.Code != CodeInsufficientAccess {
		t.Errorf("err = %v, want insufficient access", err)
	}
}

func TestEqualDN(t *testing.T) {
	cases := [][2]string{
		{"CN=a,DC=x", "cn=A, dc=X"},
		{"CN=a,OU=o,DC=x", "CN=a,  OU=o,DC=x"},
	}
	for _, c := range cases {
		if !EqualDN(c[0], c[1]) {
			t.Errorf("EqualDN(%q,%q) = false", c[0], c[1])
		}
	}
	if EqualDN("CN=a,DC=x", "CN=b,DC=x") {
		t.Errorf("different DNs compared equal")
	}
}

func TestSplitDNEscaped(t *testing.T) {
	rdn, parent := SplitDN(`CN=Smith\, John,OU=x,DC=y`)
	if rdn != `CN=Smith\, John` {
		t.Errorf("rdn = %q", rdn)
	}
	if parent != "OU=x,DC=y" {
		t.Errorf("parent = %q", parent)
	}
}
