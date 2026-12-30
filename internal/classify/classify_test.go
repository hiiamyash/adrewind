package classify

import (
	"testing"

	"github.com/hiiamyash/adrewind/internal/journal"
)

func mod(attr string) []journal.Modification {
	return []journal.Modification{{Op: "replace", Attr: attr}}
}

func TestClassifyModify(t *testing.T) {
	cases := []struct {
		attr       string
		wantAttack string
		reversible bool
	}{
		{"msDS-AllowedToActOnBehalfOfOtherIdentity", "T1098", true},
		{"msDS-KeyCredentialLink", "T1098", true},
		{"servicePrincipalName", "T1558.003", true},
		{"nTSecurityDescriptor", "T1098", true},
		{"userPrincipalName", "T1649", true},
		{"unicodePwd", "T1098", false},
	}
	for _, c := range cases {
		t.Run(c.attr, func(t *testing.T) {
			got := Classify(journal.OpModify, mod(c.attr), nil)
			if got.Attack != c.wantAttack {
				t.Errorf("attack = %q, want %q", got.Attack, c.wantAttack)
			}
			if Irreversible(c.attr) == c.reversible {
				t.Errorf("Irreversible(%q) = %v, want %v", c.attr, Irreversible(c.attr), !c.reversible)
			}
		})
	}
}

func TestPasswordDominates(t *testing.T) {
	// A modify touching both a readable attr and a password is reported as
	// the irreversible one, so the operator is warned.
	changes := []journal.Modification{
		{Op: "replace", Attr: "description"},
		{Op: "replace", Attr: "unicodePwd"},
	}
	if got := Classify(journal.OpModify, changes, nil); got.Reversible {
		t.Errorf("expected irreversible classification, got %+v", got)
	}
}

func TestClassifyMachineAccount(t *testing.T) {
	got := Classify(journal.OpAdd, mod("objectClass"), []string{"top", "computer"})
	if got.Attack != "T1136.002" {
		t.Errorf("attack = %q, want T1136.002", got.Attack)
	}
}

func TestClassifyUnknown(t *testing.T) {
	if got := Classify(journal.OpModify, mod("displayName"), nil); got.Name != Unknown.Name {
		t.Errorf("got %q, want Unknown", got.Name)
	}
}
