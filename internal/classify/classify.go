// Package classify names the Active Directory attack technique that a
// directory write most likely belongs to, from the attributes it touches.
//
// The labels are a reporting aid, not a detection verdict: the same
// attribute write can be an attack or routine administration.
package classify

import (
	"strings"

	"github.com/hiiamyash/adrewind/internal/journal"
)

// Technique describes a recognised write pattern.
type Technique struct {
	// Name is a short human label, e.g. "RBCD".
	Name string
	// Attack is the MITRE ATT&CK technique ID it most often serves.
	Attack string
	// Reversible is false when the original value cannot be read back,
	// so no rollback can restore it (passwords are write-only).
	Reversible bool
	// Note explains a limit of rollback for this technique, if any.
	Note string
}

// Unknown is returned for writes that match no known pattern.
var Unknown = Technique{Name: "Directory change", Reversible: true}

// byAttr maps a lower-case attribute name to the technique it signals.
var byAttr = map[string]Technique{
	"msds-allowedtoactonbehalfofotheridentity": {
		Name: "RBCD (resource-based constrained delegation)", Attack: "T1098", Reversible: true,
		Note: "Rollback removes the delegation; service tickets already issued stay valid until they expire.",
	},
	"msds-keycredentiallink": {
		Name: "Shadow Credentials", Attack: "T1098", Reversible: true,
		Note: "Rollback removes the key; a certificate or TGT obtained with it stays valid until it expires.",
	},
	"serviceprincipalname": {
		Name: "Targeted Kerberoasting (SPN set)", Attack: "T1558.003", Reversible: true,
		Note: "Rollback removes the SPN; a ticket already requested can still be cracked offline.",
	},
	"ntsecuritydescriptor": {
		Name: "DACL modification", Attack: "T1098", Reversible: true,
		Note: "Rollback restores the security descriptor; rights already used (e.g. DCSync) cannot be taken back.",
	},
	"member": {
		Name: "Group membership change", Attack: "T1098.007", Reversible: true,
		Note: "Rollback removes the member; existing logon sessions keep the old group token until logoff.",
	},
	"useraccountcontrol": {
		Name: "userAccountControl change (e.g. AS-REP roasting, delegation)", Attack: "T1558.004", Reversible: true,
	},
	"userprincipalname": {
		Name: "UPN change (AD CS ESC9/ESC10/ESC16 spoofing)", Attack: "T1649", Reversible: true,
		Note: "Rollback restores the UPN; a certificate issued meanwhile stays valid until revoked.",
	},
	"dnshostname": {
		Name: "dNSHostName change (AD CS ESC / Certifried)", Attack: "T1649", Reversible: true,
		Note: "Rollback restores the name; a certificate issued meanwhile stays valid until revoked.",
	},
	"mspki-certificate-name-flag": {Name: "Certificate template change (AD CS ESC4)", Attack: "T1649", Reversible: true},
	"mspki-enrollment-flag":       {Name: "Certificate template change (AD CS ESC4)", Attack: "T1649", Reversible: true},
	"mspki-ra-signature":          {Name: "Certificate template change (AD CS ESC4)", Attack: "T1649", Reversible: true},
	"pkiextendedkeyusage":         {Name: "Certificate template change (AD CS ESC4)", Attack: "T1649", Reversible: true},
	"mspki-certificate-application-policy": {
		Name: "Certificate template change (AD CS ESC4)", Attack: "T1649", Reversible: true,
	},
	"gplink": {Name: "GPO link change", Attack: "T1484.001", Reversible: true},
	"gpcfilesyspath": {
		Name: "GPO file path change", Attack: "T1484.001", Reversible: true,
		Note: "Rollback restores the attribute only; files written to SYSVOL are outside LDAP and are not tracked.",
	},
	"scriptpath":               {Name: "Logon script change", Attack: "T1037.003", Reversible: true},
	"msds-allowedtodelegateto": {Name: "Constrained delegation change", Attack: "T1098", Reversible: true},
	"altsecurityidentities": {
		Name: "Certificate mapping change (AD CS ESC14)", Attack: "T1649", Reversible: true,
	},
	"unicodepwd": {
		Name: "Password reset", Attack: "T1098", Reversible: false,
		Note: "Passwords are write-only in AD, so the old password cannot be read or restored. Reset it with the client.",
	},
	"userpassword": {
		Name: "Password reset", Attack: "T1098", Reversible: false,
		Note: "Passwords are write-only in AD, so the old password cannot be read or restored. Reset it with the client.",
	},
}

// Lookup returns the technique for one attribute name.
func Lookup(attr string) (Technique, bool) {
	t, ok := byAttr[strings.ToLower(attr)]
	return t, ok
}

// Irreversible reports whether attr can never be restored from a read-back.
func Irreversible(attr string) bool {
	t, ok := Lookup(attr)
	return ok && !t.Reversible
}

// Classify names the technique for an intercepted write. For a Modify it
// uses the first attribute it recognises; for an Add it recognises a new
// computer account (machine account creation).
func Classify(op string, changes []journal.Modification, objectClasses []string) Technique {
	switch op {
	case journal.OpAdd:
		for _, oc := range objectClasses {
			if strings.EqualFold(oc, "computer") {
				return Technique{
					Name: "Machine account creation", Attack: "T1136.002", Reversible: true,
					Note: "Rollback deletes the account; tickets issued to it stay valid until they expire.",
				}
			}
		}
		for _, c := range changes {
			if t, ok := Lookup(c.Attr); ok && !t.Reversible {
				return t
			}
		}
		return Technique{Name: "Object creation", Attack: "T1136.002", Reversible: true}
	case journal.OpDelete:
		return Technique{
			Name: "Object deletion", Attack: "T1485", Reversible: true,
			Note: "Rollback re-creates the object from its before-image, but with a new objectGUID and objectSid; " +
				"use the AD Recycle Bin to restore the original identity.",
		}
	case journal.OpModifyDN:
		return Technique{Name: "Object rename or move", Reversible: true}
	}
	// A password reset dominates: it is the one change rollback cannot undo.
	for _, c := range changes {
		if Irreversible(c.Attr) {
			t, _ := Lookup(c.Attr)
			return t
		}
	}
	for _, c := range changes {
		if t, ok := Lookup(c.Attr); ok {
			return t
		}
	}
	return Unknown
}
