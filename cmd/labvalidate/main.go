// Command labvalidate drives ADRewind against a real Samba AD DC (see lab/):
// it runs the proxy in front of the DC, performs several attack-style writes
// through it with an LDAP client (as a tool would), then rolls each change
// back and confirms by reading the REAL directory that it is gone. It is a
// lab harness, not part of the shipped proxy.
//
// Connection defaults match lab/ and can be overridden with environment
// variables: ADR_DC, ADR_BASE, ADR_USER, ADR_PASS.
package main

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/hiiamyash/adrewind/internal/directory"
	"github.com/hiiamyash/adrewind/internal/journal"
	"github.com/hiiamyash/adrewind/internal/proxy"
	"github.com/hiiamyash/adrewind/internal/rollback"
)

var (
	dcURL    = cmp.Or(os.Getenv("ADR_DC"), "ldap://127.0.0.1:13389")
	baseDN   = cmp.Or(os.Getenv("ADR_BASE"), "DC=LAB,DC=LOCAL")
	adminDN  = cmp.Or(os.Getenv("ADR_USER"), "Administrator@LAB.LOCAL")
	adminPwd = cmp.Or(os.Getenv("ADR_PASS"), "P@ssw0rd123!")
)

const rbcdAttr = "msDS-AllowedToActOnBehalfOfOtherIdentity"

var pass, fail int

func check(name string, cond bool, detail string) {
	if cond {
		pass++
		fmt.Printf("  PASS  %s\n", name)
	} else {
		fail++
		fmt.Printf("  FAIL  %s  -- %s\n", name, detail)
	}
}

func cfg() directory.Config {
	return directory.Config{URL: dcURL, Username: adminDN, Password: adminPwd}
}

func main() {
	fmt.Println("ADRewind real-DC validation against Samba AD (LAB.LOCAL)")

	// Proxy with a real capture connection to the DC.
	capture, err := directory.Connect(cfg())
	must("capture connect", err)
	defer capture.Close()

	j, err := journal.Open(filepath.Join(os.TempDir(), "adrewind-lab.jsonl"), journal.WithOperator("labvalidate"))
	must("journal open", err)

	p := &proxy.Proxy{
		Listen: "127.0.0.1:0", Target: dcURL, Journal: j, Capture: capture,
		Client: "labvalidate", Logf: func(string, ...any) {},
	}
	must("proxy start", p.Start())
	go p.Serve() //nolint:errcheck
	defer p.Close()
	time.Sleep(200 * time.Millisecond)

	// LDAP client pointed at the proxy, simple bind as Administrator.
	c, err := ldap.DialURL("ldap://" + p.Addr())
	must("client dial", err)
	must("client bind", c.Bind(adminDN, adminPwd))
	defer c.Close()

	compDN := "CN=ADRTEST,CN=Computers," + baseDN
	userDN := "CN=adrspn,CN=Users," + baseDN
	groupDN := "CN=adrgrp,CN=Users," + baseDN
	cleanup(capture, groupDN, userDN, compDN)

	// --- Test A: machine account creation (Add) + rollback (delete) ---
	add := ldap.NewAddRequest(compDN, nil)
	add.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user", "computer"})
	add.Attribute("sAMAccountName", []string{"ADRTEST$"})
	add.Attribute("userAccountControl", []string{"4098"}) // WORKSTATION_TRUST_ACCOUNT | ACCOUNTDISABLE
	if err := c.Add(add); err != nil {
		check("A: create computer via proxy", false, err.Error())
	} else {
		_, exists, _ := capture.Read(compDN, []string{"objectClass"})
		check("A: create computer via proxy", exists, "object not present on DC")
	}

	// --- Test B: group-membership change (privilege grant, T1098.007) ---
	// Create a test group and add the computer to it through the proxy.
	addG := ldap.NewAddRequest(groupDN, nil)
	addG.Attribute("objectClass", []string{"top", "group"})
	addG.Attribute("sAMAccountName", []string{"adrgrp"})
	_ = c.Add(addG)
	modM := ldap.NewModifyRequest(groupDN, nil)
	modM.Add("member", []string{compDN})
	if err := c.Modify(modM); err != nil {
		check("B: add group member via proxy", false, err.Error())
	} else {
		v, _, _ := capture.Read(groupDN, []string{"member"})
		check("B: add group member via proxy", len(v.Get("member")) == 1, "member not set on DC")
	}

	// --- Test C: SPN add on a fresh user (targeted Kerberoasting) ---
	addU := ldap.NewAddRequest(userDN, nil)
	addU.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user"})
	addU.Attribute("sAMAccountName", []string{"adrspn"})
	addU.Attribute("userAccountControl", []string{"514"}) // NORMAL_ACCOUNT | ACCOUNTDISABLE
	_ = c.Add(addU)
	modS := ldap.NewModifyRequest(userDN, nil)
	modS.Add("servicePrincipalName", []string{"ADR/kerberoast.lab.local"})
	if err := c.Modify(modS); err != nil {
		check("C: add SPN via proxy", false, err.Error())
	} else {
		v, _, _ := capture.Read(userDN, []string{"servicePrincipalName"})
		check("C: add SPN via proxy", len(v.Get("servicePrincipalName")) == 1, "SPN not set on DC")
	}

	// --- Test D: nTSecurityDescriptor read-with-SD-flags capture path ---
	// Prove the SD control works on real AD: capture reads the owner/DACL.
	sdVals, _, err := capture.Read(compDN, []string{"nTSecurityDescriptor"})
	check("D: read nTSecurityDescriptor with SD flags", err == nil && len(sdVals.Get("nTSecurityDescriptor")) == 1,
		fmt.Sprintf("err=%v len=%d", err, len(sdVals.Get("nTSecurityDescriptor"))))

	// --- Test E: a write the DC rejects must be recorded as rejected, not
	// applied. Samba refuses msDS-AllowedToActOnBehalfOfOtherIdentity over
	// LDAP ("can only be modified as system"); on Windows AD this succeeds.
	// Either way ADRewind must correlate the DC's answer correctly. ---
	modR := ldap.NewModifyRequest(compDN, nil)
	modR.Replace(rbcdAttr, []string{string([]byte{0x01, 0x00, 0x04, 0x80})})
	rbcdErr := c.Modify(modR)

	// Give the response goroutine a moment to record results.
	time.Sleep(300 * time.Millisecond)

	// Find the RBCD change and check its recorded status matches reality.
	changesNow, _ := j.Changes()
	var rbcdStatus string
	for _, ch := range changesNow {
		for _, m := range ch.Changes {
			if m.Attr == rbcdAttr {
				rbcdStatus = ch.Status
			}
		}
	}
	if rbcdErr != nil {
		check("E: DC-rejected write recorded as rejected", rbcdStatus == journal.StatusRejected,
			fmt.Sprintf("status=%q (DC err: %v)", rbcdStatus, rbcdErr))
	} else {
		check("E: DC-accepted write recorded as applied", rbcdStatus == journal.StatusApplied,
			fmt.Sprintf("status=%q", rbcdStatus))
	}

	// --- Rollback everything and verify against the real DC ---
	undo, err := directory.Connect(cfg())
	must("undo connect", err)
	defer undo.Close()
	results, err := rollback.Undo(undo, j, rollback.Options{})
	must("undo run", err)

	reverted := 0
	for _, r := range results {
		fmt.Printf("  undo %s [%s] %s -- %s\n", r.ChangeID, r.Outcome, r.Op, r.Detail)
		if r.Outcome == rollback.OutcomeReverted {
			reverted++
		}
	}
	check("F: all open changes reverted+verified", reverted == len(results) && len(results) > 0,
		fmt.Sprintf("%d/%d reverted", reverted, len(results)))

	// Independent confirmation on the real DC.
	vm, _, _ := undo.Read(groupDN, []string{"member"})
	check("G: group member gone on DC after rollback", len(vm.Get("member")) == 0, "member still present")
	vs, _, _ := undo.Read(userDN, []string{"servicePrincipalName"})
	check("H: SPN gone on DC after rollback", len(vs.Get("servicePrincipalName")) == 0, "SPN still present")
	_, compExists, _ := undo.Read(compDN, []string{"objectClass"})
	check("I: created computer deleted on DC after rollback", !compExists, "computer still present")

	check("J: journal intact (hash chain)", j.Verify() == nil, "verify failed")

	cleanup(undo, groupDN, userDN, compDN)
	fmt.Printf("\n%d passed, %d failed\n", pass, fail)
	if fail > 0 {
		os.Exit(1)
	}
}

func cleanup(d directory.Directory, dns ...string) {
	for _, dn := range dns {
		_ = d.Delete(dn)
	}
}

func must(what string, err error) {
	if err != nil {
		fmt.Printf("FATAL %s: %v\n", what, err)
		os.Exit(2)
	}
}
