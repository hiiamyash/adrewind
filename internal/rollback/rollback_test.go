package rollback

import (
	"path/filepath"
	"testing"

	"github.com/hiiamyash/adrewind/internal/directory"
	"github.com/hiiamyash/adrewind/internal/journal"
)

func newJournal(t *testing.T) *journal.Journal {
	t.Helper()
	j, err := journal.Open(filepath.Join(t.TempDir(), "j.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func bval(s ...string) [][]byte {
	out := make([][]byte, len(s))
	for i, x := range s {
		out[i] = []byte(x)
	}
	return out
}

// record simulates what the proxy does: capture, journal the change, journal
// the result. It returns the change ID.
func record(t *testing.T, dir directory.Directory, j *journal.Journal, rec journal.Record, success bool) string {
	t.Helper()
	rec.Type = journal.TypeChange
	if rec.ChangeID == "" {
		rec.ChangeID = journal.NewChangeID()
	}
	Capture(dir, &rec)
	if _, err := j.Append(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Append(journal.Record{Type: journal.TypeResult, ChangeID: rec.ChangeID, Success: success}); err != nil {
		t.Fatal(err)
	}
	return rec.ChangeID
}

func mods(op, attr string, vals ...string) []journal.Modification {
	return []journal.Modification{{Op: op, Attr: attr, Values: Encode(bval(vals...))}}
}

func onlyResult(t *testing.T, results []Result) Result {
	t.Helper()
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1: %+v", len(results), results)
	}
	return results[0]
}

func TestUndoModifyReplace(t *testing.T) {
	dir := directory.NewFake()
	dir.Put("CN=ws01,DC=lab", directory.Values{"description": bval("original")})
	j := newJournal(t)

	// The proxy captures the before-image, then the attack write lands.
	rec := journal.Record{Op: journal.OpModify, DN: "CN=ws01,DC=lab", Changes: mods("replace", "description", "evil")}
	cid := record(t, dir, j, rec, true)
	dir.Modify("CN=ws01,DC=lab", []directory.Mod{{Op: "replace", Attr: "description", Values: bval("evil")}})

	results, err := Undo(dir, j, Options{IDs: []string{cid}})
	if err != nil {
		t.Fatal(err)
	}
	if r := onlyResult(t, results); r.Outcome != OutcomeReverted {
		t.Fatalf("outcome = %s (%s)", r.Outcome, r.Detail)
	}
	v, _, _ := dir.Read("CN=ws01,DC=lab", []string{"description"})
	if string(v.Get("description")[0]) != "original" {
		t.Errorf("not restored: %q", v.Get("description"))
	}
}

func TestUndoModifyRemovesAddedValue(t *testing.T) {
	dir := directory.NewFake()
	dir.Put("CN=ws01,DC=lab", directory.Values{}) // RBCD attr absent
	j := newJournal(t)
	const rbcd = "msDS-AllowedToActOnBehalfOfOtherIdentity"
	rec := journal.Record{Op: journal.OpModify, DN: "CN=ws01,DC=lab", Changes: mods("replace", rbcd, "SD")}
	cid := record(t, dir, j, rec, true)
	dir.Modify("CN=ws01,DC=lab", []directory.Mod{{Op: "replace", Attr: rbcd, Values: bval("SD")}})

	results, _ := Undo(dir, j, Options{IDs: []string{cid}})
	if r := onlyResult(t, results); r.Outcome != OutcomeReverted {
		t.Fatalf("outcome = %s (%s)", r.Outcome, r.Detail)
	}
	v, _, _ := dir.Read("CN=ws01,DC=lab", []string{rbcd})
	if len(v.Get(rbcd)) != 0 {
		t.Errorf("attribute should be gone, got %v", v.Get(rbcd))
	}
}

func TestUndoAddDeletesObject(t *testing.T) {
	dir := directory.NewFake()
	j := newJournal(t)
	rec := journal.Record{Op: journal.OpAdd, DN: "CN=evil,DC=lab",
		Changes: []journal.Modification{{Op: "add", Attr: "objectClass", Values: Encode(bval("computer"))}}}
	cid := record(t, dir, j, rec, true)
	dir.Add("CN=evil,DC=lab", directory.Values{"objectClass": bval("computer")})

	results, _ := Undo(dir, j, Options{IDs: []string{cid}})
	if r := onlyResult(t, results); r.Outcome != OutcomeReverted {
		t.Fatalf("outcome = %s (%s)", r.Outcome, r.Detail)
	}
	if _, ok, _ := dir.Read("CN=evil,DC=lab", nil); ok {
		t.Errorf("object should be deleted")
	}
}

func TestUndoDeleteRecreatesObject(t *testing.T) {
	dir := directory.NewFake()
	dir.Put("CN=victim,DC=lab", directory.Values{
		"objectClass": bval("user"), "description": bval("keep me"),
		"objectGUID": bval("rawguid"), // must be dropped on re-create
	})
	j := newJournal(t)
	rec := journal.Record{Op: journal.OpDelete, DN: "CN=victim,DC=lab"}
	cid := record(t, dir, j, rec, true)
	dir.Delete("CN=victim,DC=lab")

	results, _ := Undo(dir, j, Options{IDs: []string{cid}})
	if r := onlyResult(t, results); r.Outcome != OutcomeReverted {
		t.Fatalf("outcome = %s (%s)", r.Outcome, r.Detail)
	}
	v, ok, _ := dir.Read("CN=victim,DC=lab", nil)
	if !ok {
		t.Fatal("object not re-created")
	}
	if string(v.Get("description")[0]) != "keep me" {
		t.Errorf("description not restored: %v", v.Get("description"))
	}
	if len(v.Get("objectGUID")) != 0 {
		t.Errorf("objectGUID should not be re-set on an Add")
	}
}

func TestUndoModifyDNRenamesBack(t *testing.T) {
	dir := directory.NewFake()
	dir.Put("OU=o,DC=lab", directory.Values{"objectClass": bval("ou")})
	dir.Put("CN=a,OU=o,DC=lab", directory.Values{"cn": bval("a"), "objectClass": bval("user")})
	j := newJournal(t)
	rec := journal.Record{Op: journal.OpModifyDN, DN: "CN=a,OU=o,DC=lab", NewRDN: "CN=b", DeleteOldRDN: true}
	cid := record(t, dir, j, rec, true)
	dir.ModifyDN("CN=a,OU=o,DC=lab", "CN=b", true, "")

	results, _ := Undo(dir, j, Options{IDs: []string{cid}})
	if r := onlyResult(t, results); r.Outcome != OutcomeReverted {
		t.Fatalf("outcome = %s (%s)", r.Outcome, r.Detail)
	}
	if _, ok, _ := dir.Read("CN=a,OU=o,DC=lab", nil); !ok {
		t.Errorf("object not renamed back; entries=%v", dir.Entries())
	}
}

func TestUndoConflictWhenChangedAgain(t *testing.T) {
	dir := directory.NewFake()
	dir.Put("CN=ws01,DC=lab", directory.Values{"description": bval("original")})
	j := newJournal(t)
	rec := journal.Record{Op: journal.OpModify, DN: "CN=ws01,DC=lab", Changes: mods("replace", "description", "evil")}
	cid := record(t, dir, j, rec, true)
	dir.Modify("CN=ws01,DC=lab", []directory.Mod{{Op: "replace", Attr: "description", Values: bval("evil")}})
	// Someone else changes it afterwards.
	dir.Modify("CN=ws01,DC=lab", []directory.Mod{{Op: "replace", Attr: "description", Values: bval("legit new value")}})

	results, _ := Undo(dir, j, Options{IDs: []string{cid}})
	if r := onlyResult(t, results); r.Outcome != OutcomeConflict {
		t.Fatalf("outcome = %s (%s), want conflict", r.Outcome, r.Detail)
	}
	v, _, _ := dir.Read("CN=ws01,DC=lab", []string{"description"})
	if string(v.Get("description")[0]) != "legit new value" {
		t.Errorf("conflict rollback clobbered the newer value: %q", v.Get("description"))
	}

	// With --force it is restored anyway.
	results, _ = Undo(dir, j, Options{IDs: []string{cid}, Force: true})
	if r := onlyResult(t, results); r.Outcome != OutcomeReverted {
		t.Fatalf("force outcome = %s (%s)", r.Outcome, r.Detail)
	}
}

func TestUndoIrreversiblePassword(t *testing.T) {
	dir := directory.NewFake()
	dir.Put("CN=user,DC=lab", directory.Values{"description": bval("x")})
	j := newJournal(t)
	rec := journal.Record{Op: journal.OpModify, DN: "CN=user,DC=lab", Changes: mods("replace", "unicodePwd", "newpass")}
	cid := record(t, dir, j, rec, true)

	results, _ := Undo(dir, j, Options{IDs: []string{cid}})
	if r := onlyResult(t, results); r.Outcome != OutcomeIrreversible {
		t.Fatalf("outcome = %s (%s), want irreversible", r.Outcome, r.Detail)
	}
	// Status becomes revert-failed, so it still counts as open.
	changes, _ := j.Changes()
	if changes[0].Status != journal.StatusRevertFailed {
		t.Errorf("status = %s", changes[0].Status)
	}
	// Accept clears it with a reason.
	if err := Accept(j, cid, "client reset the password out of band"); err != nil {
		t.Fatal(err)
	}
	changes, _ = j.Changes()
	if changes[0].Status != journal.StatusAccepted {
		t.Errorf("status after accept = %s", changes[0].Status)
	}
	if changes[0].NeedsRollback() {
		t.Errorf("accepted change should not need rollback")
	}
}

func TestAcceptRequiresReason(t *testing.T) {
	dir := directory.NewFake()
	dir.Put("CN=u,DC=lab", directory.Values{"a": bval("1")})
	j := newJournal(t)
	cid := record(t, dir, j, journal.Record{Op: journal.OpModify, DN: "CN=u,DC=lab", Changes: mods("replace", "a", "2")}, true)
	if err := Accept(j, cid, "   "); err == nil {
		t.Errorf("accept should require a reason")
	}
}

func TestUndoNoImage(t *testing.T) {
	j := newJournal(t)
	// A change with a before-image that failed to capture.
	rec := journal.Record{Type: journal.TypeChange, ChangeID: "C-x", Op: journal.OpModify, DN: "CN=a",
		Changes: mods("replace", "description", "evil"), Before: &journal.BeforeImage{Captured: false, Error: "read timeout"}}
	j.Append(rec)
	j.Append(journal.Record{Type: journal.TypeResult, ChangeID: "C-x", Success: true})

	dir := directory.NewFake()
	results, _ := Undo(dir, j, Options{IDs: []string{"C-x"}})
	if r := onlyResult(t, results); r.Outcome != OutcomeNoImage {
		t.Fatalf("outcome = %s, want no-image", r.Outcome)
	}
}

func TestUndoNewestFirst(t *testing.T) {
	dir := directory.NewFake()
	dir.Put("CN=ws01,DC=lab", directory.Values{"description": bval("v0")})
	j := newJournal(t)

	// Two stacked replaces on the same attribute.
	id1 := record(t, dir, j, journal.Record{Op: journal.OpModify, DN: "CN=ws01,DC=lab", Changes: mods("replace", "description", "v1")}, true)
	dir.Modify("CN=ws01,DC=lab", []directory.Mod{{Op: "replace", Attr: "description", Values: bval("v1")}})
	id2 := record(t, dir, j, journal.Record{Op: journal.OpModify, DN: "CN=ws01,DC=lab", Changes: mods("replace", "description", "v2")}, true)
	dir.Modify("CN=ws01,DC=lab", []directory.Mod{{Op: "replace", Attr: "description", Values: bval("v2")}})

	results, err := Undo(dir, j, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results", len(results))
	}
	// Newest (id2) must be undone first.
	if results[0].ChangeID != id2 || results[1].ChangeID != id1 {
		t.Errorf("order = %s,%s want %s,%s", results[0].ChangeID, results[1].ChangeID, id2, id1)
	}
	v, _, _ := dir.Read("CN=ws01,DC=lab", []string{"description"})
	if string(v.Get("description")[0]) != "v0" {
		t.Errorf("final value = %q, want v0", v.Get("description"))
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	dir := directory.NewFake()
	dir.Put("CN=ws01,DC=lab", directory.Values{"description": bval("original")})
	j := newJournal(t)
	cid := record(t, dir, j, journal.Record{Op: journal.OpModify, DN: "CN=ws01,DC=lab", Changes: mods("replace", "description", "evil")}, true)
	dir.Modify("CN=ws01,DC=lab", []directory.Mod{{Op: "replace", Attr: "description", Values: bval("evil")}})

	results, _ := Undo(dir, j, Options{IDs: []string{cid}, DryRun: true})
	if r := onlyResult(t, results); r.Outcome != OutcomePlanned {
		t.Fatalf("outcome = %s, want planned", r.Outcome)
	}
	v, _, _ := dir.Read("CN=ws01,DC=lab", []string{"description"})
	if string(v.Get("description")[0]) != "evil" {
		t.Errorf("dry run changed the directory: %q", v.Get("description"))
	}
	// No TypeRevert record written on a dry run.
	changes, _ := j.Changes()
	if changes[0].Status != journal.StatusApplied {
		t.Errorf("dry run altered status to %s", changes[0].Status)
	}
}

func TestUnknownIDErrors(t *testing.T) {
	j := newJournal(t)
	dir := directory.NewFake()
	if _, err := Undo(dir, j, Options{IDs: []string{"C-nope"}}); err == nil {
		t.Errorf("expected error for unknown ID")
	}
}
