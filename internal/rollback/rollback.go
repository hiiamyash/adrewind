// Package rollback captures the state of an object before a write and,
// later, puts it back.
//
// The rules are strict on purpose:
//
//   - A change counts as undone only when a read-back matches the value
//     captured before the write. "The undo command succeeded" is not enough.
//   - Changes are undone newest first, so stacked changes to one attribute
//     unwind in the right order.
//   - If the object changed again after ADRewind's write (someone else edited
//     it), the rollback stops for that change instead of overwriting their
//     work, unless Force is set.
//   - Values that cannot be read (passwords) are never "restored"; the
//     change is reported as irreversible and must be accepted in writing.
package rollback

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/hiiamyash/adrewind/internal/classify"
	"github.com/hiiamyash/adrewind/internal/directory"
	"github.com/hiiamyash/adrewind/internal/journal"
)

// Encode turns raw values into the base64 form the journal stores.
func Encode(vals [][]byte) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = base64.StdEncoding.EncodeToString(v)
	}
	return out
}

// Decode turns journal values back into raw bytes.
func Decode(vals []string) ([][]byte, error) {
	out := make([][]byte, len(vals))
	for i, v := range vals {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, fmt.Errorf("journal value %d: %w", i, err)
		}
		out[i] = b
	}
	return out, nil
}

// touchedAttrs returns the distinct attributes a Modify changes, in order.
func touchedAttrs(changes []journal.Modification) []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range changes {
		k := strings.ToLower(c.Attr)
		if !seen[k] {
			seen[k] = true
			out = append(out, c.Attr)
		}
	}
	return out
}

// Capture reads the object a write is about to change and stores the
// before-image in r. It never fails the write: if the read fails, the
// before-image says so and the change is marked as not restorable.
func Capture(dir directory.Directory, r *journal.Record) {
	b := &journal.BeforeImage{}
	r.Before = b

	var (
		vals   directory.Values
		exists bool
		err    error
	)
	switch r.Op {
	case journal.OpModify:
		var readable []string
		for _, a := range touchedAttrs(r.Changes) {
			if !classify.Irreversible(a) {
				readable = append(readable, a)
			}
		}
		if len(readable) == 0 {
			_, exists, err = dir.Read(r.DN, []string{"objectClass"})
		} else {
			vals, exists, err = dir.Read(r.DN, readable)
		}
		if err == nil {
			b.Attrs = map[string][]string{}
			for _, a := range readable {
				// Record absent attributes too, as empty, so rollback knows
				// to remove a value that the write introduced.
				b.Attrs[a] = Encode(vals.Get(a))
			}
		}
	case journal.OpDelete:
		vals, exists, err = dir.Read(r.DN, nil)
		if err == nil && exists {
			b.Attrs = map[string][]string{}
			for k, v := range vals {
				b.Attrs[k] = Encode(v)
			}
		}
	case journal.OpAdd, journal.OpModifyDN:
		_, exists, err = dir.Read(r.DN, []string{"objectClass"})
	default:
		err = fmt.Errorf("unknown operation %q", r.Op)
	}
	if err != nil {
		b.Error = err.Error()
		return
	}
	b.Captured = true
	b.Existed = exists
}

// Outcome of one rollback step.
const (
	OutcomeReverted     = "reverted"     // undone and the read-back matched
	OutcomeAlready      = "already"      // already in its original state
	OutcomeConflict     = "conflict"     // changed again since; left alone
	OutcomeFailed       = "failed"       // the undo write or the read-back failed
	OutcomeIrreversible = "irreversible" // cannot be restored (e.g. password)
	OutcomeNoImage      = "no-image"     // no before-image was captured
	OutcomePlanned      = "planned"      // dry run: what would be done
)

// Result describes what happened to one change.
type Result struct {
	ChangeID  string `json:"change_id"`
	Op        string `json:"op"`
	DN        string `json:"dn"`
	Technique string `json:"technique"`
	Action    string `json:"action"`
	Outcome   string `json:"outcome"`
	Detail    string `json:"detail,omitempty"`
}

// Options control Undo.
type Options struct {
	// IDs limits the rollback to these change IDs. Empty means all open changes.
	IDs []string
	// DryRun computes and reports the plan without writing anything.
	DryRun bool
	// Force overwrites values that changed again after ADRewind's write.
	Force bool
}

// Undo rolls back open changes, newest first, and records every attempt in
// the journal. It returns one Result per change considered.
func Undo(dir directory.Directory, j *journal.Journal, opts Options) ([]Result, error) {
	changes, err := j.Changes()
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, id := range opts.IDs {
		want[id] = true
	}
	var todo []journal.Change
	found := map[string]bool{}
	for _, c := range changes {
		if len(want) > 0 && !want[c.ChangeID] {
			continue
		}
		found[c.ChangeID] = true
		if c.NeedsRollback() {
			todo = append(todo, c)
		}
	}
	for id := range want {
		if !found[id] {
			return nil, fmt.Errorf("no change with ID %s in the journal", id)
		}
	}
	sort.SliceStable(todo, func(a, b int) bool { return todo[a].Seq > todo[b].Seq })

	var results []Result
	for _, c := range todo {
		res := undoOne(dir, c, opts)
		results = append(results, res)
		if opts.DryRun {
			continue
		}
		ok := res.Outcome == OutcomeReverted || res.Outcome == OutcomeAlready
		if _, err := j.Append(journal.Record{
			Type:     journal.TypeRevert,
			ChangeID: c.ChangeID,
			Success:  ok,
			Verified: ok,
			Detail:   res.Outcome + ": " + res.Detail,
		}); err != nil {
			return results, fmt.Errorf("journal: %w", err)
		}
	}
	return results, nil
}

func undoOne(dir directory.Directory, c journal.Change, opts Options) Result {
	res := Result{ChangeID: c.ChangeID, Op: c.Op, DN: c.DN, Technique: c.Technique}
	if c.Before == nil || !c.Before.Captured {
		res.Outcome = OutcomeNoImage
		res.Detail = "no before-image was captured"
		if c.Before != nil && c.Before.Error != "" {
			res.Detail += " (" + c.Before.Error + ")"
		}
		res.Detail += "; restore this object by hand"
		return res
	}
	switch c.Op {
	case journal.OpModify:
		return undoModify(dir, c, opts, res)
	case journal.OpAdd:
		return undoAdd(dir, c, opts, res)
	case journal.OpDelete:
		return undoDelete(dir, c, opts, res)
	case journal.OpModifyDN:
		return undoModifyDN(dir, c, opts, res)
	}
	res.Outcome = OutcomeFailed
	res.Detail = "unknown operation " + c.Op
	return res
}

// --- value-set helpers ---

func sameSet(a, b [][]byte, fold bool) bool {
	if len(a) != len(b) {
		return false
	}
	used := make([]bool, len(b))
outer:
	for _, x := range a {
		for i, y := range b {
			if used[i] {
				continue
			}
			if bytes.Equal(x, y) || (fold && bytes.EqualFold(x, y)) {
				used[i] = true
				continue outer
			}
		}
		return false
	}
	return true
}

func remove(vals [][]byte, v []byte) [][]byte {
	for i := range vals {
		if bytes.EqualFold(vals[i], v) {
			return append(vals[:i:i], vals[i+1:]...)
		}
	}
	return vals
}

// applyMods computes the value set the write should have produced.
func applyMods(before [][]byte, attr string, mods []journal.Modification) ([][]byte, error) {
	cur := append([][]byte(nil), before...)
	for _, m := range mods {
		if !strings.EqualFold(m.Attr, attr) {
			continue
		}
		vals, err := Decode(m.Values)
		if err != nil {
			return nil, err
		}
		switch m.Op {
		case "add":
			cur = append(cur, vals...)
		case "delete":
			if len(vals) == 0 {
				cur = nil
			}
			for _, v := range vals {
				cur = remove(cur, v)
			}
		case "replace":
			cur = append([][]byte(nil), vals...)
		}
	}
	return cur, nil
}

// canonicalised lists attributes the server rewrites on store, so the value
// read back may differ from the value written even with no one else
// involved. Drift checks skip them; the read-back check still applies,
// because it compares against what the server itself returned before.
var canonicalised = map[string]bool{
	"ntsecuritydescriptor":                     true,
	"msds-allowedtoactonbehalfofotheridentity": true,
}

func beforeOf(c journal.Change, attr string) ([][]byte, error) {
	for k, v := range c.Before.Attrs {
		if strings.EqualFold(k, attr) {
			return Decode(v)
		}
	}
	return nil, nil
}

func undoModify(dir directory.Directory, c journal.Change, opts Options, res Result) Result {
	if !c.Before.Existed {
		res.Outcome = OutcomeAlready
		res.Detail = "object did not exist, so the write could not have applied"
		return res
	}
	attrs := touchedAttrs(c.Changes)
	var readable, lost []string
	for _, a := range attrs {
		if classify.Irreversible(a) {
			lost = append(lost, a)
		} else {
			readable = append(readable, a)
		}
	}
	res.Action = "restore " + strings.Join(readable, ", ")
	if len(readable) == 0 {
		res.Outcome = OutcomeIrreversible
		res.Detail = strings.Join(lost, ", ") + " cannot be read back, so the old value is unknown; " +
			"have the client reset it, then run `adrewind accept`"
		return res
	}

	cur, exists, err := dir.Read(c.DN, readable)
	if err != nil {
		res.Outcome = OutcomeFailed
		res.Detail = "read current state: " + err.Error()
		return res
	}
	if !exists {
		res.Outcome = OutcomeConflict
		res.Detail = "object no longer exists (deleted or renamed since)"
		return res
	}

	var mods []directory.Mod
	var drift []string
	for _, a := range readable {
		before, err := beforeOf(c, a)
		if err != nil {
			res.Outcome = OutcomeFailed
			res.Detail = err.Error()
			return res
		}
		now := cur.Get(a)
		if sameSet(now, before, false) {
			continue // this attribute is already back
		}
		after, err := applyMods(before, a, c.Changes)
		if err != nil {
			res.Outcome = OutcomeFailed
			res.Detail = err.Error()
			return res
		}
		if !sameSet(now, after, true) && !canonicalised[strings.ToLower(a)] {
			drift = append(drift, a)
		}
		mods = append(mods, directory.Mod{Op: "replace", Attr: a, Values: before})
	}

	if len(mods) == 0 {
		res.Outcome = OutcomeAlready
		res.Detail = "attributes already hold their original values"
		return withLost(res, lost)
	}
	if len(drift) > 0 && !opts.Force {
		res.Outcome = OutcomeConflict
		res.Detail = strings.Join(drift, ", ") + " changed again after this write; " +
			"not overwriting someone else's change (use --force to restore anyway)"
		return res
	}
	if opts.DryRun {
		res.Outcome = OutcomePlanned
		res.Detail = fmt.Sprintf("replace %d attribute(s) with their captured values", len(mods))
		return withLost(res, lost)
	}
	if err := dir.Modify(c.DN, mods); err != nil {
		res.Outcome = OutcomeFailed
		res.Detail = "undo write: " + err.Error()
		return res
	}

	// Read back: undone only if every attribute matches its before-image.
	check, _, err := dir.Read(c.DN, readable)
	if err != nil {
		res.Outcome = OutcomeFailed
		res.Detail = "read-back: " + err.Error()
		return res
	}
	for _, m := range mods {
		if !sameSet(check.Get(m.Attr), m.Values, true) {
			res.Outcome = OutcomeFailed
			res.Detail = "read-back mismatch on " + m.Attr
			return res
		}
	}
	res.Outcome = OutcomeReverted
	res.Detail = "read-back matches the before-image"
	return withLost(res, lost)
}

// withLost notes attributes that were changed alongside but cannot be restored.
func withLost(res Result, lost []string) Result {
	if len(lost) > 0 {
		res.Detail += "; NOT restored (write-only): " + strings.Join(lost, ", ")
	}
	return res
}

func undoAdd(dir directory.Directory, c journal.Change, opts Options, res Result) Result {
	res.Action = "delete created object"
	if c.Before.Existed {
		res.Outcome = OutcomeAlready
		res.Detail = "object existed before, so the add could not have created it; nothing to delete"
		return res
	}
	_, exists, err := dir.Read(c.DN, []string{"objectClass"})
	if err != nil {
		res.Outcome = OutcomeFailed
		res.Detail = "read current state: " + err.Error()
		return res
	}
	if !exists {
		res.Outcome = OutcomeAlready
		res.Detail = "object is already gone"
		return res
	}
	if opts.DryRun {
		res.Outcome = OutcomePlanned
		res.Detail = "delete " + c.DN
		return res
	}
	if err := dir.Delete(c.DN); err != nil {
		res.Outcome = OutcomeFailed
		res.Detail = "undo write: " + err.Error()
		var re *directory.ResultError
		if errors.As(err, &re) && re.Code == directory.CodeNotAllowedOnNonLeaf {
			res.Detail += " (objects were created under it; undo those first)"
		}
		return res
	}
	_, exists, err = dir.Read(c.DN, []string{"objectClass"})
	if err != nil || exists {
		res.Outcome = OutcomeFailed
		res.Detail = "read-back: object still present"
		if err != nil {
			res.Detail = "read-back: " + err.Error()
		}
		return res
	}
	res.Outcome = OutcomeReverted
	res.Detail = "read-back confirms the object is gone"
	return res
}

// notSettable lists attributes AD maintains itself and refuses on an Add,
// so they are left out when an object is re-created.
var notSettable = map[string]bool{
	"objectguid": true, "objectsid": true, "distinguishedname": true, "name": true,
	"whencreated": true, "whenchanged": true, "usncreated": true, "usnchanged": true,
	"instancetype": true, "objectcategory": true, "dscorepropagationdata": true,
	"samaccounttype": true, "pwdlastset": true, "lastlogon": true, "lastlogontimestamp": true,
	"lastlogoff": true, "logoncount": true, "badpwdcount": true, "badpasswordtime": true,
	"iscriticalsystemobject": true, "primarygroupid": true, "memberof": true,
	"replpropertymetadata": true, "msds-replattributemetadata": true, "accountexpires": true,
	"codepage": true, "countrycode": true, "ntsecuritydescriptor": true,
}

func undoDelete(dir directory.Directory, c journal.Change, opts Options, res Result) Result {
	res.Action = "re-create deleted object"
	if !c.Before.Existed {
		res.Outcome = OutcomeAlready
		res.Detail = "object did not exist, so the delete could not have removed it"
		return res
	}
	_, exists, err := dir.Read(c.DN, []string{"objectClass"})
	if err != nil {
		res.Outcome = OutcomeFailed
		res.Detail = "read current state: " + err.Error()
		return res
	}
	if exists {
		res.Outcome = OutcomeConflict
		res.Detail = "an object with this DN exists again; not replacing it"
		return res
	}
	attrs := directory.Values{}
	var skipped []string
	for k, v := range c.Before.Attrs {
		if notSettable[strings.ToLower(k)] {
			skipped = append(skipped, k)
			continue
		}
		vals, err := Decode(v)
		if err != nil {
			res.Outcome = OutcomeFailed
			res.Detail = err.Error()
			return res
		}
		attrs[k] = vals
	}
	sort.Strings(skipped)
	note := "re-created with a new identity (new objectGUID/objectSid); use the AD Recycle Bin to keep the original"
	if opts.DryRun {
		res.Outcome = OutcomePlanned
		res.Detail = fmt.Sprintf("add %s with %d attribute(s); %s", c.DN, len(attrs), note)
		return res
	}
	if err := dir.Add(c.DN, attrs); err != nil {
		res.Outcome = OutcomeFailed
		res.Detail = "undo write: " + err.Error()
		return res
	}
	names := make([]string, 0, len(attrs))
	for k := range attrs {
		names = append(names, k)
	}
	check, ok, err := dir.Read(c.DN, names)
	if err != nil || !ok {
		res.Outcome = OutcomeFailed
		res.Detail = "read-back: object not found after re-create"
		return res
	}
	for k, v := range attrs {
		if !sameSet(check.Get(k), v, true) {
			res.Outcome = OutcomeFailed
			res.Detail = "read-back mismatch on " + k
			return res
		}
	}
	res.Outcome = OutcomeReverted
	res.Detail = "read-back matches the before-image; " + note
	return res
}

func undoModifyDN(dir directory.Directory, c journal.Change, opts Options, res Result) Result {
	oldRDN, oldParent := directory.SplitDN(c.DN)
	parent := oldParent
	if c.NewSuperior != "" {
		parent = c.NewSuperior
	}
	curDN := directory.JoinDN(c.NewRDN, parent)
	res.Action = "rename " + curDN + " back to " + c.DN

	if !c.Before.Existed {
		res.Outcome = OutcomeAlready
		res.Detail = "object did not exist, so the rename could not have applied"
		return res
	}
	_, oldThere, err := dir.Read(c.DN, []string{"objectClass"})
	if err != nil {
		res.Outcome = OutcomeFailed
		res.Detail = "read current state: " + err.Error()
		return res
	}
	_, curThere, err := dir.Read(curDN, []string{"objectClass"})
	if err != nil {
		res.Outcome = OutcomeFailed
		res.Detail = "read current state: " + err.Error()
		return res
	}
	if oldThere && (!curThere || directory.EqualDN(curDN, c.DN)) {
		res.Outcome = OutcomeAlready
		res.Detail = "object is already at its original DN"
		return res
	}
	if !curThere {
		res.Outcome = OutcomeConflict
		res.Detail = "object is at neither its original nor its new DN (moved again since)"
		return res
	}
	if oldThere {
		res.Outcome = OutcomeConflict
		res.Detail = "another object now holds the original DN"
		return res
	}
	newSup := ""
	if c.NewSuperior != "" {
		newSup = oldParent
	}
	if opts.DryRun {
		res.Outcome = OutcomePlanned
		res.Detail = res.Action
		return res
	}
	if err := dir.ModifyDN(curDN, oldRDN, true, newSup); err != nil {
		res.Outcome = OutcomeFailed
		res.Detail = "undo write: " + err.Error()
		return res
	}
	_, back, err := dir.Read(c.DN, []string{"objectClass"})
	if err != nil || !back {
		res.Outcome = OutcomeFailed
		res.Detail = "read-back: object not at its original DN"
		return res
	}
	res.Outcome = OutcomeReverted
	res.Detail = "read-back confirms the original DN"
	return res
}

// Accept records that an open change is left in place on purpose (for
// example a password the client has since reset). The reason is required.
func Accept(j *journal.Journal, id, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return errors.New("a reason is required")
	}
	changes, err := j.Changes()
	if err != nil {
		return err
	}
	for _, c := range changes {
		if c.ChangeID == id {
			if !c.NeedsRollback() {
				return fmt.Errorf("%s is %s; nothing to accept", id, c.Status)
			}
			_, err := j.Append(journal.Record{Type: journal.TypeAccept, ChangeID: id, Detail: reason})
			return err
		}
	}
	return fmt.Errorf("no change with ID %s in the journal", id)
}
