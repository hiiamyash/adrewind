package journal

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func tmpJournal(t *testing.T, opts ...Option) (*Journal, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, err := Open(p, opts...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return j, p
}

func TestAppendAndReplay(t *testing.T) {
	j, _ := tmpJournal(t, WithOperator("alice"))
	id := NewChangeID()
	if _, err := j.Append(Record{Type: TypeChange, ChangeID: id, Op: OpModify, DN: "CN=x",
		Before: &BeforeImage{Captured: true, Existed: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Append(Record{Type: TypeResult, ChangeID: id, Success: true, ResultCode: 0}); err != nil {
		t.Fatal(err)
	}
	changes, err := j.Changes()
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 {
		t.Fatalf("got %d changes, want 1", len(changes))
	}
	if changes[0].Status != StatusApplied {
		t.Errorf("status = %s, want applied", changes[0].Status)
	}
	if changes[0].Operator != "alice" {
		t.Errorf("operator = %q, want alice", changes[0].Operator)
	}
	if !changes[0].NeedsRollback() {
		t.Errorf("applied change should need rollback")
	}
}

func TestReplayStatuses(t *testing.T) {
	cases := []struct {
		name string
		recs []Record
		want string
	}{
		{"pending", []Record{{Type: TypeChange, ChangeID: "C-1"}}, StatusPending},
		{"applied", []Record{{Type: TypeChange, ChangeID: "C-1"}, {Type: TypeResult, ChangeID: "C-1", Success: true}}, StatusApplied},
		{"rejected", []Record{{Type: TypeChange, ChangeID: "C-1"}, {Type: TypeResult, ChangeID: "C-1", Success: false, ResultCode: 50}}, StatusRejected},
		{"reverted", []Record{{Type: TypeChange, ChangeID: "C-1"}, {Type: TypeResult, ChangeID: "C-1", Success: true}, {Type: TypeRevert, ChangeID: "C-1", Success: true, Verified: true}}, StatusReverted},
		{"revert-failed", []Record{{Type: TypeChange, ChangeID: "C-1"}, {Type: TypeResult, ChangeID: "C-1", Success: true}, {Type: TypeRevert, ChangeID: "C-1", Success: false}}, StatusRevertFailed},
		{"accepted", []Record{{Type: TypeChange, ChangeID: "C-1"}, {Type: TypeResult, ChangeID: "C-1", Success: true}, {Type: TypeAccept, ChangeID: "C-1", Detail: "client reset it"}}, StatusAccepted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Replay(tc.recs)
			if len(got) != 1 {
				t.Fatalf("got %d changes", len(got))
			}
			if got[0].Status != tc.want {
				t.Errorf("status = %s, want %s", got[0].Status, tc.want)
			}
		})
	}
}

func TestPersistsAcrossReopen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	j.Append(Record{Type: TypeChange, ChangeID: "C-1"})
	j.Append(Record{Type: TypeChange, ChangeID: "C-2"})

	j2, err := Open(p) // reopen: new records must continue the chain
	if err != nil {
		t.Fatal(err)
	}
	r, err := j2.Append(Record{Type: TypeChange, ChangeID: "C-3"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Seq != 3 {
		t.Errorf("seq after reopen = %d, want 3", r.Seq)
	}
	if err := j2.Verify(); err != nil {
		t.Errorf("Verify after reopen: %v", err)
	}
}

func TestVerifyDetectsTamper(t *testing.T) {
	j, p := tmpJournal(t)
	for i := 0; i < 3; i++ {
		j.Append(Record{Type: TypeChange, ChangeID: NewChangeID()})
	}
	if err := j.Verify(); err != nil {
		t.Fatalf("clean journal should verify: %v", err)
	}

	data, _ := os.ReadFile(p)
	// Flip a byte in the middle line's content.
	altered := make([]byte, len(data))
	copy(altered, data)
	for i := len(altered) / 2; i < len(altered); i++ {
		if altered[i] == 'C' {
			altered[i] = 'D'
			break
		}
	}
	os.WriteFile(p, altered, 0o600)
	if err := j.Verify(); err == nil {
		t.Errorf("Verify should reject an altered line")
	}
}

func TestVerifyDetectsDeletedLine(t *testing.T) {
	j, p := tmpJournal(t)
	j.Append(Record{Type: TypeChange, ChangeID: "C-1"})
	j.Append(Record{Type: TypeChange, ChangeID: "C-2"})
	j.Append(Record{Type: TypeChange, ChangeID: "C-3"})

	data, _ := os.ReadFile(p)
	lines := splitLines(data)
	// Drop the middle line.
	kept := append(lines[:1], lines[2:]...)
	os.WriteFile(p, joinLines(kept), 0o600)
	if err := j.Verify(); err == nil {
		t.Errorf("Verify should reject a journal with a removed line")
	}
}

func TestEncryptionRoundTrip(t *testing.T) {
	key, _ := GenerateKey()
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, err := Open(p, WithKey(key))
	if err != nil {
		t.Fatal(err)
	}
	j.Append(Record{Type: TypeChange, ChangeID: "C-1", DN: "CN=secret",
		Before: &BeforeImage{Captured: true, Attrs: map[string][]string{"unicodePwd": {"c2VjcmV0"}}}})

	raw, _ := os.ReadFile(p)
	if containsPlain(raw, "secret") {
		t.Errorf("encrypted journal leaked plaintext")
	}

	j2, err := Open(p, WithKey(key))
	if err != nil {
		t.Fatal(err)
	}
	changes, err := j2.Changes()
	if err != nil {
		t.Fatalf("read with key: %v", err)
	}
	if len(changes) != 1 || changes[0].DN != "CN=secret" {
		t.Errorf("round trip lost data: %+v", changes)
	}
	if err := j2.Verify(); err != nil {
		t.Errorf("encrypted journal should verify: %v", err)
	}
}

func TestWrongKeyRejected(t *testing.T) {
	key, _ := GenerateKey()
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, _ := Open(p, WithKey(key))
	j.Append(Record{Type: TypeChange, ChangeID: "C-1"})

	other, _ := GenerateKey()
	if _, err := Open(p, WithKey(other)); err == nil {
		t.Errorf("opening with the wrong key should fail")
	}
	if _, err := Open(p); err == nil { // no key
		t.Errorf("opening an encrypted journal with no key should fail")
	}
}

func TestClockUsed(t *testing.T) {
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	j, _ := tmpJournal(t, WithClock(func() time.Time { return fixed }))
	r, _ := j.Append(Record{Type: TypeChange, ChangeID: "C-1"})
	if !r.Time.Equal(fixed) {
		t.Errorf("time = %v, want %v", r.Time, fixed)
	}
}

// --- small helpers (avoid extra imports) ---

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			out = append(out, append([]byte{}, b[start:i+1]...))
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

func joinLines(lines [][]byte) []byte {
	var out []byte
	for _, l := range lines {
		out = append(out, l...)
	}
	return out
}

func containsPlain(haystack []byte, needle string) bool {
	n := []byte(needle)
	for i := 0; i+len(n) <= len(haystack); i++ {
		if string(haystack[i:i+len(n)]) == needle {
			return true
		}
	}
	return false
}
