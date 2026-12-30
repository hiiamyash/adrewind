package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/hiiamyash/adrewind/internal/journal"
)

func sample() []journal.Change {
	return []journal.Change{
		{Record: journal.Record{ChangeID: "C-1", Op: "modify", DN: "CN=a", Technique: "RBCD", Attack: "T1098"}, Status: journal.StatusReverted},
		{Record: journal.Record{ChangeID: "C-2", Op: "add", DN: "CN=b", Technique: "Machine account creation", Attack: "T1136.002"}, Status: journal.StatusApplied},
		{Record: journal.Record{ChangeID: "C-3", Op: "modify", DN: "CN=c", Technique: "Password reset"}, Status: journal.StatusAccepted},
	}
}

func input() Input {
	return Input{Engagement: "ACME", Changes: sample(), JournalIntact: true, Generated: time.Unix(0, 0).UTC()}
}

func TestRenderText(t *testing.T) {
	b, err := Render("text", input())
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"ACME", "NOT CLEAN", "STILL OPEN", "RBCD", "T1098"} {
		if !strings.Contains(s, want) {
			t.Errorf("text report missing %q", want)
		}
	}
}

func TestRenderMarkdown(t *testing.T) {
	b, err := Render("md", input())
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "# ADRewind change report") || !strings.Contains(s, "| Change |") {
		t.Errorf("markdown report malformed:\n%s", s)
	}
}

func TestRenderJSON(t *testing.T) {
	b, err := Render("json", input())
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Clean   bool `json:"clean"`
		Summary struct {
			Total, Open, Reverted, Accepted int
		} `json:"summary"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if out.Clean {
		t.Errorf("clean should be false with an open change")
	}
	if out.Summary.Total != 3 || out.Summary.Open != 1 || out.Summary.Reverted != 1 || out.Summary.Accepted != 1 {
		t.Errorf("summary = %+v", out.Summary)
	}
}

func TestRenderUnknownFormat(t *testing.T) {
	if _, err := Render("pdf", input()); err == nil {
		t.Errorf("expected error for unknown format")
	}
}

func TestMarkdownEscapesPipes(t *testing.T) {
	in := input()
	in.Changes[0].RevertDetail = "value a|b changed"
	b, _ := Render("md", in)
	if bytes.Contains(b, []byte("a|b changed |")) {
		t.Errorf("pipe not escaped in markdown cell")
	}
}
