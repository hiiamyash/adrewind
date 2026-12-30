// Package report turns a journal into an engagement deliverable: a change
// ledger the client can check, grouped by whether each change is cleaned up.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/hiiamyash/adrewind/internal/journal"
)

// Input is everything a report needs.
type Input struct {
	Engagement    string
	Changes       []journal.Change
	JournalIntact bool
	Generated     time.Time
}

// Summary counts changes by status.
type Summary struct {
	Total    int `json:"total"`
	Open     int `json:"open"`
	Reverted int `json:"reverted"`
	Accepted int `json:"accepted"`
	Rejected int `json:"rejected"`
}

// Clean reports whether nothing is left to roll back.
func (s Summary) Clean() bool { return s.Open == 0 }

func summarize(changes []journal.Change) Summary {
	var s Summary
	s.Total = len(changes)
	for _, c := range changes {
		switch c.Status {
		case journal.StatusReverted:
			s.Reverted++
		case journal.StatusAccepted:
			s.Accepted++
		case journal.StatusRejected:
			s.Rejected++
		default:
			if c.NeedsRollback() {
				s.Open++
			}
		}
	}
	return s
}

// techniqueCounts tallies changes by technique, most frequent first.
func techniqueCounts(changes []journal.Change) []struct {
	Technique string `json:"technique"`
	Attack    string `json:"attack,omitempty"`
	Count     int    `json:"count"`
} {
	type key struct{ t, a string }
	m := map[key]int{}
	for _, c := range changes {
		m[key{c.Technique, c.Attack}]++
	}
	var out []struct {
		Technique string `json:"technique"`
		Attack    string `json:"attack,omitempty"`
		Count     int    `json:"count"`
	}
	for k, n := range m {
		out = append(out, struct {
			Technique string `json:"technique"`
			Attack    string `json:"attack,omitempty"`
			Count     int    `json:"count"`
		}{k.t, k.a, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Technique < out[j].Technique
	})
	return out
}

// Render produces the report in the named format: "text", "md" or "json".
func Render(format string, in Input) ([]byte, error) {
	switch format {
	case "text", "":
		return renderText(in), nil
	case "md", "markdown":
		return renderMarkdown(in), nil
	case "json":
		return renderJSON(in)
	}
	return nil, fmt.Errorf("unknown report format %q (use text, md or json)", format)
}

func renderJSON(in Input) ([]byte, error) {
	type out struct {
		Engagement    string           `json:"engagement,omitempty"`
		Generated     time.Time        `json:"generated"`
		JournalIntact bool             `json:"journal_intact"`
		Clean         bool             `json:"clean"`
		Summary       Summary          `json:"summary"`
		Techniques    any              `json:"techniques"`
		Changes       []journal.Change `json:"changes"`
	}
	s := summarize(in.Changes)
	b, err := json.MarshalIndent(out{
		Engagement: in.Engagement, Generated: in.Generated, JournalIntact: in.JournalIntact,
		Clean: s.Clean(), Summary: s, Techniques: techniqueCounts(in.Changes), Changes: in.Changes,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func header(buf *bytes.Buffer, in Input, s Summary) {
	name := in.Engagement
	if name == "" {
		name = "(unnamed engagement)"
	}
	fmt.Fprintf(buf, "ADRewind change report\n")
	fmt.Fprintf(buf, "Engagement: %s\n", name)
	fmt.Fprintf(buf, "Generated:  %s\n", in.Generated.Format(time.RFC3339))
	intact := "INTACT (hash chain verified)"
	if !in.JournalIntact {
		intact = "TAMPERED OR CORRUPT - the hash chain does not verify"
	}
	fmt.Fprintf(buf, "Journal:    %s\n", intact)
	clean := "CLEAN - nothing left to roll back"
	if !s.Clean() {
		clean = fmt.Sprintf("NOT CLEAN - %d change(s) still open", s.Open)
	}
	fmt.Fprintf(buf, "State:      %s\n", clean)
	fmt.Fprintf(buf, "Totals:     %d changes; %d open, %d reverted, %d accepted, %d rejected by DC\n",
		s.Total, s.Open, s.Reverted, s.Accepted, s.Rejected)
}

func renderText(in Input) []byte {
	var b bytes.Buffer
	s := summarize(in.Changes)
	header(&b, in, s)

	b.WriteString("\nTechniques observed:\n")
	tc := techniqueCounts(in.Changes)
	if len(tc) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, t := range tc {
		att := ""
		if t.Attack != "" {
			att = " [ATT&CK " + t.Attack + "]"
		}
		fmt.Fprintf(&b, "  %3d  %s%s\n", t.Count, t.Technique, att)
	}

	writeGroup := func(title string, pick func(journal.Change) bool) {
		var rows []journal.Change
		for _, c := range in.Changes {
			if pick(c) {
				rows = append(rows, c)
			}
		}
		if len(rows) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n%s (%d):\n", title, len(rows))
		for _, c := range rows {
			fmt.Fprintf(&b, "  %s  %-8s %s\n", c.ChangeID, c.Op, c.DN)
			fmt.Fprintf(&b, "      technique: %s\n", c.Technique)
			if c.RevertDetail != "" {
				fmt.Fprintf(&b, "      %s\n", c.RevertDetail)
			}
		}
	}
	writeGroup("STILL OPEN - action required", func(c journal.Change) bool { return c.NeedsRollback() })
	writeGroup("Reverted and verified", func(c journal.Change) bool { return c.Status == journal.StatusReverted })
	writeGroup("Accepted (left in place on purpose)", func(c journal.Change) bool { return c.Status == journal.StatusAccepted })
	writeGroup("Rejected by the DC (no change made)", func(c journal.Change) bool { return c.Status == journal.StatusRejected })
	return b.Bytes()
}

func renderMarkdown(in Input) []byte {
	var b bytes.Buffer
	s := summarize(in.Changes)
	name := in.Engagement
	if name == "" {
		name = "(unnamed engagement)"
	}
	fmt.Fprintf(&b, "# ADRewind change report\n\n")
	fmt.Fprintf(&b, "**Engagement:** %s  \n", name)
	fmt.Fprintf(&b, "**Generated:** %s  \n", in.Generated.Format(time.RFC3339))
	intact := "✅ intact (hash chain verified)"
	if !in.JournalIntact {
		intact = "❌ **tampered or corrupt** — the hash chain does not verify"
	}
	fmt.Fprintf(&b, "**Journal:** %s  \n", intact)
	if s.Clean() {
		fmt.Fprintf(&b, "**State:** ✅ clean — nothing left to roll back\n\n")
	} else {
		fmt.Fprintf(&b, "**State:** ⚠️ **not clean** — %d change(s) still open\n\n", s.Open)
	}

	fmt.Fprintf(&b, "| | count |\n|---|---:|\n")
	fmt.Fprintf(&b, "| Total changes | %d |\n", s.Total)
	fmt.Fprintf(&b, "| Still open | %d |\n", s.Open)
	fmt.Fprintf(&b, "| Reverted & verified | %d |\n", s.Reverted)
	fmt.Fprintf(&b, "| Accepted | %d |\n", s.Accepted)
	fmt.Fprintf(&b, "| Rejected by DC | %d |\n\n", s.Rejected)

	fmt.Fprintf(&b, "## Techniques observed\n\n")
	tc := techniqueCounts(in.Changes)
	if len(tc) == 0 {
		fmt.Fprintf(&b, "_None._\n\n")
	} else {
		fmt.Fprintf(&b, "| Technique | ATT&CK | Count |\n|---|---|---:|\n")
		for _, t := range tc {
			fmt.Fprintf(&b, "| %s | %s | %d |\n", t.Technique, t.Attack, t.Count)
		}
		b.WriteString("\n")
	}

	fmt.Fprintf(&b, "## Changes\n\n")
	fmt.Fprintf(&b, "| Change | Status | Op | Technique | DN | Notes |\n|---|---|---|---|---|---|\n")
	for _, c := range in.Changes {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | `%s` | %s |\n",
			c.ChangeID, c.Status, c.Op, c.Technique, c.DN, mdEscape(c.RevertDetail))
	}
	b.WriteString("\n> Rollback restores directory state. It does not revoke credentials, Kerberos tickets or certificates obtained during the engagement; reset those with the client.\n")
	return b.Bytes()
}

func mdEscape(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r == '|' {
			out = append(out, '\\')
		}
		if r == '\n' {
			r = ' '
		}
		out = append(out, r)
	}
	return string(out)
}
