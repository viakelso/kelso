package approvals

import (
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/screen"
)

// Display escaping (04 Approver deception, 10 Outbound checks, OpenAPI "display-escaped"). Every text an approver
// reads comes from the request or the connector, so it is escaped with screen.EscapeForDisplay: hidden characters
// (zero-width, BiDi controls, tags, controls) and look-alike letters inside words that mix them with Latin ones
// become visible escapes such as \u{200B} and \u{0456}, in the convention the UI and CLI share.
//
// Single-line fields (summary, bind keys and values, risk notes, comments, result summaries) also escape newline
// and tab, so a value such as "main\nrepo: acme/api" can't render as an extra, legitimate-looking line. Only
// preview bodies (before, after, text) keep newlines and tabs.

// DisplayLine escapes s for a single-line field: screen.EscapeLine (EscapeForDisplay, plus newline as \u{000A} and
// tab as \u{0009}).
func DisplayLine(s string) (string, screen.DisplayReport) { return screen.EscapeLine(s) }

// DisplayText escapes a multi-line preview body: EscapeForDisplay, which keeps newline and tab.
func DisplayText(s string) (string, screen.DisplayReport) { return screen.EscapeForDisplay(s) }

// display escapes the fields of one approval view and notes, per field, what was made visible (Approval.Escapes),
// so a client can highlight those fields. Notes name fields and counts, never values.
type display struct{ notes []string }

func (d *display) note(field string, r screen.DisplayReport) {
	if !r.Flagged() {
		return
	}
	var parts []string
	if r.Hidden > 0 {
		parts = append(parts, fmt.Sprintf("%d hidden", r.Hidden))
	}
	if r.Confusables > 0 {
		parts = append(parts, fmt.Sprintf("%d confusable", r.Confusables))
	}
	d.notes = append(d.notes, field+": "+strings.Join(parts, ", "))
}

func (d *display) line(field, s string) string {
	out, r := DisplayLine(s)
	d.note(field, r)
	return out
}

func (d *display) text(field, s string) string {
	out, r := DisplayText(s)
	d.note(field, r)
	return out
}

// escapes returns the notes in a stable order, or nil.
func (d *display) escapes() []string {
	if len(d.notes) == 0 {
		return nil
	}
	slices.Sort(d.notes)
	return d.notes
}
