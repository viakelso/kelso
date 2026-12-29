package kit_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// TestSameTime: if_updated_at compares instants, so the caller may send any RFC 3339 spelling of the time it read
// (fractions, offsets, Jira's +0000), and text that isn't a time only matches itself.
func TestSameTime(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"2026-01-15T09:30:00Z", "2026-01-15T09:30:00Z", true},
		{"2026-01-15T09:30:00.000Z", "2026-01-15T09:30:00Z", true},
		{"2026-01-15T10:30:00+01:00", "2026-01-15T09:30:00Z", true},
		{"2026-01-15T09:30:00.000+0000", "2026-01-15T09:30:00Z", true},
		{"2026-01-15T09:30:01Z", "2026-01-15T09:30:00Z", false},
		{"yesterday", "2026-01-15T09:30:00Z", false},
		{"", "2026-01-15T09:30:00Z", false},
	} {
		if got := kit.SameTime(c.a, c.b); got != c.want {
			t.Errorf("SameTime(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// TestCheckUnchanged: no if_updated_at checks nothing; another time is conflict, a service error class.
func TestCheckUnchanged(t *testing.T) {
	if err := kit.CheckUnchanged("", "2026-01-15T09:30:00Z"); err != nil {
		t.Error(err)
	}
	if err := kit.CheckUnchanged("2026-01-15T09:30:00Z", "2026-01-15T09:30:00.000Z"); err != nil {
		t.Error(err)
	}
	var e *kit.Error
	if err := kit.CheckUnchanged("2026-01-14T09:30:00Z", "2026-01-15T09:30:00.000+0100"); !errors.As(err, &e) || e.Class != kit.ErrConflict ||
		!strings.Contains(e.Reason, "last updated at 2026-01-15T08:30:00Z") {
		t.Errorf("changed item: %v %q", err, e.Reason)
	}
}

// TestFieldsPreview: one line per field in Before and After, a field not read says so instead of showing a value,
// and Text is the head alone, so the statement doesn't list the changes twice.
func TestFieldsPreview(t *testing.T) {
	p := kit.FieldsPreview("Update X", []kit.FieldChange{
		{Name: "title", Before: `"a"`, After: `"b"`, Known: true},
		{Name: "estimate", After: "3"},
	})
	if p.Text != "Update X" || p.Before != "title: \"a\"\nestimate: (not read)" ||
		p.After != "title: \"b\"\nestimate: 3" {
		t.Errorf("%+v", p)
	}
}

// TestDecodeField: a field's value decodes into its type or is refused naming the member, never the value; null is
// told apart from absent.
func TestDecodeField(t *testing.T) {
	var s string
	if err := kit.DecodeField("title", json.RawMessage(`"x"`), &s, "a string"); err != nil || s != "x" {
		t.Errorf("%q %v", s, err)
	}
	var ce *kit.CallError
	if err := kit.DecodeField("title", json.RawMessage(`12`), &s, "a string"); !errors.As(err, &ce) || ce.Reason != "input.fields.title: a string" {
		t.Errorf("%v", err)
	}
	if !kit.IsNull(json.RawMessage(" null ")) || kit.IsNull(nil) || kit.IsNull(json.RawMessage(`"null"`)) {
		t.Error("IsNull")
	}
}

// TestUnknownRef: a not found answer to the read of an id a field names refuses the field, naming it; any other
// error stays as it is.
func TestUnknownRef(t *testing.T) {
	for _, nf := range []error{&kit.Error{Class: kit.ErrNotFound, Status: 404}, &kit.CallError{Code: problem.NotFound}} {
		var ce *kit.CallError
		err := kit.UnknownRef(nf, "milestone", "no milestone 9")
		if !errors.As(err, &ce) || ce.Code != problem.InvalidInput || ce.Reason != "input.fields.milestone: no milestone 9" {
			t.Fatalf("%v: %v", nf, err)
		}
	}
	other := &kit.Error{Class: kit.ErrTransient, Status: 502}
	if err := kit.UnknownRef(other, "milestone", "x"); !errors.Is(err, other) {
		t.Fatalf("other: %v", err)
	}
}
