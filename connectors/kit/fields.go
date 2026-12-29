package kit

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
)

// Field updates (09 Field updates): one shape for the writes that set an item's fields on its service
// (atlassian.jira.issue.update, github.issue.update, gitlab.issue.update, linear.issue.update, notion.page.update).
// The input names the item, a fields object whose members are the service's own field names (a Jira field id, a
// Notion property's name or id) with the new value, null to clear the field, and if_updated_at, the item's
// last-update time as the caller read it (required, so the approval statement, which carries the input, pins the
// item as it was read). Each value is a json.RawMessage, so an absent member (left alone) and a null one (cleared)
// stay apart; the connector decodes each into the type the service takes and refuses the rest with invalid_input
// naming the member.
//
// The approval statement (Preview) lists the fields one per line, the value now and the value it gets
// (FieldsPreview), each id shown with the name a declared read gives it, so the statement says what is sent; a
// field the connector can't read cheaply shows only the new value. Run reads the item again and leaves fields that
// already have the value alone; when none differs it sends nothing and succeeds (natural idempotency: a retry of an
// update that went through), and only otherwise checks if_updated_at (CheckUnchanged) before the write. Fields that
// change who can read the item or whom it is attributed to (confidentiality, security levels, the reporter) are not
// among those an update sets: the ops refuse them.

// IsNull reports whether a field value is JSON null (clear the field).
func IsNull(v json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(v), []byte("null")) }

// FieldError refuses one member of a fields object before anything is sent: invalid_input naming input.fields.<name>
// and the rule. name is a member name the input schema or the service's own field list constrains; the value is
// never quoted.
func FieldError(name, rule string) *CallError {
	return &CallError{Code: problem.InvalidInput, Reason: "input.fields." + name + ": " + rule}
}

// UnknownRef maps the error of a declared read that looked up an id a field names (a milestone, a user, a page):
// when the service answered that the id doesn't exist or isn't visible (not_found), the field is refused with
// FieldError(name, rule), where rule names the id (an id the connector checked the shape of, never free text);
// any other error is returned as it is. The gateway passes such a refusal on as the call's invalid_input when the
// read's only failure was that answer, instead of a failed preview.
func UnknownRef(err error, name, rule string) error {
	var se *Error
	var ce *CallError
	if errors.As(err, &se) && se.Class == ErrNotFound || errors.As(err, &ce) && ce.Code == problem.NotFound {
		return FieldError(name, rule)
	}
	return err
}

// DecodeField decodes a field's value into out, refusing a value of another shape with FieldError(name, want).
func DecodeField(name string, v json.RawMessage, out any, want string) error {
	dec := json.NewDecoder(bytes.NewReader(v))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil || dec.More() {
		return FieldError(name, want)
	}
	return nil
}

// NoFields refuses a field update whose fields object names nothing.
func NoFields() *CallError {
	return &CallError{Code: problem.InvalidInput, Reason: "input.fields: name at least one field to set or clear"}
}

// CheckUnchanged refuses a field update whose if_updated_at (want) is not the item's last-update time now (have):
// conflict before anything is sent. Times compare as instants when both parse as RFC 3339, else as text; an empty
// want checks nothing (the field update ops' input schemas require one).
func CheckUnchanged(want, have string) error {
	if want == "" {
		return nil
	}
	if SameTime(want, have) {
		return nil
	}
	// The reason (the conflict's detail) says what moved: the item's last update as just read, when it is a time.
	reason := "the item changed since if_updated_at; read it again"
	if t, ok := ParseTime(have); ok {
		reason = "the item was last updated at " + t.UTC().Format(time.RFC3339Nano) + ", not at if_updated_at; read it again"
	}
	return &Error{Class: ErrConflict, Message: "the item changed since if_updated_at; read it again", Reason: reason}
}

// SameTime reports whether two timestamps name the same instant (RFC 3339, with or without fractions; Jira's
// +0000 offsets too), or are the same text.
func SameTime(a, b string) bool {
	if a == b {
		return true
	}
	ta, okA := ParseTime(a)
	tb, okB := ParseTime(b)
	return okA && okB && ta.Equal(tb)
}

// ParseTime parses a service timestamp: RFC 3339 (with or without fractions) or Jira's +0000 offsets.
func ParseTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// FieldChange is one field of an update as the approver sees it: its name, its value now and the value it gets,
// each already rendered for a preview line (quoted where it is service or caller text). Known is false when the
// connector doesn't read the field's current value; the line then shows the new value only.
type FieldChange struct {
	Name   string
	Before string
	After  string
	Known  bool
}

// FieldsPreview is the approval statement of a field update: head in Text, and one line per field in Before
// ("name: value now", or "name: (not read)" when the value now isn't read) and After ("name: new value"), in the
// order given. Every surface shows Before and After side by side, so Text doesn't repeat the lines.
func FieldsPreview(head string, changes []FieldChange) Preview {
	var before, after []string
	for _, c := range changes {
		b := c.Before
		if !c.Known {
			b = "(not read)"
		}
		before = append(before, c.Name+": "+b)
		after = append(after, c.Name+": "+c.After)
	}
	return Preview{Text: head, Before: strings.Join(before, "\n"), After: strings.Join(after, "\n")}
}
