package gen

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
)

// Request bodies the generated code would decode leniently but whose schema is closed and must be read exactly. This
// file is written by hand; make generate writes only the .gen.go files.

// ClientDecisionBodyError is a client decision body that isn't the one the schema takes. It is its own type so the
// API can tell it from other bodies' errors: the refusal is the app's decision refused, and audited as one.
type ClientDecisionBodyError struct{ Reason string }

func (e *ClientDecisionBodyError) Error() string { return e.Reason }

// UnmarshalJSON decodes a client decision (35 Client approvals) strictly: one object whose only member is decision, a
// non-empty string, spelled exactly. The schema is closed (additionalProperties: false); encoding/json would ignore
// another key and fold a case- or Unicode-variant spelling into decision. A refusal is a ClientDecisionBodyError.
func (b *DecideApprovalByClientJSONRequestBody) UnmarshalJSON(data []byte) error {
	m, err := exactObject(data)
	if err != nil {
		// Not err's text: it may quote a member name the caller chose, and the reason is logged.
		return &ClientDecisionBodyError{Reason: "body: not one JSON object with each member once"}
	}
	raw, ok := m["decision"]
	if !ok || len(m) != 1 {
		return &ClientDecisionBodyError{Reason: "body: the body takes exactly one member, decision"}
	}
	var s *string
	if err := json.Unmarshal(raw, &s); err != nil || s == nil || *s == "" {
		return &ClientDecisionBodyError{Reason: "body: decision must be a non-empty string"}
	}
	b.Decision = *s
	return nil
}

// exactObject reads one JSON object's members by their exact names, refusing a repeated name and anything after
// the object.
func exactObject(data []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("json: the body must be an object")
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		k, _ := t.(string)
		if _, dup := m[k]; dup {
			return nil, errors.New("json: repeated member " + strconv.Quote(k))
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("json: data after the value")
	}
	return m, nil
}
