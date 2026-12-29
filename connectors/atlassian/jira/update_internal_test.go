package jira

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestIssueUpdateNumbers: numbers are compared and shown as written, never through a float64: a value past 2^53 or
// with more digits than a float64 keeps them in the approval statement, and 5 and 5.0 are the same value.
func TestIssueUpdateNumbers(t *testing.T) {
	var v any
	if err := decodeNumbers([]byte(`{"n":12345678901234567891,"f":0.1000000000000000055511151231257827}`), &v); err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if got := renderValue(m["n"]); got != "12345678901234567891" {
		t.Errorf("large integer rendered %s", got)
	}
	if got := renderValue(m["f"]); got != "0.1000000000000000055511151231257827" {
		t.Errorf("long fraction rendered %s", got)
	}
	if !matches(json.Number("5"), json.Number("5.0")) || matches(json.Number("12345678901234567891"), json.Number("12345678901234567890")) {
		t.Error("numbers compare by value, exactly")
	}
}

// TestIssueUpdateIdents: an object names its value by exactly one identifier and nothing else, so the statement can
// show what Jira acts on; objects without an identifier (timetracking) pass, checked member by member.
func TestIssueUpdateIdents(t *testing.T) {
	for in, ok := range map[string]bool{
		`{"accountId":"b1"}`:                                 true,
		`[{"id":"1"},{"id":2}]`:                              true,
		`{"originalEstimate":"1d","remainingEstimate":"2h"}`: true,
		`{"accountId":"b1","displayName":"Alice"}`:           false,
		`{"id":"5","name":"Highest"}`:                        false,
		`[{"value":"a","child":{"value":"b"}}]`:              false,
		`{"name":7}`:                                         false,
		`{"id":""}`:                                          false,
		`{"wrapper":{"id":"1","name":"x"}}`:                  false,
	} {
		var v any
		if err := decodeNumbers([]byte(in), &v); err != nil {
			t.Fatal(err)
		}
		if err := checkIdents("f", v); (err == nil) != ok {
			t.Errorf("%s: %v, want ok %v", in, err, ok)
		}
	}
}

// TestIssueUpdateRendersWhatIsSent: the new value is shown by the identifier sent, with the name it resolves to; an
// allowed value it doesn't name, or names twice, is refused; a cleared array field is sent as [].
func TestIssueUpdateRendersWhatIsSent(t *testing.T) {
	prio := EditField{ID: "priority", Type: "priority", Allowed: []AllowedValue{{ID: "1", Name: "Highest"}, {ID: "5", Name: "Lowest"}, {ID: "6", Name: "Lowest"}}}
	user := EditField{ID: "assignee", Type: "user"}
	for _, c := range []struct {
		m    EditField
		in   string
		want string
	}{
		{prio, `{"id":"5"}`, `id "5" ("Lowest")`},
		{prio, `{"name":"Highest"}`, `name "Highest" (id "1")`},
		{user, `{"accountId":"b1"}`, `accountId "b1" ("Bob")`},
		{user, `{"accountId":"c1"}`, `accountId "c1" (name not read)`},
		// Names are known per identifier kind: a key that reads like a known name isn't that user.
		{user, `{"name":"bob"}`, `name "bob" ("Bob DC")`},
		{user, `{"key":"bob"}`, `key "bob" (name not read)`},
		{EditField{ID: "customfield_1", Type: "option"}, `{"id":"7"}`, `id "7" (name not read)`},
		{EditField{ID: "customfield_1", Type: "option"}, `{"value":"Red"}`, `value "Red"`},
	} {
		var v any
		_ = decodeNumbers([]byte(c.in), &v)
		got, err := renderNew(c.m, v, map[userRef]string{{"accountId", "b1"}: "Bob", {"name", "bob"}: "Bob DC"})
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	for _, in := range []string{`{"id":"9"}`, `{"name":"Lowest"}`} {
		var v any
		_ = decodeNumbers([]byte(in), &v)
		if _, err := renderNew(prio, v, nil); err == nil {
			t.Errorf("%s: rendered", in)
		}
	}
	if string(clearValue(EditField{Type: "array", Items: "string"})) != "[]" || string(clearValue(EditField{Type: "date"})) != "null" {
		t.Error("an array field clears with [], any other with null")
	}
}

// TestIssueUpdateGuarded: fields that change who can read the issue are refused whether a system field id names them,
// their schema type marks them (a custom security level) or their custom type key does (Jira Service Management's
// request participants and organizations).
func TestIssueUpdateGuarded(t *testing.T) {
	set := []string{"set"}
	for _, f := range []EditField{
		{ID: "customfield_1", Type: "securitylevel", Operations: set},
		{ID: "customfield_2", Type: "array", Items: "issuerestriction", Operations: set},
		{ID: "customfield_3", Type: "array", Items: "user", Custom: "com.atlassian.servicedesk:sd-request-participants", Operations: set},
		{ID: "customfield_4", Type: "array", Items: "sd-customerorganization", Custom: "com.atlassian.servicedesk:sd-customer-organizations", Operations: set},
	} {
		in := IssueUpdateIn{Fields: map[string]json.RawMessage{f.ID: json.RawMessage(`null`)}}
		_, err := planIssueUpdate(in, EditFields{Fields: []EditField{f}})
		if err == nil || !strings.Contains(err.Error(), "who can read the issue") {
			t.Errorf("%s (%s %s %s): %v, want refused", f.ID, f.Type, f.Items, f.Custom, err)
		}
	}
	ok := EditField{ID: "customfield_5", Type: "array", Items: "user", Custom: "com.atlassian.jira.plugin.system.customfieldtypes:multiuserpicker", Operations: set}
	if _, err := planIssueUpdate(IssueUpdateIn{Fields: map[string]json.RawMessage{ok.ID: json.RawMessage(`null`)}}, EditFields{Fields: []EditField{ok}}); err != nil {
		t.Errorf("a plain multi-user picker: %v", err)
	}
}

// TestIssueUpdateUserKinds: a user is named by the identifier the deployment takes, so the lookup reads the user
// Jira acts on.
func TestIssueUpdateUserKinds(t *testing.T) {
	user := EditField{ID: "assignee", Type: "user"}
	for _, c := range []struct {
		cloud bool
		in    string
		ok    bool
	}{
		{true, `{"accountId":"a"}`, true},
		{true, `{"name":"a"}`, false},
		{true, `{"key":"a"}`, false},
		{false, `{"name":"a"}`, true},
		{false, `[{"key":"a"},{"name":"b"}]`, true},
		{false, `{"accountId":"a"}`, false},
		{false, `{"id":"a"}`, false},
		{false, `null`, true},
	} {
		var v any
		_ = decodeNumbers([]byte(c.in), &v)
		if err := checkUsers(c.cloud, []fieldUpdate{{meta: user, value: v}}); (err == nil) != c.ok {
			t.Errorf("cloud %v %s: %v, want ok %v", c.cloud, c.in, err, c.ok)
		}
	}
}
