package changeset

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestFieldDiff(t *testing.T) {
	for _, c := range []struct {
		name          string
		before, after string
		want          []Field
	}{
		{"equal", `{"a":"x","b":{"c":1}}`, `{"b":{"c":1},"a":"x"}`, []Field{}},
		{"one leaf", `{"a":"x","s":{"t":{"w":"allow"}}}`, `{"a":"x","s":{"t":{"w":"ask"}}}`,
			[]Field{{Name: "s.t.w", Value: "allow → ask"}}},
		{"added and removed", `{"a":"x"}`, `{"b":{"c":true}}`,
			[]Field{{Name: "a", Value: "x → (not set)"}, {Name: "b.c", Value: "(not set) → true"}}},
		{"a key with a dot is quoted", `{"ops":{"github.issue.list":"allow"}}`, `{"ops":{"github.issue.list":"deny"}}`,
			[]Field{{Name: `ops["github.issue.list"]`, Value: "allow → deny"}}},
		{"a list is one value", `{"l":["a","b"]}`, `{"l":["a"]}`, []Field{{Name: "l", Value: `["a","b"] → ["a"]`}}},
		{"an object for a value", `{"a":"x"}`, `{"a":{"b":"y"}}`,
			[]Field{{Name: "a", Value: "x → (not set)"}, {Name: "a.b", Value: "(not set) → y"}}},
		{"nothing before", ``, `{"a":"x"}`, []Field{{Name: "a", Value: "(not set) → x"}}},
	} {
		got, err := FieldDiff(json.RawMessage(c.before), json.RawMessage(c.after), nil)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v %v", c.name, got, err)
		}
	}
	if _, err := FieldDiff(json.RawMessage(`{`), json.RawMessage(`{}`), nil); err == nil {
		t.Error("bad JSON diffed")
	}
}

// upper names the fields under "s" by their keys in capitals, and their values too, except "keep".
type upper struct{}

func (upper) Name(keys []string) string {
	if keys[0] != "s" {
		return ""
	}
	return strings.ToUpper(strings.Join(keys[1:], " "))
}

func (upper) Value(keys []string, v string) string {
	if keys[0] != "s" || v == "keep" {
		return ""
	}
	return strings.ToUpper(v)
}

// A namer names the fields and values it knows; the others keep their path and value, and a side without the field
// stays notSet.
func TestFieldDiffNamed(t *testing.T) {
	got, err := FieldDiff(json.RawMessage(`{"s":{"a":"x","b":"keep"},"o":"y"}`),
		json.RawMessage(`{"s":{"a":"z","b":"q","c":"keep"},"o":"w"}`), upper{})
	want := []Field{{Name: "o", Value: "y → w"}, {Name: "A", Value: "X → Z"}, {Name: "B", Value: "keep → Q"},
		{Name: "C", Value: notSet + " → keep"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v %v", got, err)
	}
}
