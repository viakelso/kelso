package tokens

import (
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"
)

// What a login may do on a connection stands in the connection's entry, and a login without such a limit is stored as before. A
// gateway that knows only plain ids can't read the new entry and refuses the login; this one refuses what it can't read.
func TestStoredRights(t *testing.T) {
	for want, c := range map[string]constraintSet{
		`{"connections":null,"ops":null,"ip_allow":null}`:                     {},
		`{"connections":[],"ops":null,"ip_allow":null}`:                       {Connections: []string{}},
		`{"connections":["con_a"],"ops":["github.*"],"ip_allow":["::1/128"]}`: {Connections: []string{"con_a"}, Ops: []string{"github.*"}, IPAllow: []string{"::1/128"}},
		`{"connections":[{"id":"con_a","may":["read"]},"con_b",{"id":"con_c","may":[]}],"ops":null,"ip_allow":null}`: {
			Connections: []string{"con_a", "con_b", "con_c"}, May: map[string][]string{"con_a": {"read"}, "con_c": {}}},
	} {
		b, err := json.Marshal(c)
		if err != nil || string(b) != want {
			t.Errorf("stored as %s, want %s: %v", b, want, err)
		}
		var back constraintSet
		if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(back, c) {
			t.Errorf("read back as %+v, want %+v: %v", back, c, err)
		}
	}
	var old struct {
		Connections []string `json:"connections"`
	}
	if err := json.Unmarshal([]byte(`{"connections":[{"id":"con_a","may":["read"]}]}`), &old); err == nil {
		t.Error("a gateway that knows only ids reads the entry, without its limit")
	}
	for _, bad := range UnreadableEntries {
		var c constraintSet
		if err := json.Unmarshal([]byte(`{"connections":[`+bad+`]}`), &c); err == nil {
			t.Errorf("%s is read as %+v", bad, c)
		}
	}
}

// UnreadableEntries are stored connections that a gateway refuses to read.
var UnreadableEntries = []string{`{"id":"con_a"}`, `{"id":"con_a","may":null}`, `{"may":["read"]}`, `{"id":"con_a","may":["read"],"until":"noon"}`, `""`, `null`, `7`,
	`"con_a","con_a"`, `"con_a",{"id":"con_a","may":["read"]}`}

// A login never does more on a connection than any of its parents, at issue and after a parent was narrowed.
func TestRightsNarrowAlongTheChain(t *testing.T) {
	parent := constraintSet{Connections: []string{"con_a", "con_b"}, May: map[string][]string{"con_a": {"read", "write"}}}
	both := []string{"con_a", "con_b"}
	for name, c := range map[string]struct {
		req  ConstraintRequest
		want map[string][]string
		err  error
	}{
		"nothing asked":             {ConstraintRequest{}, map[string][]string{"con_a": {"read", "write"}}, nil},
		"only a list":               {ConstraintRequest{Connections: both}, map[string][]string{"con_a": {"read", "write"}}, nil},
		"less":                      {ConstraintRequest{Connections: both, May: map[string][]string{"con_a": {"read"}}}, map[string][]string{"con_a": {"read"}}, nil},
		"a limit of its own":        {ConstraintRequest{Connections: []string{"con_b"}, May: map[string][]string{"con_b": {"read"}}}, map[string][]string{"con_b": {"read"}}, nil},
		"more than the parent":      {ConstraintRequest{Connections: both, May: map[string][]string{"con_a": {"read", "outward"}}}, nil, errWiderMay},
		"without the parent's list": {ConstraintRequest{Connections: []string{"con_b"}}, nil, nil},
	} {
		child, err := narrow(parent, c.req)
		if !errors.Is(err, c.err) || !maps.EqualFunc(child.May, c.want, slices.Equal) {
			t.Errorf("%s: %+v %v", name, child, err)
		}
	}
	for name, c := range map[string]struct {
		a, b constraintSet
		want map[string][]string
	}{
		"both limit":          {parent, constraintSet{Connections: both, May: map[string][]string{"con_a": {"read"}, "con_b": {"read"}}}, map[string][]string{"con_a": {"read"}, "con_b": {"read"}}},
		"one has no list":     {parent, constraintSet{}, map[string][]string{"con_a": {"read", "write"}}},
		"nothing in common":   {parent, constraintSet{Connections: both, May: map[string][]string{"con_a": {"outward"}}}, map[string][]string{"con_a": {}}},
		"the connection goes": {parent, constraintSet{Connections: []string{"con_b"}}, nil},
	} {
		for _, got := range []constraintSet{intersect(c.a, c.b), intersect(c.b, c.a)} {
			if !maps.EqualFunc(got.May, c.want, slices.Equal) {
				t.Errorf("%s: %v, want %v", name, got.May, c.want)
			}
			if eff := got.toCore(time.Now(), nil); len(c.want["con_a"]) == 0 && c.want["con_a"] != nil && eff.LeavesOut("con_a", []string{"read"}) == "" {
				t.Errorf("%s: read is allowed", name)
			}
		}
	}
}
