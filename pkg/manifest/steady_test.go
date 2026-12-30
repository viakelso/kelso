package manifest

import (
	"slices"
	"testing"
)

// An app keeps a person's data under an account id only if the id is the account's own. What kelso can't tell is left out:
// both a wrong true and a wrong false would make the app join or part accounts.
func TestIsSteady(t *testing.T) {
	yes, no := true, false
	show := func(b *bool) string {
		if b == nil {
			return "absent"
		}
		return map[bool]string{true: "true", false: "false"}[*b]
	}
	for _, tc := range []struct {
		rule, kind string
		said       *bool
		want       string
	}{
		{SteadyAlways, "", nil, "true"},
		{SteadyNever, "", &yes, "false"},
		{SteadyPerson, ActorPerson, nil, "true"},
		{SteadyPerson, ActorBot, nil, "false"},
		{SteadyPerson, "", nil, "absent"},
		{SteadyStableID, "", nil, "absent"}, // a broker from before the field
		{SteadyStableID, "", &no, "false"},
		{SteadyStableID, "", &yes, "true"},
		{SteadySignIn, "", nil, "absent"},
		{SteadySignIn, "", &yes, "true"},
		{"", "", &yes, "absent"},
		{"a later rule", "", &yes, "absent"},
	} {
		if got := show((&Account{Steady: tc.rule}).IsSteady(tc.kind, tc.said)); got != tc.want {
			t.Errorf("rule %q, kind %q, the broker says %s: %s, want %s", tc.rule, tc.kind, show(tc.said), got, tc.want)
		}
	}
	if got := (*Account)(nil).IsSteady("", &yes); got != nil {
		t.Errorf("without an account: %v", *got)
	}
}

// What is known of an id can become better within a major: the pins stay as they are.
func TestCompatSteady(t *testing.T) {
	prev, next := load(t, "github"), load(t, "github")
	next.Account.Steady = SteadySignIn
	if fs := CompatFindings(prev, next); slices.ContainsFunc(fs, func(f Finding) bool { return f.Code == "compat_account" }) {
		t.Errorf("%v", fs)
	}
}
