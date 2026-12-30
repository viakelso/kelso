package manifest

import (
	"slices"
	"testing"
)

func TestOpHeldBy(t *testing.T) {
	op := Op{Scopes: []string{"admin", "read write"}}
	for _, tc := range []struct {
		granted []string
		want    bool
	}{
		{nil, true},         // unknown: the service decides
		{[]string{}, false}, // the service granted none
		{[]string{"read"}, false},
		{[]string{"write", "read"}, true},
		{[]string{"read,write"}, true}, // as a manifest or a service may write them
		{[]string{"read write"}, true},
		{[]string{"admin"}, true},
		{[]string{"administrator"}, false},
	} {
		if got := op.HeldBy(tc.granted); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.granted, got, tc.want)
		}
	}
	if !(Op{}).HeldBy([]string{"read"}) {
		t.Error("an op that declares no scopes is hidden")
	}
}

// A connector whose sign-ins differ in their scopes says for each write which of them can run it, and an op no sign-in
// can run is a mistake.
func TestOpScopesLint(t *testing.T) {
	variant := func(id string, scopes ...string) AuthVariant {
		return AuthVariant{ID: id, Kind: AuthOAuth2, OAuth: &OAuth{Scopes: scopes}}
	}
	two := []AuthVariant{variant("full", "read", "write"), variant("narrow", "read")}
	for name, tc := range map[string]struct {
		variants []AuthVariant
		op       Op
		want     []string
	}{
		"a write says so":              {two, Op{Kind: KindWrite, Scopes: []string{"write"}}, nil},
		"a silent write":               {two, Op{Kind: KindWrite}, []string{"op_scopes_missing"}},
		"a silent read":                {two, Op{Kind: KindRead}, nil},
		"one sign-in":                  {two[:1], Op{Kind: KindWrite}, nil},
		"no sign-in has it":            {two, Op{Kind: KindWrite, Scopes: []string{"wirte"}}, []string{"op_scopes_unheld"}},
		"one alternative is enough":    {two, Op{Kind: KindWrite, Scopes: []string{"admin", "write"}}, nil},
		"an empty alternative":         {two, Op{Kind: KindWrite, Scopes: []string{"write", " "}}, []string{"op_scopes_invalid"}},
		"a comma for the alternatives": {two, Op{Kind: KindWrite, Scopes: []string{"read,write"}}, []string{"op_scopes_invalid"}},
	} {
		l := &linter{m: Manifest{Auth: Auth{Variants: tc.variants}, Ops: []Op{tc.op}}}
		l.opScopes()
		var got []string
		for _, f := range l.fs {
			got = append(got, f.Code)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
