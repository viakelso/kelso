package resolve

import (
	"context"
	"errors"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
)

const (
	conWork = "con_7h2kaaaaaaaaaaaaaaaaaaaaaa"
	conOSS  = "con_3m9qaaaaaaaaaaaaaaaaaaaaaa"
	conJira = "con_jiraaaaaaaaaaaaaaaaaaaaaaa"
	conGone = "con_goneaaaaaaaaaaaaaaaaaaaaaa"
)

var visible = StaticConnections{
	{ID: conWork, Service: "github", Label: "github-work", Identity: "octo-work", Scope: "shared"},
	{ID: conOSS, Service: "github", Label: "oss", Identity: "octo", Scope: "personal"},
	{ID: conJira, Service: "atlassian", Label: "jira-main"},
}

func codeOf(err error) problem.Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestAccountsResolve(t *testing.T) {
	a := Accounts{Aliases: map[string]map[string]string{"github": {"work": conWork, "old": conGone}}, Source: visible}
	ctx := context.Background()
	for _, c := range []struct {
		service, ref, want string
		code               problem.Code
	}{
		{"github", "work", conWork, ""},
		{"github", "github@work", conWork, ""},
		{"github", "github-work", conWork, ""}, // the label
		{"github", conOSS, conOSS, ""},         // the id
		{"atlassian", "jira-main", conJira, ""},
		{"github", "jira@work", "", problem.InvalidInput},
		{"github", "github@", "", problem.InvalidInput},
		{"github", "nope", "", problem.AccountUnknown},
		{"github", "old", "", problem.AccountUnknown},       // an alias whose id the token can't see
		{"atlassian", "work", "", problem.AccountUnknown},   // aliases are per service
		{"github", "jira-main", "", problem.AccountUnknown}, // another service's label
	} {
		got, err := a.Resolve(ctx, c.service, c.ref)
		if got != c.want || codeOf(err) != c.code {
			t.Errorf("Resolve(%s, %s) = %q, %v; want %q, %s", c.service, c.ref, got, err, c.want, c.code)
		}
	}
	// An alias that is another connection's label is ambiguous, whichever namespace the user meant.
	amb := Accounts{Aliases: map[string]map[string]string{"github": {"oss": conWork}}, Source: visible}
	_, err := amb.Resolve(ctx, "github", "oss")
	var e *Error
	if !errors.As(err, &e) || e.Code != problem.AccountAmbiguous || len(e.Choices) != 2 {
		t.Fatalf("alias vs label: %v", err)
	}
	ids := []string{e.Choices[0].ID, e.Choices[1].ID}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{conOSS, conWork}) {
		t.Fatalf("choices %+v", e.Choices)
	}
	// Unknown lists the service's visible accounts, by alias where one exists.
	_, err = a.Resolve(ctx, "github", "nope")
	if !errors.As(err, &e) || len(e.Choices) != 2 || e.Choices[0].Ref != "github@oss" || e.Choices[1].Ref != "github@work" ||
		e.Choices[1].Identity != "octo-work" {
		t.Fatalf("unknown: %+v", e)
	}
}

// "me" and "bot" name the only visible account of that kind; a label "bot" doesn't count, an old alias "me" still
// names its connection.
func TestAccountsResolveMeAndBot(t *testing.T) {
	ctx := context.Background()
	conns := StaticConnections{
		{ID: conWork, Service: "slack", Label: "bot", Kind: "person"},
		{ID: conOSS, Service: "slack", Label: "kelso", Kind: "bot"},
		{ID: conJira, Service: "slack", Label: "old"},
	}
	a := Accounts{Source: conns}
	for ref, want := range map[string]string{"me": conWork, "slack@me": conWork, "bot": conOSS, "slack@bot": conOSS} {
		if got, err := a.Resolve(ctx, "slack", ref); got != want || err != nil {
			t.Errorf("%s: %q %v", ref, got, err)
		}
	}
	if _, err := a.Resolve(ctx, "github", "me"); codeOf(err) != problem.AccountUnknown {
		t.Fatalf("no person: %v", err)
	}
	two := Accounts{Source: append(slices.Clone(conns), Connection{ID: conGone, Service: "slack", Label: "home", Kind: "person"})}
	_, err := two.Resolve(ctx, "slack", "me")
	var e *Error
	if !errors.As(err, &e) || e.Code != problem.AccountAmbiguous || len(e.Choices) != 2 || e.Choices[0].Kind != "person" {
		t.Fatalf("two people: %+v", err)
	}
	legacy := Accounts{Aliases: map[string]map[string]string{"slack": {"me": conJira}}, Source: conns}
	if got, err := legacy.Resolve(ctx, "slack", "me"); got != conJira || err != nil {
		t.Fatalf("alias me: %q %v", got, err)
	}
}

func TestRef(t *testing.T) {
	a := Accounts{Aliases: map[string]map[string]string{"github": {"work": conWork, "w2": conOSS, "w3": conOSS}}}
	for c, want := range map[Connection]string{
		{ID: conWork, Service: "github", Label: "github-work"}: "github@work",
		{ID: conOSS, Service: "github", Label: "oss"}:          "github@oss", // two aliases: neither wins
		{ID: conJira, Service: "atlassian"}:                    "atlassian@" + conJira,
	} {
		if got := a.Ref(c); got != want {
			t.Errorf("Ref(%s) = %s, want %s", c.ID, got, want)
		}
	}
}

// The stubs satisfy the package's interfaces.
func TestStubs(t *testing.T) {
	var r Resolver = Static{R: Resolved{Profile: Profile{Name: "home", Kind: KindLogin}, Rule: RuleOnlyProfile}}
	got, err := r.Resolve(context.Background(), Inputs{})
	if err != nil || got.Profile.Name != "home" {
		t.Fatal(got, err)
	}
	want := &Error{Code: problem.ProfileAmbiguous}
	if _, err := (Static{Err: want}).Resolve(context.Background(), Inputs{}); !errors.Is(err, want) {
		t.Fatal(err)
	}
	var src ConnectionSource = visible
	if cs, _ := src.Connections(context.Background()); len(cs) != 3 {
		t.Fatal(cs)
	}
}
