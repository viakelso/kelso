package routing_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/view"
	"viakelso.com/kelso/pkg/manifest"
)

type staticConns []catalog.Connection

func (c staticConns) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
	return slices.Clone(c), nil
}

func (c staticConns) Get(_ context.Context, _ core.WorkspaceID, x string) (catalog.Connection, error) {
	for _, conn := range c {
		if string(conn.Ref.ID) == x || conn.Ref.Label == x {
			return conn, nil
		}
	}
	return catalog.Connection{}, kelso.New(problem.NotFound, "connection")
}

type accountsWorld struct {
	t     *testing.T
	wsp   core.WorkspaceID
	me    core.PrincipalID
	other core.PrincipalID
	conns staticConns
	ident map[core.ConnectionID]string
	// actors sets an op's actors in the test manifest (github declares none).
	actors map[string][]string
}

func newAccountsWorld(t *testing.T) *accountsWorld {
	return &accountsWorld{t: t, wsp: core.WorkspaceID(ids.New(ids.PrefixWorkspace)),
		me: core.PrincipalID(ids.New(ids.PrefixUser)), other: core.PrincipalID(ids.New(ids.PrefixUser)),
		ident: map[core.ConnectionID]string{}}
}

// add adds a connection and returns its id.
func (w *accountsWorld) add(connector, label, status string, owner core.PrincipalID) core.ConnectionID {
	id := core.ConnectionID(ids.New(ids.PrefixConnection))
	ref := core.ConnectionRef{ID: id, Label: label, Connector: connector, Scope: "shared"}
	if owner != "" {
		ref.Scope, ref.Owner = "personal", core.UserID(owner)
	}
	// Shared person's accounts are allowed here; TestChooseRefusesSharedPersonTokens turns that off.
	w.conns = append(w.conns, catalog.Connection{Ref: ref, Major: 1, Status: status, Config: map[string]string{},
		SharedPersonAllowed: true})
	return id
}

func (w *accountsWorld) principal(c core.Constraints) core.Principal {
	return core.Principal{Workspace: w.wsp, ID: w.me, Chain: core.Chain{IDs: []core.PrincipalID{w.me}}, Constraints: c}
}

func (w *accountsWorld) accounts() *routing.Accounts {
	w.t.Helper()
	mf, err := manifests.Get("github", 1)
	if err != nil {
		w.t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		w.t.Fatal(err)
	}
	for i := range m.Ops {
		m.Ops[i].Actors = w.actors[m.Ops[i].ID]
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: github.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		w.t.Fatal(err)
	}
	return routing.NewAccounts(catalog.New(reg, w.conns, nil),
		func(context.Context, core.WorkspaceID) (map[core.ConnectionID]string, error) { return w.ident, nil })
}

func (w *accountsWorld) choose(p core.Principal, req routing.AccountRequest) (routing.Account, error) {
	if req.Op == "" {
		req.Op = "github.issue.get"
	}
	return w.accounts().Choose(context.Background(), p, req)
}

// wantProblem checks err's code and choices and returns the problem (by value: the caller may ignore it).
func wantProblem(t *testing.T, err error, code problem.Code, choices ...string) kelso.Error {
	t.Helper()
	var e *kelso.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("got %v, want %s", err, code)
	}
	var got []string
	for _, c := range e.Choices {
		got = append(got, c.Ref)
	}
	if !slices.Equal(got, choices) {
		t.Fatalf("%s choices %v, want %v", code, got, choices)
	}
	return *e
}

func wantAccount(t *testing.T, a routing.Account, err error, id core.ConnectionID, by routing.ChosenBy) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if a.Connection.ID != id || a.ChosenBy != by {
		t.Fatalf("account %s by %s, want %s by %s", a.Connection.ID, a.ChosenBy, id, by)
	}
}

// Rules 5 and 6 with 0, 1 and 2 visible accounts; another user's personal connection is never counted or listed.
func TestChooseCountsVisibleAccounts(t *testing.T) {
	w := newAccountsWorld(t)
	p := w.principal(core.Constraints{})
	w.add("github", "theirs", catalog.StatusActive, w.other) // personal, another user's
	w.add("jira", "work-jira", catalog.StatusActive, "")     // another service
	if _, err := w.choose(p, routing.AccountRequest{}); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("no account: %v", err)
	}

	work := w.add("github", "work", catalog.StatusActive, "")
	w.ident[work] = "octo-work"
	a, err := w.choose(p, routing.AccountRequest{})
	wantAccount(t, a, err, work, routing.ChosenOnly)
	if a.Ref != "github@work" || a.Identity != "octo-work" {
		t.Fatalf("account %+v", a)
	}

	oss := w.add("github", "oss", catalog.StatusActive, "")
	w.ident[oss] = "octo\u202e\n"
	_, err = w.choose(p, routing.AccountRequest{})
	e := wantProblem(t, err, problem.AccountAmbiguous, "github@oss", "github@work")
	if e.Choices[0].Identity != "octo" || e.Choices[0].ID != string(oss) || e.Choices[0].Label != "oss" {
		t.Fatalf("choice %+v: the identity must be cleaned", e.Choices[0])
	}
	if !strings.Contains(e.Detail, "2 accounts") {
		t.Fatalf("detail %q", e.Detail)
	}

	// My own personal connection counts.
	mine := w.add("github", "mine", catalog.StatusActive, w.me)
	_, err = w.choose(p, routing.AccountRequest{})
	wantProblem(t, err, problem.AccountAmbiguous, "github@mine", "github@oss", "github@work")

	// Token constraints narrow the count: only one connection allowed is the only account.
	a, err = w.choose(w.principal(core.Constraints{Connections: []string{string(oss)}}), routing.AccountRequest{})
	wantAccount(t, a, err, oss, routing.ChosenOnly)
	// ... and so do its op globs, per connection's op set (an op it doesn't allow counts nowhere).
	if _, err := w.choose(w.principal(core.Constraints{Ops: []string{"*.list"}}), routing.AccountRequest{}); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("op outside the constraints: %v", err)
	}
	_ = mine
}

// A pending or disabled account counts only when no account can run the op; then the call goes on and fails with
// the catalog's own problem.
func TestChooseIdleAccounts(t *testing.T) {
	w := newAccountsWorld(t)
	p := w.principal(core.Constraints{})
	pending := w.add("github", "pending", catalog.StatusPending, "")
	a, err := w.choose(p, routing.AccountRequest{})
	wantAccount(t, a, err, pending, routing.ChosenOnly)
	work := w.add("github", "work", catalog.StatusActive, "")
	a, err = w.choose(p, routing.AccountRequest{})
	wantAccount(t, a, err, work, routing.ChosenOnly)
	// Named, a pending account is used as named.
	a, err = w.choose(p, routing.AccountRequest{Connection: "pending"})
	wantAccount(t, a, err, pending, routing.ChosenExplicit)
}

// Rule 1: the named connection, by id or label; never a fallback.
func TestChooseExplicit(t *testing.T) {
	w := newAccountsWorld(t)
	p := w.principal(core.Constraints{})
	work := w.add("github", "work", catalog.StatusActive, "")
	oss := w.add("github", "oss", catalog.StatusActive, "")
	theirs := w.add("github", "theirs", catalog.StatusActive, w.other)
	jira := w.add("jira", "work-jira", catalog.StatusActive, "")

	a, err := w.choose(p, routing.AccountRequest{Connection: "work"})
	wantAccount(t, a, err, work, routing.ChosenExplicit)
	a, err = w.choose(p, routing.AccountRequest{Connection: string(oss)})
	wantAccount(t, a, err, oss, routing.ChosenExplicit)

	for _, named := range []string{"nope", string(theirs), "theirs", strings.Repeat("x", 300)} {
		_, err = w.choose(p, routing.AccountRequest{Connection: named})
		e := wantProblem(t, err, problem.AccountUnknown, "github@oss", "github@work")
		if strings.Contains(e.Detail, string(theirs)) && named != string(theirs) {
			t.Fatalf("detail %q names an invisible connection", e.Detail)
		}
	}
	_, err = w.choose(p, routing.AccountRequest{Connection: string(jira)})
	if e := wantProblem(t, err, problem.AccountUnknown, "github@oss", "github@work"); !strings.Contains(e.Detail, "not a github account") {
		t.Fatalf("detail %q", e.Detail)
	}
	// A connection the token's constraints exclude, or on which they don't allow the op, is unknown: never the other.
	_, err = w.choose(w.principal(core.Constraints{Connections: []string{string(oss)}}), routing.AccountRequest{Connection: "work"})
	wantProblem(t, err, problem.AccountUnknown, "github@oss")
	_, err = w.choose(w.principal(core.Constraints{Ops: []string{"github.issue.list"}}),
		routing.AccountRequest{Connection: "work"})
	wantProblem(t, err, problem.AccountUnknown)
}

// Rules 2 to 4 and the focus: the view's default, with its source; a view only narrows.
func TestChooseWithView(t *testing.T) {
	w := newAccountsWorld(t)
	p := w.principal(core.Constraints{})
	work := w.add("github", "work", catalog.StatusActive, "")
	oss := w.add("github", "oss", catalog.StatusActive, "")
	theirs := w.add("github", "theirs", catalog.StatusActive, w.other)
	jira := w.add("jira", "work-jira", catalog.StatusActive, "")

	withDefault := func(id core.ConnectionID, from view.View) *view.View {
		from.Defaults = map[string]string{"github": string(id)}
		return &from
	}
	a, err := w.choose(p, routing.AccountRequest{View: withDefault(oss, view.View{})})
	wantAccount(t, a, err, oss, routing.ChosenProfile)
	v := withDefault(work, view.View{})
	v.DefaultsFrom = map[string]view.Source{"github": view.SourceEnv}
	a, err = w.choose(p, routing.AccountRequest{View: v})
	wantAccount(t, a, err, work, routing.ChosenEnv)
	v.DefaultsFrom["github"] = view.SourceFolder
	a, err = w.choose(p, routing.AccountRequest{View: v})
	wantAccount(t, a, err, work, routing.ChosenFolder)
	// The body's connection wins over the default.
	a, err = w.choose(p, routing.AccountRequest{View: v, Connection: "oss"})
	wantAccount(t, a, err, oss, routing.ChosenExplicit)

	// A forged default the token can't see, or of another service, fails: never a fallback.
	for _, id := range []core.ConnectionID{theirs, jira, core.ConnectionID(ids.New(ids.PrefixConnection))} {
		_, err = w.choose(p, routing.AccountRequest{View: withDefault(id, view.View{})})
		wantProblem(t, err, problem.AccountUnknown, "github@oss", "github@work")
	}
	_, err = w.choose(w.principal(core.Constraints{Connections: []string{string(work)}}),
		routing.AccountRequest{View: withDefault(oss, view.View{})})
	wantProblem(t, err, problem.AccountUnknown, "github@work")

	// The focus: accounts narrow rule 5, and a default outside them is outside_focus.
	a, err = w.choose(p, routing.AccountRequest{View: &view.View{Accounts: []string{string(work)}}})
	wantAccount(t, a, err, work, routing.ChosenOnly)
	_, err = w.choose(p, routing.AccountRequest{View: withDefault(oss, view.View{Accounts: []string{string(work)}})})
	wantProblem(t, err, problem.OutsideFocus, "github@work")
	_, err = w.choose(p, routing.AccountRequest{Connection: "oss", View: &view.View{Accounts: []string{string(work)}}})
	wantProblem(t, err, problem.OutsideFocus, "github@work")
	// A view naming only a connection the token can't see narrows to nothing: never to the token's accounts.
	_, err = w.choose(p, routing.AccountRequest{View: &view.View{Accounts: []string{string(theirs)}}})
	wantProblem(t, err, problem.OutsideFocus)
	_, err = w.choose(p, routing.AccountRequest{View: &view.View{Accounts: []string{}}})
	wantProblem(t, err, problem.OutsideFocus)
	// The op or its service outside the focus.
	for _, v := range []view.View{{Services: []string{"jira"}}, {Ops: []string{"github.issue.list"}}, {Ops: []string{}}} {
		_, err = w.choose(p, routing.AccountRequest{View: &v})
		wantProblem(t, err, problem.OutsideFocus)
	}
	a, err = w.choose(p, routing.AccountRequest{View: &view.View{Ops: []string{"github.issue.get@1"}, Accounts: []string{string(oss)}}})
	wantAccount(t, a, err, oss, routing.ChosenOnly)
}

// Op actors (09 Manifest): rule 5 counts only the accounts whose kind can run the op, so a person-only
// op resolves to the person; naming a bot, or having only bots, is actor_mismatch with the accounts that can.
func TestChooseByActor(t *testing.T) {
	w := newAccountsWorld(t)
	w.actors = map[string][]string{"github.issue.get": {manifest.ActorPerson}}
	p := w.principal(core.Constraints{})
	bot := w.add("github", "bot", catalog.StatusActive, "")
	w.conns[len(w.conns)-1].AccountKind = manifest.ActorBot
	_, err := w.choose(p, routing.AccountRequest{})
	if e := wantProblem(t, err, problem.ActorMismatch); !strings.Contains(e.Detail, "github@bot is a bot") {
		t.Fatalf("detail %q", e.Detail)
	}

	me := w.add("github", "me", catalog.StatusActive, "")
	w.conns[len(w.conns)-1].AccountKind = manifest.ActorPerson
	unknown := w.add("github", "old", catalog.StatusActive, "") // no kind yet: counted as a person
	a, err := w.choose(w.principal(core.Constraints{Connections: []string{string(bot), string(me)}}), routing.AccountRequest{})
	wantAccount(t, a, err, me, routing.ChosenOnly)
	if a.Kind != manifest.ActorPerson {
		t.Fatalf("kind %q", a.Kind)
	}
	_, err = w.choose(p, routing.AccountRequest{})
	e := wantProblem(t, err, problem.AccountAmbiguous, "github@me", "github@old")
	if e.Choices[0].Kind != manifest.ActorPerson || e.Choices[1].Kind != "" {
		t.Fatalf("choices %+v", e.Choices)
	}
	a, err = w.choose(p, routing.AccountRequest{Connection: "old"})
	wantAccount(t, a, err, unknown, routing.ChosenExplicit)

	_, err = w.choose(p, routing.AccountRequest{Connection: "bot"})
	wantProblem(t, err, problem.ActorMismatch, "github@me", "github@old")
	// An op without actors runs on the bot.
	a, err = w.choose(p, routing.AccountRequest{Op: "github.issue.list", Connection: "bot"})
	wantAccount(t, a, err, bot, routing.ChosenExplicit)
	if a.Kind != manifest.ActorBot {
		t.Fatalf("kind %q", a.Kind)
	}
}

// The reserved references "me" and "bot" name the only account of that kind; none is account_unknown, several are
// account_ambiguous; a person-only op named on "bot" is actor_mismatch.
func TestChooseMeAndBot(t *testing.T) {
	w := newAccountsWorld(t)
	w.actors = map[string][]string{"github.issue.get": {manifest.ActorPerson}}
	p := w.principal(core.Constraints{})
	kinded := func(label, kind string) core.ConnectionID {
		id := w.add("github", label, catalog.StatusActive, "")
		w.conns[len(w.conns)-1].AccountKind = kind
		return id
	}
	if _, err := w.choose(p, routing.AccountRequest{Op: "github.issue.list", Connection: "bot"}); kelso.CodeOf(err) != problem.AccountUnknown {
		t.Fatalf("no bot: %v", err)
	}
	person := kinded("work", manifest.ActorPerson)
	bot := kinded("kelso", manifest.ActorBot)
	kinded("old", "")
	a, err := w.choose(p, routing.AccountRequest{Connection: "me"})
	wantAccount(t, a, err, person, routing.ChosenExplicit)
	a, err = w.choose(p, routing.AccountRequest{Op: "github.issue.list", Connection: "bot"})
	wantAccount(t, a, err, bot, routing.ChosenExplicit)
	_, err = w.choose(p, routing.AccountRequest{Connection: "bot"})
	wantProblem(t, err, problem.ActorMismatch, "github@old", "github@work")
	// The token's constraints and the view's focus narrow what "me" can name.
	if _, err := w.choose(w.principal(core.Constraints{Connections: []string{string(bot)}}), routing.AccountRequest{Op: "github.issue.list", Connection: "me"}); kelso.CodeOf(err) != problem.AccountUnknown {
		t.Fatalf("me outside the constraints: %v", err)
	}
	second := kinded("home", manifest.ActorPerson)
	_, err = w.choose(p, routing.AccountRequest{Connection: "me"})
	wantProblem(t, err, problem.AccountAmbiguous, "github@home", "github@work")
	v := &view.View{Profile: "p", Accounts: []string{string(second)}}
	a, err = w.choose(p, routing.AccountRequest{Connection: "me", View: v})
	wantAccount(t, a, err, second, routing.ChosenExplicit)
}

// A shared connection holding a person's token the workspace doesn't allow (catalog.PersonShared) is refused for
// every call, so rule 5 never counts it and "me" prefers another person's account; named, or the only account
// left, it is person_token_shared with the accounts that can run the op as the choices.
func TestChooseRefusesSharedPersonTokens(t *testing.T) {
	w := newAccountsWorld(t)
	p := w.principal(core.Constraints{})
	w.add("github", "team", catalog.StatusActive, "")
	w.conns[0].AccountKind, w.conns[0].SharedPersonAllowed = manifest.ActorPerson, false
	_, err := w.choose(p, routing.AccountRequest{})
	if e := wantProblem(t, err, problem.PersonTokenShared); !strings.Contains(e.Detail, "github@team") {
		t.Fatalf("detail %q", e.Detail)
	}
	_, err = w.choose(p, routing.AccountRequest{Connection: "me"})
	wantProblem(t, err, problem.PersonTokenShared)

	mine := w.add("github", "mine", catalog.StatusActive, w.me)
	w.conns[1].AccountKind = manifest.ActorPerson
	a, err := w.choose(p, routing.AccountRequest{})
	wantAccount(t, a, err, mine, routing.ChosenOnly)
	a, err = w.choose(p, routing.AccountRequest{Connection: "me"})
	wantAccount(t, a, err, mine, routing.ChosenExplicit)
	_, err = w.choose(p, routing.AccountRequest{Connection: "team"})
	wantProblem(t, err, problem.PersonTokenShared, "github@mine")

	// Allowed by the workspace, it counts again.
	w.conns[0].SharedPersonAllowed = true
	_, err = w.choose(p, routing.AccountRequest{})
	wantProblem(t, err, problem.AccountAmbiguous, "github@mine", "github@team")
}
