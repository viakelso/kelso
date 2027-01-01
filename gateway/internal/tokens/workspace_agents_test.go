package tokens_test

import (
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// admin is the owner with the rights that the HTTP layer finds for an owner or admin.
func (e *env) admin() core.Principal {
	p := e.web(e.owner)
	p.Scopes = []string{core.ScopeAdminUsers, core.ScopeAdminConnections}
	return p
}

func (e *env) makeWorkspaceAgent(name string, c core.ConnectionChoice) (core.AgentLogin, *tokenstest.Key, error) {
	k := tokenstest.NewES256()
	l, err := e.svc.CreateWorkspaceAgent(e.ctx, e.admin(), core.WorkspaceAgentRequest{Name: name, JKT: k.JKT(), Choice: c})
	return l, k, err
}

// The agent works with what it was given and nothing else, for whoever made it too, and a new choice holds for the token it has.
func TestMakeAWorkspaceAgent(t *testing.T) {
	e := setup(t)
	given, other := e.connection("given"), e.connection("other")
	e.connection("mail", e.owner)
	l, k, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{Connections: []string{"given"}})
	if err != nil {
		t.Fatal(err)
	}
	p := e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	if p.Of() != core.OfWorkspace || p.Root() != core.PrincipalID(l.Agent.ID) || l.RefreshTokens["/mcp"] == "" {
		t.Fatalf("%+v, %+v", p, l)
	}
	m := team.NewMembership(e.st)
	sees := func(con string) bool {
		t.Helper()
		ok, err := m.Visible(e.ctx, p, core.ConnectionID(con))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !sees(given) || sees(other) {
		t.Fatalf("given %v, other %v", sees(given), sees(other))
	}
	v, err := e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, core.ConnectionChoice{Connections: []string{other}})
	if err != nil || len(v.Given) != 1 || v.Given[0].Label != "other" || !v.Given[0].Usable || sees(given) || !sees(other) {
		t.Fatalf("%+v, %v: given %v, other %v", v, err, sees(given), sees(other))
	}
	if v, err = e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, core.ConnectionChoice{EveryShared: true}); err != nil ||
		!v.EveryShared || len(v.Given) != 0 || !sees(given) || !sees(e.connection("later")) {
		t.Fatalf("every shared one: %+v, %v", v, err)
	}
	list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin())
	if err != nil || len(list) != 1 || list[0].Name != "nightly" || list[0].Responsible != core.UserID(e.owner) || list[0].Access == nil {
		t.Fatalf("%+v, %v", list, err)
	}
	if err := e.svc.EndWorkspaceAgent(e.ctx, e.admin(), l.Agent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.refreshAt(k, l.RefreshTokens["/v1"]); err == nil || sees(given) {
		t.Errorf("it goes on after its end: %v", err)
	}
}

// A choice that names nothing, or something else than a shared connection, makes no agent: it never becomes every connection, and
// the refusal of a personal connection doesn't say that there is one.
func TestWorkspaceAgentNeedsAChoice(t *testing.T) {
	e := setup(t)
	con := e.connection("given")
	personal := e.connection("mail", e.owner)
	gone := e.connection("gone")
	storetest.RemoveConnection(t, e.db, gone)
	words := map[string]string{}
	for name, c := range map[string]core.ConnectionChoice{
		"nothing": {}, "an empty list": {Connections: []string{}}, "both": {EveryShared: true, Connections: []string{con}},
		"personal": {Connections: []string{personal}}, "its label": {Connections: []string{"mail"}}, "unknown": {Connections: []string{"nope"}},
		"removed": {Connections: []string{gone}}, "one good, one not": {Connections: []string{con, personal}},
	} {
		_, _, err := e.makeWorkspaceAgent("nightly", c)
		if code(err) != problem.InvalidInput {
			t.Errorf("%s: %v", name, err)
			continue
		}
		words[name] = err.Error()
	}
	if words["personal"] != words["unknown"] {
		t.Errorf("a personal connection is told from an unknown one: %q, %q", words["personal"], words["unknown"])
	}
	if list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin()); err != nil || len(list) != 0 {
		t.Errorf("a refused one is there: %+v, %v", list, err)
	}
}

// Whoever lacks one of the two rights can do none of it, and neither can an agent or a CLI that only signed in.
func TestWhoMayHaveWorkspaceAgents(t *testing.T) {
	e := setup(t)
	l, k, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true})
	if err != nil {
		t.Fatal(err)
	}
	with := func(p core.Principal, scopes ...string) core.Principal { p.Scopes = scopes; return p }
	dev, dk, _ := e.device("ops:read")
	both := []string{core.ScopeAdminUsers, core.ScopeAdminConnections}
	for who, p := range map[string]core.Principal{
		"without connections": with(e.web(e.owner), core.ScopeAdminUsers),
		"without members":     with(e.web(e.owner), core.ScopeAdminConnections),
		"a signed-in CLI":     with(e.mustVerify(dev.AccessToken, dk), both...),
		"the agent itself":    with(e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k), both...),
	} {
		for what, err := range map[string]error{
			"list": second(e.svc.ListWorkspaceAgents(e.ctx, p)),
			"make": second(e.svc.CreateWorkspaceAgent(e.ctx, p, core.WorkspaceAgentRequest{Name: "x", JKT: tokenstest.NewES256().JKT(),
				Choice: core.ConnectionChoice{EveryShared: true}})),
			"choose": second(e.svc.SetWorkspaceAgentChoice(e.ctx, p, l.Agent.ID, core.ConnectionChoice{EveryShared: true})),
			"reset":  second(e.svc.ResetWorkspaceAgentKey(e.ctx, p, l.Agent.ID)),
			"end":    e.svc.EndWorkspaceAgent(e.ctx, p, l.Agent.ID),
		} {
			if code(err) != problem.InsufficientScope {
				t.Errorf("%s, %s: %v", who, what, err)
			}
		}
	}
}

// A person's agent isn't the workspace's: an admin can't widen, reset or end it from here, nor a helper of the workspace's own.
func TestWorkspaceAgentsAreNobodyElses(t *testing.T) {
	e := setup(t)
	l, k, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true})
	if err != nil {
		t.Fatal(err)
	}
	persons, _ := e.agent(e.web(e.owner), "persons")
	helper, _ := e.agent(e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k), "helper")
	for name, id := range map[string]core.AgentID{"a person's": persons.ID, "a helper": helper.ID, "unknown": core.AgentID(ids.New(ids.PrefixAgent)), "no id": "x"} {
		for what, err := range map[string]error{
			"choose": second(e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), id, core.ConnectionChoice{EveryShared: true})),
			"reset":  second(e.svc.ResetWorkspaceAgentKey(e.ctx, e.admin(), id)),
			"end":    e.svc.EndWorkspaceAgent(e.ctx, e.admin(), id),
		} {
			if code(err) != problem.NotFound {
				t.Errorf("%s, %s: %v", name, what, err)
			}
		}
	}
	if list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin()); err != nil || len(list) != 1 {
		t.Errorf("%+v, %v", list, err)
	}
}

// It gets no right that an agent of the workspace can't have, and no second one takes its name.
func TestWorkspaceAgentLimits(t *testing.T) {
	e := setup(t)
	make := func(name string, r core.AgentLoginRequest) (core.AgentLogin, error) {
		return e.svc.CreateWorkspaceAgent(e.ctx, e.admin(), core.WorkspaceAgentRequest{Name: name, JKT: tokenstest.NewES256().JKT(),
			Choice: core.ConnectionChoice{EveryShared: true}, Login: r})
	}
	for _, s := range []string{core.ScopeAdminUsers, core.ScopeApprovalsDecide, core.ScopeEventsWatch} {
		if _, err := make("x", core.AgentLoginRequest{Scopes: []string{s}}); code(err) != problem.InsufficientScope {
			t.Errorf("%s: %v", s, err)
		}
	}
	if _, err := make("x", core.AgentLoginRequest{May: map[string][]string{"a": {"read"}}}); code(err) != problem.InvalidInput {
		t.Errorf("a limit that it would not keep: %v", err)
	}
	l, err := make("reader", core.AgentLoginRequest{Scopes: []string{core.ScopeOpsRead}, Resources: []string{"api"}})
	if err != nil || !slices.Equal(l.Scopes, []string{core.ScopeOpsRead}) || len(l.RefreshTokens) != 1 {
		t.Fatalf("%+v, %v", l, err)
	}
	if _, err := make("reader", core.AgentLoginRequest{}); code(err) != problem.Conflict {
		t.Errorf("a second one of that name: %v", err)
	}
}

// A new key ends the old one, and the agent goes on with it as the workspace's.
func TestResetAWorkspaceAgent(t *testing.T) {
	e := setup(t)
	l, k, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true})
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.ResetWorkspaceAgentKey(e.ctx, e.admin(), l.Agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.refreshAt(k, l.RefreshTokens["/v1"]); err == nil {
		t.Error("the old key still works")
	}
	if list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin()); err != nil || len(list) != 1 || !list[0].AwaitsKey {
		t.Errorf("%+v, %v", list, err)
	}
	next := tokenstest.NewES256()
	logins, err := e.bind(l.Agent.ID, next, c.Code)
	if err != nil || len(logins) != 1 {
		t.Fatalf("%+v, %v", logins, err)
	}
	if p := e.mustVerify(e.mustRefreshAt(next, logins[0].RefreshTokens["/v1"]).AccessToken, next); p.Of() != core.OfWorkspace {
		t.Errorf("%+v", p)
	}
}

// Nothing starts in a managed workspace without its app.
func TestNoWorkspaceAgentInAManagedWorkspace(t *testing.T) {
	m := setupManaged(t)
	if _, _, err := m.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true}); err == nil {
		t.Error("made one")
	}
}

var _ core.WorkspaceAgentAdmin = (*tokens.Service)(nil)
