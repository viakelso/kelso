package tokens_test

import (
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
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
	l, k, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{Connections: []string{given}})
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
		"personal": {Connections: []string{personal}}, "a name": {Connections: []string{"given"}}, "unknown": {Connections: []string{ids.New(ids.PrefixConnection)}},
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

// What it may do on a connection holds at the next use, for the token it has and for a helper that got its token before; and it is
// taken off the same way. No helper gets more by asking for it.
func TestWorkspaceAgentMay(t *testing.T) {
	e := setup(t)
	con, other := e.connection("given"), e.connection("other")
	l, k, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{Connections: []string{con, other}})
	if err != nil {
		t.Fatal(err)
	}
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken
	h, hk := e.agent(e.mustVerify(tok, k), "helper")
	ht := e.mustExchange(tok, h, hk, exch{scope: "ops:read"}).AccessToken
	left := func(tok string, k *tokenstest.Key, con string) string {
		t.Helper()
		return e.mustVerify(tok, k).Constraints.LeavesOut(core.ConnectionID(con), []string{"write"})
	}
	if left(tok, k, con) != "" {
		t.Fatal("limited before anybody said so")
	}
	v, err := e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, core.ConnectionChoice{Connections: []string{con, other},
		May: map[string][]string{con: {"read"}}})
	if err != nil || len(v.Given) != 2 || !slices.Equal(v.Given[0].May, []string{"read"}) || v.Given[1].May != nil {
		t.Fatalf("%+v, %v", v, err)
	}
	if left(tok, k, con) == "" || left(ht, hk, con) == "" || left(tok, k, other) != "" {
		t.Errorf("agent %q, helper %q, other connection %q", left(tok, k, con), left(ht, hk, con), left(tok, k, other))
	}
	if _, err := e.exchange(tok, h, hk, exch{scope: "ops:read", constraints: `{"connections":["given"],"may":{"given":["read","write"]}}`}); err == nil {
		t.Error("a helper asks for more than the agent may")
	}
	if _, err := e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, core.ConnectionChoice{Connections: []string{con}}); err != nil || left(tok, k, con) != "" {
		t.Errorf("the limit stays: %v", err)
	}
	for name, c := range map[string]core.ConnectionChoice{
		"every one":                {EveryShared: true, May: map[string][]string{con: {"read"}}},
		"one that isn't named":     {Connections: []string{con}, May: map[string][]string{other: {"read"}}},
		"one by its name":          {Connections: []string{con}, May: map[string][]string{"given": {"read"}}},
		"nothing":                  {Connections: []string{con}, May: map[string][]string{con: {}}},
		"something without a name": {Connections: []string{con}, May: map[string][]string{con: {"read", "all"}}},
	} {
		if _, err := e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, c); code(err) != problem.InvalidInput {
			t.Errorf("%s: %v", name, err)
		}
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

// An agent of the workspace has no person of its own, so each owner and admin hears that its access ends, each once, and can keep it.
// What one of them was told of isn't told to the others, and a member hears nothing.
func TestOwnersAndAdminsHearOfAWorkspaceAgentsEnd(t *testing.T) {
	e := setup(t)
	l, k, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true})
	if err != nil {
		t.Fatal(err)
	}
	agent := e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	ada, bob := e.addUser("ada", store.RoleAdmin), e.addUser("bob")
	near := func(u core.UserID, want int, told bool) []core.NearEnd {
		t.Helper()
		got, err := e.svc.NearEnds(e.ctx, e.wsp, u)
		if err != nil || len(got) != want || want > 0 && (got[0].Told != told || got[0].Name != "nightly" || !got[0].OfWorkspace) {
			t.Fatalf("%s: %+v %v", u, got, err)
		}
		return got
	}
	e.usedBefore(agent.Family, 25*day, daySec)
	near(bob, 0, false)
	if err := e.svc.ToldEnds(e.ctx, e.wsp, e.owner, near(e.owner, 1, false)); err != nil {
		t.Fatal(err)
	}
	near(e.owner, 1, true)
	if err := e.svc.ToldEnds(e.ctx, e.wsp, ada, near(ada, 1, false)); err != nil {
		t.Fatal(err)
	}
	near(ada, 1, true)

	if _, err := e.svc.KeepAccess(e.ctx, e.web(bob), string(l.Agent.ID), core.KeepNow); code(err) != problem.NotFound {
		t.Errorf("a member keeps it: %v", err)
	}
	admin := e.web(ada)
	admin.Scopes = []string{core.ScopeAdminUsers, core.ScopeAdminConnections}
	if end, err := e.svc.KeepAccess(e.ctx, admin, string(l.Agent.ID), core.KeepNow); err != nil || end.Soon {
		t.Errorf("an admin keeps it: %+v %v", end, err)
	}
	near(e.owner, 0, false)

	e.usedBefore(agent.Family, 40*day, daySec)
	storetest.PassTime(t, e.db, time.Minute)
	if _, err := e.svc.SweepSignedOut(e.ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	ended := func(p core.Principal) int {
		t.Helper()
		got, err := e.svc.Ended(e.ctx, p)
		if err != nil || len(got) > 0 && (got[0].Name != "nightly" || !got[0].OfWorkspace) {
			t.Fatalf("ended: %+v %v", got, err)
		}
		return len(got)
	}
	if o, a, b := ended(e.admin()), ended(admin), ended(e.web(bob)); o != 1 || a != 1 || b != 0 {
		t.Errorf("told after the end: owner %d, admin %d, member %d", o, a, b)
	}
	if err := e.svc.EndSeen(e.ctx, e.web(bob), string(l.Agent.ID)); err != nil || ended(admin) != 1 {
		t.Errorf("a member puts it away: %v", err)
	}
	if err := e.svc.EndSeen(e.ctx, admin, string(l.Agent.ID)); err != nil || ended(e.admin()) != 0 {
		t.Errorf("an admin has seen it: %v", err)
	}
}
