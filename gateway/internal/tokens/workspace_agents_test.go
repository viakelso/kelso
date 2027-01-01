package tokens_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/events"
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
	v, err := e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, core.ConnectionChoice{Connections: []string{other}}, true)
	if err != nil || len(v.Given) != 1 || v.Given[0].Label != "other" || !v.Given[0].Usable || sees(given) || !sees(other) {
		t.Fatalf("%+v, %v: given %v, other %v", v, err, sees(given), sees(other))
	}
	if v, err = e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, core.ConnectionChoice{EveryShared: true}, true); err != nil ||
		!v.EveryShared || len(v.Given) != 0 || !sees(given) || !sees(e.connection("later")) {
		t.Fatalf("every shared one: %+v, %v", v, err)
	}
	e.exec(`INSERT INTO kept_items (workspace_id, connection_id, op, item, input, renew_at, next_try, call_id, chain, consumer, created_at)
		SELECT $1, $2, 'slack.draft.renew', i, '{}', now(), now(), 'call_x', ARRAY[c], 'kelso', now() FROM (VALUES ('Q1', $3), ('Q2', $4)) v (i, c)`,
		string(e.wsp), given, string(l.Agent.ID), string(e.owner))
	list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin())
	if err != nil || len(list) != 1 || list[0].Name != "nightly" || list[0].Drafts != 1 || list[0].Responsible != core.UserID(e.owner) || list[0].Access == nil {
		t.Fatalf("%+v, %v", list, err)
	}
	subs, err := events.NewQueue(events.QueueConfig{Store: e.st, Keys: e.keys, Wrapper: e.kw, Audit: e.audit, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	person := e.web(e.owner)
	person.Scopes = []string{core.ScopeEventsRead}
	for _, by := range []core.Principal{p, person} {
		if _, err := subs.Create(e.ctx, by, core.SubscriptionRequest{}); err != nil {
			t.Fatal(err)
		}
	}
	attempts := 0
	e.audit.Fail = func(entry core.AuditEntry) error {
		if entry.Event == core.EventSubscriptionDeleted {
			attempts++
			if attempts == 1 {
				return errors.New("cleanup unavailable")
			}
		}
		return nil
	}
	if err := e.svc.EndWorkspaceAgent(e.ctx, e.admin(), l.Agent.ID); err != nil {
		t.Fatal(err)
	}
	if attempts != 0 {
		t.Fatal("ending waited for subscription cleanup")
	}
	if _, err := subs.Sweep(e.ctx, e.wsp); err == nil || attempts != 1 {
		t.Fatalf("first cleanup: %v, %d attempts", err, attempts)
	}
	if _, err := subs.Sweep(e.ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	if left, err := subs.List(e.ctx, person, 10, ""); err != nil || len(left.Items) != 1 {
		t.Errorf("subscriptions left: %+v, %v", left.Items, err)
	}
	if left, err := subs.List(e.ctx, p, 10, ""); err != nil || len(left.Items) != 0 {
		t.Errorf("its own subscriptions left: %+v, %v", left.Items, err)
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
		May: map[string][]string{con: {"read"}}}, true)
	if err != nil || len(v.Given) != 2 || !slices.Equal(v.Given[0].May, []string{"read"}) || v.Given[1].May != nil {
		t.Fatalf("%+v, %v", v, err)
	}
	if left(tok, k, con) == "" || left(ht, hk, con) == "" || left(tok, k, other) != "" {
		t.Errorf("agent %q, helper %q, other connection %q", left(tok, k, con), left(ht, hk, con), left(tok, k, other))
	}
	if _, err := e.exchange(tok, h, hk, exch{scope: "ops:read", constraints: `{"connections":["given"],"may":{"given":["read","write"]}}`}); err == nil {
		t.Error("a helper asks for more than the agent may")
	}
	if _, err := e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, core.ConnectionChoice{Connections: []string{con}}, true); err != nil || left(tok, k, con) != "" {
		t.Errorf("the limit stays: %v", err)
	}
	for name, c := range map[string]core.ConnectionChoice{
		"every one":                {EveryShared: true, May: map[string][]string{con: {"read"}}},
		"one that isn't named":     {Connections: []string{con}, May: map[string][]string{other: {"read"}}},
		"one by its name":          {Connections: []string{con}, May: map[string][]string{"given": {"read"}}},
		"nothing":                  {Connections: []string{con}, May: map[string][]string{con: {}}},
		"something without a name": {Connections: []string{con}, May: map[string][]string{con: {"read", "all"}}},
	} {
		if _, err := e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, c, true); code(err) != problem.InvalidInput {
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
			"choose": second(e.svc.SetWorkspaceAgentChoice(e.ctx, p, l.Agent.ID, core.ConnectionChoice{EveryShared: true}, true)),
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
			"choose": second(e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), id, core.ConnectionChoice{EveryShared: true}, true)),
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
	for _, s := range []string{core.ScopeAdminUsers, core.ScopeApprovalsDecide, core.ScopeAdminConnections} {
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

// agentStepUp is a context with the confirmation of act, as the HTTP layer hands it on.
func (e *env) agentStepUp(act core.WorkspaceAgentAct, agent core.AgentID, req core.WorkspaceAgentRequest) (context.Context, []string) {
	e.t.Helper()
	lines, err := e.svc.WorkspaceAgentStepUpDetails(e.ctx, e.admin(), act, agent, req)
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, _ := core.WithStepUpShown(core.WithStepUp(e.ctx))
	core.VerifiedStepUpShown(ctx, lines)
	return ctx, lines
}

// topAdmin is a person's kelso login --admin.
func (e *env) topAdmin(user ids.UserID) core.Principal {
	e.t.Helper()
	k, p := tokenstest.NewEd25519(), e.web(user)
	e.signedIn(user, k)
	v, c := tokenstest.PKCE()
	req := topRequest(c, k, 0)
	req.Scope = core.ScopeAdminUsers + " " + core.ScopeAdminConnections
	r, err := e.svc.DecideAuthorization(e.ctx, p, req, core.AuthorizationDecision{Allow: true, PasskeyAt: p.AuthTime})
	if err != nil {
		e.t.Fatal(err)
	}
	tok, err := e.redeem(k, codeOf(e.t, r), v)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.mustVerify(tok.AccessToken, k)
}

// Somebody who loses the right while their change waits for it doesn't get it through: an agent of the workspace goes on without
// them, so nothing would take it back. The same for a login that is signed out meanwhile.
func TestNobodyChangesAWorkspaceAgentOnARightTheyLost(t *testing.T) {
	const demoted = `WITH u AS (SELECT id FROM users WHERE id = $1 FOR UPDATE) DELETE FROM role_bindings b USING u WHERE b.user_id = u.id`
	for name, c := range map[string]struct {
		top  bool
		sql  string
		want problem.Code
	}{
		"demoted":              {false, demoted, problem.InsufficientScope},
		"demoted, in the CLI":  {true, demoted, problem.InsufficientScope},
		"disabled":             {false, `UPDATE users SET status = 'disabled' WHERE id = $1`, problem.NotAMember},
		"disabled, in the CLI": {true, `UPDATE users SET status = 'disabled' WHERE id = $1`, problem.NotAMember},
		"removed":              {false, `UPDATE users SET status = 'left' WHERE id = $1`, problem.NotAMember},
		"signed out":           {true, `UPDATE token_families SET revoked_at = clock_timestamp() WHERE root_principal_id = $1 AND level = 'top'`, problem.Unauthenticated},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			con := e.connection("given")
			l, k, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{Connections: []string{con}})
			if err != nil {
				t.Fatal(err)
			}
			changes := map[string]func(p core.Principal) error{
				"make": func(p core.Principal) error {
					_, err := e.svc.CreateWorkspaceAgent(e.ctx, p, core.WorkspaceAgentRequest{Name: "another", JKT: tokenstest.NewES256().JKT(), Choice: core.ConnectionChoice{EveryShared: true}})
					return err
				},
				"choose": func(p core.Principal) error {
					_, err := e.svc.SetWorkspaceAgentChoice(e.ctx, p, l.Agent.ID, core.ConnectionChoice{EveryShared: true}, true)
					return err
				},
				"reset": func(p core.Principal) error { return second(e.svc.ResetWorkspaceAgentKey(e.ctx, p, l.Agent.ID)) },
				"end":   func(p core.Principal) error { return e.svc.EndWorkspaceAgent(e.ctx, p, l.Agent.ID) },
			}
			for what, change := range changes {
				user := e.addUser("ada-"+what, store.RoleAdmin)
				p := e.web(user)
				p.Scopes = []string{core.ScopeAdminUsers, core.ScopeAdminConnections}
				if c.top {
					p = e.topAdmin(user)
				}
				tx := storetest.Uncommitted(t, e.db, c.sql, string(user))
				done := make(chan error, 1)
				go func() { done <- change(p) }()
				if !storetest.Open(t, e.db.AppDSN).WaitBlocked(e.ctx) {
					t.Fatalf("%s waits for nothing", what)
				}
				tx.Commit()
				if err := <-done; code(err) != c.want {
					t.Errorf("%s: %v, want %s", what, err, c.want)
				}
			}
			list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin())
			if err != nil || len(list) != 1 || list[0].EveryShared || list[0].AwaitsKey {
				t.Errorf("after the refusals: %+v, %v", list, err)
			}
			if _, err := e.refreshAt(k, l.RefreshTokens["/v1"]); err != nil {
				t.Errorf("the agent doesn't go on: %v", err)
			}
		})
	}
}

// A person who keeps the right does all of it in kelso login --admin too.
func TestWorkspaceAgentsInTheCLI(t *testing.T) {
	e := setup(t)
	p := e.topAdmin(e.owner)
	l, err := e.svc.CreateWorkspaceAgent(e.ctx, p, core.WorkspaceAgentRequest{Name: "nightly", JKT: tokenstest.NewES256().JKT(), Choice: core.ConnectionChoice{EveryShared: true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ResetWorkspaceAgentKey(e.ctx, p, l.Agent.ID); err != nil {
		t.Error(err)
	}
	if err := e.svc.EndWorkspaceAgent(e.ctx, p, l.Agent.ID); err != nil {
		t.Error(err)
	}
}

// What only takes away holds without a passkey, so that a stop never waits for one. Anything more needs it, also beside something less.
func TestOnlyMoreForAWorkspaceAgentNeedsStepUp(t *testing.T) {
	e := setup(t)
	a, b, c := e.connection("a"), e.connection("b"), e.connection("c")
	l, _, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true})
	if err != nil {
		t.Fatal(err)
	}
	read := func(con string) map[string][]string { return map[string][]string{con: {"read"}} }
	for _, x := range []struct {
		name  string
		c     core.ConnectionChoice
		needs bool
	}{
		{"two of all", core.ConnectionChoice{Connections: []string{a, b}}, false},
		{"less on one", core.ConnectionChoice{Connections: []string{a, b}, May: read(a)}, false},
		{"the same", core.ConnectionChoice{Connections: []string{a, b}, May: read(a)}, false},
		{"its limit off", core.ConnectionChoice{Connections: []string{a, b}}, true},
		{"one for another", core.ConnectionChoice{Connections: []string{b, c}, May: read(c)}, true},
		{"every one", core.ConnectionChoice{EveryShared: true}, true},
		{"one fewer", core.ConnectionChoice{Connections: []string{b}}, false},
	} {
		v, err := e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, x.c, false)
		if x.needs && code(err) != problem.StepUpRequired || !x.needs && (err != nil || len(v.Given) != len(x.c.Connections)) {
			t.Errorf("%s: %+v, %v", x.name, v, err)
		}
	}
}

// The passkey page names what comes, what goes, and where the agent may do more or less, and a chosen connection whose list leaves the
// agent out.
func TestTheLinesOfAWorkspaceAgent(t *testing.T) {
	e := setup(t)
	a, b, c, same := e.connection("a"), e.connection("b"), e.connection("c"), e.connection("same")
	storetest.AddConnectionMember(t, e.db, string(e.wsp), c, string(e.owner), "")
	choice := core.ConnectionChoice{Connections: []string{a, b, same}, May: map[string][]string{a: {"read"}}}
	_, lines := e.agentStepUp(core.MakeWorkspaceAgent, "", core.WorkspaceAgentRequest{Name: "nightly", Choice: core.ConnectionChoice{Connections: []string{c}}})
	leftOut := "It can't use this one yet, whose list of who may use it doesn't name it: c (github, " + c + ")"
	if !slices.Contains(lines, leftOut) {
		t.Errorf("making one: %q", lines)
	}
	l, _, err := e.makeWorkspaceAgent("nightly", choice)
	if err != nil {
		t.Fatal(err)
	}
	_, lines = e.agentStepUp(core.ChooseForWorkspaceAgent, l.Agent.ID, core.WorkspaceAgentRequest{Choice: core.ConnectionChoice{Connections: []string{a, c, same}}})
	for _, want := range []string{"Before: a (github, " + a + "), where it may only read", "After: a (github, " + a + "), where it may do what the workspace's rules allow",
		"No longer: b (github, " + b + ")", "New: c (github, " + c + "), where it may do what the workspace's rules allow", "As before: 1 of its connections", leftOut} {
		if !slices.Contains(lines, want) {
			t.Errorf("without %q: %q", want, lines)
		}
	}
}

// What was confirmed is what happens: a connection renamed or removed between the passkey and the change stops it, also one whose
// change is only just being stored.
func TestAWorkspaceAgentGetsWhatWasShown(t *testing.T) {
	e := setup(t)
	con, other := e.connection("given"), e.connection("other")
	l, _, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{Connections: []string{other}})
	if err != nil {
		t.Fatal(err)
	}
	req := core.WorkspaceAgentRequest{Name: "another", JKT: tokenstest.NewES256().JKT(), Choice: core.ConnectionChoice{Connections: []string{con}}}
	for name, change := range map[string]func() (act core.WorkspaceAgentAct, do func(ctx context.Context) error){
		"make": func() (core.WorkspaceAgentAct, func(ctx context.Context) error) {
			return core.MakeWorkspaceAgent, func(ctx context.Context) error { return second(e.svc.CreateWorkspaceAgent(ctx, e.admin(), req)) }
		},
		"choose": func() (core.WorkspaceAgentAct, func(ctx context.Context) error) {
			return core.ChooseForWorkspaceAgent, func(ctx context.Context) error {
				return second(e.svc.SetWorkspaceAgentChoice(ctx, e.admin(), l.Agent.ID, req.Choice, true))
			}
		},
	} {
		act, do := change()
		ctx, _ := e.agentStepUp(act, l.Agent.ID, req)
		tx := storetest.Uncommitted(t, e.db, `UPDATE connections SET label = label || '-new' WHERE id = $1`, con)
		done := make(chan error, 1)
		go func() { done <- do(ctx) }()
		if !storetest.Open(t, e.db.AppDSN).WaitBlocked(e.ctx) {
			t.Fatalf("%s waits for nothing", name)
		}
		tx.Commit()
		if err := <-done; code(err) != problem.Conflict {
			t.Errorf("%s with another name: %v", name, err)
		}
	}
	if list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin()); err != nil || len(list) != 1 || list[0].Given[0].Label != "other" {
		t.Errorf("%+v, %v", list, err)
	}
	ctx, _ := e.agentStepUp(core.ChooseForWorkspaceAgent, l.Agent.ID, req)
	if _, err := e.svc.SetWorkspaceAgentChoice(ctx, e.admin(), l.Agent.ID, req.Choice, true); err != nil {
		t.Errorf("unchanged: %v", err)
	}
}

// An access that ended unused comes back with a new key: the same agent, connections and rights, an age counted from now, and
// everything that it ever read. One that was ended on purpose stays ended.
func TestANewKeyBringsAWorkspaceAgentBack(t *testing.T) {
	e := setup(t)
	con := e.connection("given")
	k := tokenstest.NewES256()
	l, err := e.svc.CreateWorkspaceAgent(e.ctx, e.admin(), core.WorkspaceAgentRequest{Name: "quarterly", JKT: k.JKT(), Choice: core.ConnectionChoice{Connections: []string{con}},
		Login: core.AgentLoginRequest{Scopes: []string{core.ScopeOpsRead}}})
	if err != nil {
		t.Fatal(err)
	}
	p := e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	e.taint(l.Session, core.TaintHigh)
	for _, swept := range []bool{false, true} {
		e.usedBefore(p.Access, 40*day, daySec)
		if swept {
			storetest.PassTime(t, e.db, time.Minute)
			if _, err := e.svc.SweepSignedOut(e.ctx, e.wsp); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := e.refreshAt(k, l.RefreshTokens["/v1"]); err == nil {
			t.Fatal("its access hasn't ended")
		}
		ctx, lines := e.agentStepUp(core.ResetWorkspaceAgent, l.Agent.ID, core.WorkspaceAgentRequest{})
		if !strings.Contains(strings.Join(lines, "\n"), "Its access has ended") {
			t.Errorf("shown %q", lines)
		}
		c, err := e.svc.ResetWorkspaceAgentKey(ctx, e.admin(), l.Agent.ID)
		if err != nil {
			t.Fatal(err)
		}
		k = tokenstest.NewES256()
		logins, err := e.bind(l.Agent.ID, k, c.Code)
		if err != nil || len(logins) != 1 || len(logins[0].RefreshTokens) != 1 && len(logins[0].RefreshTokens) != 2 || !slices.Equal(logins[0].Scopes, []string{core.ScopeOpsRead}) {
			t.Fatalf("%+v, %v", logins, err)
		}
		l.RefreshTokens = logins[0].RefreshTokens
		tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
		was := p
		p = e.mustVerify(tok.AccessToken, k)
		if p.ID != was.ID || p.Of() != core.OfWorkspace || p.Access == was.Access || e.familyOf(p.Access).CreatedAt.Before(e.familyOf(was.Access).CreatedAt) {
			t.Errorf("acts as %+v", p)
		}
		if ws := e.workSession(p.Session); ws.Taint != string(core.TaintHigh) {
			t.Errorf("an end washed the taint off: %s", ws.Taint)
		}
		v, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin())
		if err != nil || len(v) != 1 || v[0].Access == nil || v[0].Access.Soon || len(v[0].Given) != 1 || v[0].Given[0].ID != core.ConnectionID(con) {
			t.Errorf("%+v, %v", v, err)
		}
		l.RefreshTokens["/v1"] = tok.RefreshToken
	}
	if err := e.svc.EndWorkspaceAgent(e.ctx, e.admin(), l.Agent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ResetWorkspaceAgentKey(e.ctx, e.admin(), l.Agent.ID); code(err) != problem.NotFound {
		t.Errorf("one that was ended: %v", err)
	}
}

// An end that was chosen counts from the new key on, as long as before.
func TestAChosenEndStartsAgainWithANewAccess(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewES256()
	l, err := e.svc.CreateWorkspaceAgent(e.ctx, e.admin(), core.WorkspaceAgentRequest{Name: "week", JKT: k.JKT(), Choice: core.ConnectionChoice{EveryShared: true},
		Login: core.AgentLoginRequest{TTL: 48 * time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	e.pass(50 * time.Hour)
	c, err := e.svc.ResetWorkspaceAgentKey(e.ctx, e.admin(), l.Agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	logins, err := e.bind(l.Agent.ID, tokenstest.NewES256(), c.Code)
	if err != nil || len(logins) != 1 || logins[0].ExpiresAt == nil || (time.Until(*logins[0].ExpiresAt)-48*time.Hour).Abs() > time.Minute {
		t.Errorf("%+v, %v", logins, err)
	}
}

// A bundle and the limits of a login are a person's. An agent of the workspace has its own choice, and neither changes it.
func TestAWorkspaceAgentHasNoBundleAndNoLimitsOfAPerson(t *testing.T) {
	e := setup(t)
	con := e.connection("given")
	l, _, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{Connections: []string{con}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.svc.CreateBundle(e.ctx, e.web(e.owner), core.BundleWrite{Name: "mine", Connections: []string{con}})
	if err != nil {
		t.Fatal(err)
	}
	follow := core.AgentLoginRequest{Follow: []core.FollowBundle{{Bundle: b.ID}}}
	if _, err := e.svc.CreateWorkspaceAgent(e.ctx, e.admin(), core.WorkspaceAgentRequest{Name: "follower", JKT: tokenstest.NewES256().JKT(),
		Choice: core.ConnectionChoice{Connections: []string{con}}, Login: follow}); code(err) != problem.InvalidInput {
		t.Errorf("one that follows a bundle: %v", err)
	}
	if _, err := e.svc.CreateAgentLogin(e.ctx, e.admin(), l.Agent.ID, follow); code(err) != problem.NotFound {
		t.Errorf("a login that follows one: %v", err)
	}
	if _, err := e.svc.AgentLimits(e.ctx, e.admin(), l.Agent.ID); code(err) != problem.NotFound {
		t.Errorf("its limits: %v", err)
	}
	if _, err := e.svc.SetAgentLimits(e.ctx, e.admin(), l.Agent.ID, "x", core.LimitsOfAgent{}, true); code(err) != problem.NotFound {
		t.Errorf("other limits: %v", err)
	}
}

// Open streams read their catalog again when the choice changes, and not after a refusal.
func TestAChangedChoiceIsToldToStreams(t *testing.T) {
	told := 0
	e := setupDeps(t, func(d *tokens.Deps) { d.CatalogChanged = func() { told++ } })
	con := e.connection("given")
	l, _, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{Connections: []string{con}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, core.ConnectionChoice{EveryShared: true}, false); err == nil || told != 0 {
		t.Errorf("refused: %v, told %d", err, told)
	}
	if _, err := e.svc.SetWorkspaceAgentChoice(e.ctx, e.admin(), l.Agent.ID, core.ConnectionChoice{EveryShared: true}, true); err != nil || told != 1 {
		t.Errorf("%v, told %d", err, told)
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
	c, err := e.svc.ResetWorkspaceAgentKey(e.ctx, e.admin(), l.Agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	k = tokenstest.NewES256()
	logins, err := e.bind(l.Agent.ID, k, c.Code)
	if err != nil || len(logins) != 1 {
		t.Fatalf("%+v, %v", logins, err)
	}
	near(e.owner, 1, true) // a new key moves no end, so nobody is told again
	near(ada, 1, true)
	agent = e.mustVerify(e.mustRefreshAt(k, logins[0].RefreshTokens["/v1"]).AccessToken, k)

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

// "Every shared one" still leaves out those whose list of members doesn't name the agent: the confirmation and the list say which, and the
// choice stays possible. One that only a chosen agent misses is no news for another choice.
func TestWhatLeavesOutAnAgentWithEverySharedConnection(t *testing.T) {
	e := setup(t)
	e.connection("open")
	closed := e.connection("closed")
	storetest.AddConnectionMember(t, e.db, string(e.wsp), closed, string(e.owner), "")
	every := core.ConnectionChoice{EveryShared: true}
	line := "It can't use this one yet, whose list of who may use it doesn't name it: closed (github, " + closed + ")"
	_, lines := e.agentStepUp(core.MakeWorkspaceAgent, "", core.WorkspaceAgentRequest{Name: "nightly", Choice: every})
	if !slices.Contains(lines, line) || strings.Contains(strings.Join(lines, "\n"), "open (github") {
		t.Errorf("making one: %q", lines)
	}
	l, err := e.svc.CreateWorkspaceAgent(e.ctx, e.admin(), core.WorkspaceAgentRequest{Name: "nightly", JKT: tokenstest.NewES256().JKT(), Choice: every})
	if err != nil {
		t.Fatal(err)
	}
	if list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin()); err != nil || len(list[0].LeftOut) != 1 || list[0].LeftOut[0].Label != "closed" {
		t.Errorf("the list: %+v, %v", list, err)
	}
	storetest.AddConnectionMember(t, e.db, string(e.wsp), closed, string(l.Agent.ID), "")
	if list, err := e.svc.ListWorkspaceAgents(e.ctx, e.admin()); err != nil || len(list[0].LeftOut) != 0 {
		t.Errorf("once the list names it: %+v, %v", list, err)
	}
}
