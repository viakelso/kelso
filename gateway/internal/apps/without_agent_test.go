package apps_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// An admin's statement that no AI agent is behind an app holds for the tokens the app has, at once, and not for the agents it
// mints. It is recorded with who made it and when, and can't stand beside "a model may read under its token".
func TestAnAppIsStatedToBeWithoutAgent(t *testing.T) {
	e := setup(t)
	r := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
	c := e.register(&r)
	admin, on, off := e.web(e.owner), true, false
	tok := c.connect(e.owner, "ops:read agents:mint", nil)
	agent, _, err := c.mintAgent(e.mustVerify(tok.AccessToken), tok.AccessToken, "", "")
	if err != nil {
		t.Fatal(err)
	}
	uses := func(when string, app core.Use) {
		t.Helper()
		if u := e.mustVerify(tok.AccessToken).Use(); u != app {
			t.Errorf("%s the app's calls are %q, want %q", when, u, app)
		}
		if u := e.mustVerify(agent.AccessToken).Use(); u != core.UseAgent {
			t.Errorf("%s its agent's calls are %q", when, u)
		}
	}
	uses("before", core.UseAgent)
	if _, err := e.reg.Change(e.ctx, admin, c.app.App, core.AppPatch{WithoutAgent: &on}, "", nil); code(err) != problem.StepUpRequired {
		t.Fatalf("stated without a step-up: %v", err)
	}
	uses("after a refusal", core.UseAgent)
	got, err := e.reg.Change(e.ctx, admin, c.app.App, core.AppPatch{WithoutAgent: &on}, "", e.stepUp())
	if err != nil || !got.WithoutAgent || got.WithoutAgentAt == nil || got.WithoutAgentBy != admin.ID {
		t.Fatalf("stated: %+v %v", got, err)
	}
	uses("once stated", core.UseWithoutAgent)

	// Another change, or stating it again, keeps who stated it and when.
	name := "Board 2"
	again, err := e.reg.Change(e.ctx, admin, c.app.App, core.AppPatch{Name: &name, WithoutAgent: &on}, "", nil)
	if err != nil || again.WithoutAgentAt == nil || !again.WithoutAgentAt.Equal(*got.WithoutAgentAt) {
		t.Fatalf("stated again: %+v %v", again, err)
	}
	auto := core.AutomationAutomated
	if _, err := e.reg.Change(e.ctx, admin, c.app.App, core.AppPatch{Automation: &auto}, "", nil); code(err) != problem.InvalidInput {
		t.Fatalf("automated beside the statement: %v", err)
	}
	if got, err = e.reg.Change(e.ctx, admin, c.app.App, core.AppPatch{WithoutAgent: &off}, "", nil); err != nil || got.WithoutAgent ||
		got.WithoutAgentAt != nil || got.WithoutAgentBy != "" {
		t.Fatalf("taken back: %+v %v", got, err)
	}
	uses("once taken back", core.UseAgent)

	ch := e.events(core.EventAppChanged)
	if len(ch) != 3 || ch[0].Fields["without_agent"] != true || ch[0].Fields["step_up"] == nil || ch[2].Fields["without_agent"] != false {
		t.Fatalf("app.changed %+v", ch)
	}
}

// A gateway of the version before the statement changes an app's automation and leaves the statement's columns alone. The
// database refuses the pair, and were it there all the same, the app's calls would count as an agent's.
func TestTheStatementNeverStandsBesideAutomated(t *testing.T) {
	e := setup(t)
	r := registration(tokenstest.NewES256(), core.ScopeOpsRead)
	c := e.register(&r)
	admin, on := e.web(e.owner), true
	tok := c.connect(e.owner, "ops:read", nil)
	if _, err := e.reg.Change(e.ctx, admin, c.app.App, core.AppPatch{WithoutAgent: &on}, "", e.stepUp()); err != nil {
		t.Fatal(err)
	}
	clients := e.db.QuotedSchema() + ".oauth_clients"
	for _, automation := range []string{"'automated'", "NULL"} {
		old := "UPDATE " + clients + " SET automation = " + automation + " WHERE app_id = '" + string(c.app.App) + "'"
		if err := storetest.TryAdmin(t, e.db, old); err == nil || !strings.Contains(err.Error(), "oauth_clients_without_agent_automation") {
			t.Fatalf("automation %v beside the statement: %v", automation, err)
		}
		if u := e.mustVerify(tok.AccessToken).Use(); u != core.UseWithoutAgent {
			t.Fatalf("after the refused change: %q", u)
		}
	}
	if err := storetest.TryAdmin(t, e.db, "ALTER TABLE "+clients+" DROP CONSTRAINT oauth_clients_without_agent_automation"); err != nil {
		t.Fatal(err)
	}
	for _, automation := range []string{"'automated'", "NULL"} {
		if err := storetest.TryAdmin(t, e.db, "UPDATE "+clients+" SET automation = "+automation+" WHERE app_id = '"+string(c.app.App)+"'"); err != nil {
			t.Fatal(err)
		}
		if u := e.mustVerify(tok.AccessToken).Use(); u != core.UseAgent {
			t.Errorf("automation %v beside the statement: the app's calls are %q", automation, u)
		}
	}
}
