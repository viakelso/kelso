package apps_test

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// An admin's statement that no AI agent is behind an app holds for the tokens the app has, at once, and not for the agents it
// mints. It is recorded with who made it and when, and can't stand beside "a model may read under its token".
func TestAnAppIsStatedToBeWithoutAgent(t *testing.T) {
	e := setup(t)
	e.connection("work", "workspace", "")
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
