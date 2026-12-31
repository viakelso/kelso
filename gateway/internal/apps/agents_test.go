package apps_test

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// An app acts as its person, and yet it sees and removes only the agents that it made itself for them: not those that the
// person made, nor another app's, nor those it made for somebody else. The log names the app, and the person sees them all.
func TestAnAppHasOnlyItsOwnAgents(t *testing.T) {
	e := setup(t)
	mine, other := e.register(nil), e.register(nil)
	as := func(c *client, user ids.UserID) core.Principal {
		t.Helper()
		return e.mustVerify(c.connect(user, "ops:read", nil).AccessToken)
	}
	app := as(mine, e.owner)
	person := e.web(e.owner)
	make1 := func(p core.Principal) core.AgentID {
		t.Helper()
		// One name for all: a refusal would tell one of them what another has.
		a, err := e.svc.CreateAgent(e.ctx, p, "helper", tokenstest.NewES256().JKT())
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	own := make1(app)
	foreign := map[string]core.AgentID{"the person's": make1(person), "another app's": make1(as(other, e.owner)),
		"another person's": make1(as(mine, e.addUser("other")))}

	list := func(p core.Principal) []core.AgentRecord {
		t.Helper()
		got, _, err := e.svc.ListAgents(e.ctx, p, core.TokenPage{})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := list(app); len(got) != 1 || got[0].ID != own {
		t.Errorf("the app sees %+v, not only %s", got, own)
	}
	for whose, id := range foreign {
		if err := e.svc.DeleteAgent(e.ctx, app, id); code(err) != problem.NotFound {
			t.Errorf("the app removes %s agent: %v", whose, err)
		}
	}
	if n := len(e.events("agent.deleted")); n != 0 {
		t.Errorf("%d agents removed", n)
	}
	if got := list(person); len(got) != 3 {
		t.Errorf("the person sees %+v", got)
	}
	if err := e.svc.DeleteAgent(e.ctx, app, own); err != nil {
		t.Fatal(err)
	}
	gone := e.events("agent.deleted")
	if len(gone) != 1 || gone[0].Fields["agent"] != string(own) || gone[0].Fields["by"] != string(mine.app.App) || gone[0].Fields["user"] != string(e.owner) {
		t.Errorf("the log says %+v", gone)
	}
	if made := e.events("agent.created"); len(made) != 4 || made[0].Fields["by"] != string(mine.app.App) || made[1].Fields["by"] == string(mine.app.App) {
		t.Errorf("the log says %+v", made)
	}
}

// The person's list of devices names the app that made an agent, so that two of one name can be told apart.
func TestThePersonSeesWhichAppMadeAnAgent(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
	c := e.register(&reg)
	tok := c.connect(e.owner, "ops:read agents:mint", nil)
	r, _, err := c.mintAgent(e.mustVerify(tok.AccessToken), tok.AccessToken, "", "")
	if err != nil {
		t.Fatal(err)
	}
	agent := e.mustVerify(r.AccessToken)
	list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != agent.ID || list[0].AppName != c.app.Name || c.app.Name == "" {
		t.Errorf("the list has %+v, made by %q", list, c.app.Name)
	}
	// It acts for the app, and has no agents of the app's.
	if got, _, err := e.svc.ListAgents(e.ctx, agent, core.TokenPage{}); err != nil || len(got) != 0 {
		t.Errorf("the agent sees %+v, %v", got, err)
	}
}
