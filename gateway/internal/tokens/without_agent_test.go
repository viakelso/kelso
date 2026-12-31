package tokens_test

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// A person states of their own device that no AI agent is behind it. That holds for the device's own calls to the API and for
// nothing else: not for the agents under it, not for /mcp, not for another device. It can be taken back at once.
func TestADeviceIsStatedToBeWithoutAgent(t *testing.T) {
	e := setup(t)
	dev, dk, p := e.device(allScope)
	other, ok, _ := e.device(allScope)
	a, ak := e.agent(p, "helper")
	agent := e.mustExchange(dev.AccessToken, a, ak, exch{})
	mcp, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	uses := func(when string, device core.Use) {
		t.Helper()
		if u := e.mustVerify(dev.AccessToken, dk).Use(); u != device {
			t.Errorf("%s the device's calls are %q, want %q", when, u, device)
		}
		atMCP, err := e.verify(mcp.AccessToken, dk, "/mcp")
		if err != nil {
			t.Fatal(err)
		}
		for name, u := range map[string]core.Use{"its agent": e.mustVerify(agent.AccessToken, ak).Use(), "/mcp": atMCP.Use(),
			"another device": e.mustVerify(other.AccessToken, ok).Use()} {
			if u != core.UseAgent {
				t.Errorf("%s the calls of %s are %q", when, name, u)
			}
		}
	}
	uses("before", core.UseAgent)

	web := e.web(e.owner)
	for name, c := range map[string]struct {
		by   core.Principal
		of   core.PrincipalID
		want problem.Code
	}{
		"the device itself": {p, p.ID, problem.InsufficientScope},
		"another person":    {e.web(e.addUser("bob")), p.ID, problem.NotFound},
		"of an agent":       {web, core.PrincipalID(a.ID), problem.InvalidInput},
		"of an app":         {web, core.PrincipalID(ids.New(ids.PrefixApp)), problem.NotFound},
		"of no device":      {web, core.PrincipalID(ids.New(ids.PrefixDevice)), problem.NotFound},
	} {
		if err := e.svc.StateWithoutAgent(e.ctx, c.by, c.of, true); code(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
	uses("after refusals", core.UseAgent)

	if err := e.svc.StateWithoutAgent(e.ctx, web, p.ID, true); err != nil {
		t.Fatal(err)
	}
	uses("once stated", core.UseWithoutAgent)
	list, err := e.svc.ListSignedIn(e.ctx, web)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range list {
		if (d.WithoutAgentAt != nil) != (d.ID == p.ID) {
			t.Errorf("%s is listed with %v", d.ID, d.WithoutAgentAt)
		}
	}
	if err := e.svc.StateWithoutAgent(e.ctx, web, p.ID, false); err != nil {
		t.Fatal(err)
	}
	uses("once taken back", core.UseAgent)
}

func TestAWebSessionIsWithoutAgent(t *testing.T) {
	if u := (core.Principal{WebSession: "s"}).Use(); u != core.UseWithoutAgent {
		t.Errorf("a person in kelso's pages: %q", u)
	}
	if u := (core.Principal{}).Use(); u != core.UseAgent {
		t.Errorf("a caller of whom nothing is known: %q", u)
	}
}
