package tokens_test

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/pkg/grant"
)

// Whoever holds a token that comes from a sign-in of the CLI is one of the person's programs, however many exchanges later
// and whatever client the request names: a registered app's client id makes it no app.
func TestConsumerOfTokens(t *testing.T) {
	apps := &fakes.Apps{}
	e := setupDeps(t, func(d *tokens.Deps) { d.Apps = apps })
	app, err := apps.Register(e.ctx, e.web(e.owner), core.AppRegistration{Name: "Planner", RedirectURIs: []string{"https://app.example/cb"},
		Grants: []string{tokens.GrantTokenExchange}, Scopes: []string{core.ScopeOpsRead}, Automation: core.AutomationInteractive,
		MintTaintFloor: core.TaintBase}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := e.web(e.owner).Consumer(); c != grant.ConsumerKelso {
		t.Errorf("a web session: %q", c)
	}
	tok, _, p := e.device("ops:read")
	for i, name := range []string{"the CLI", "its agent", "the agent's agent", "one more"} {
		if c := p.Consumer(); c != grant.ConsumerPrograms || p.App != "" {
			t.Fatalf("%s: consumer %q, app %q", name, c, p.App)
		}
		a, ak := e.agent(p, "agent-"+string(rune('a'+i)))
		// Naming the app is refused or ignored; it never makes the token the app's.
		if r, err := e.exchange(tok.AccessToken, a, ak, exch{clientID: app.ClientID}); err == nil {
			if c := e.mustVerify(r.AccessToken, ak).Consumer(); c != grant.ConsumerPrograms {
				t.Fatalf("an exchange of %s that names an app: %q", name, c)
			}
		}
		tok = e.mustExchange(tok.AccessToken, a, ak, exch{})
		p = e.mustVerify(tok.AccessToken, ak)
	}
	// An agent of the workspace has no person, and it and its helpers still aren't unknown: a withdrawal counts for them.
	l, k, err := e.makeWorkspaceAgent("nightly", core.ConnectionChoice{EveryShared: true})
	if err != nil {
		t.Fatal(err)
	}
	own := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	helper, hk := e.agent(e.mustVerify(own.AccessToken, k), "helper")
	for name, p := range map[string]core.Principal{"an agent of the workspace": e.mustVerify(own.AccessToken, k),
		"its helper": e.mustVerify(e.mustExchange(own.AccessToken, helper, hk, exch{}).AccessToken, hk)} {
		if c := p.Consumer(); c != grant.ConsumerPrograms || p.Of() != core.OfWorkspace {
			t.Errorf("%s: consumer %q, of %v", name, c, p.Of())
		}
	}
	// Somebody else's name on a request says nothing about who uses the connection.
	if c := (core.Principal{ID: core.PrincipalID(e.owner), ClientID: app.ClientID}).Consumer(); c != "" {
		t.Errorf("a principal without a session or a token: %q", c)
	}
}
