package apps_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// consent stores user's consent to the app directly, as a decision does.
func (c *client) consent(user ids.UserID, choice core.ConsentChoice) error {
	return c.e.st.WithWorkspace(c.e.ctx, c.e.wsp, func(q *store.Queries) error {
		return c.e.reg.Consent(c.e.ctx, q, c.e.wsp, user, c.app.App, choice)
	})
}

// add stores a new connection and joins it to the apps' grants as the admin service does when p adds it.
func (e *env) add(ctx context.Context, p core.Principal, connector, label, scope string, owner ids.UserID) (core.ConnectionID, []core.AppRef) {
	e.t.Helper()
	ref := core.ConnectionRef{ID: e.connectionOf(connector, label, scope, owner), Label: label, Connector: connector,
		Scope: scope, Owner: owner}
	var joined []core.AppRef
	e.q(func(q *store.Queries) (err error) {
		joined, err = e.reg.ConnectionAdded(ctx, q, p, ref)
		return err
	})
	e.reg.Announce(ctx, p, joined, ref)
	return ref.ID, joined
}

func (e *env) consentOf(user ids.UserID, app core.AppID) core.AppConsent {
	e.t.Helper()
	c, err := e.reg.ConsentOf(e.ctx, e.wsp, user, app)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) may(tok string, con core.ConnectionID) bool {
	e.t.Helper()
	return slices.Contains(e.mustVerify(tok).Constraints.Connections, string(con))
}

// A connection the user adds joins the apps whose consent holds a rule for its connector: at once for the tokens the
// app holds, recorded, and announced to the app's own subscriptions. Another connector's joins nothing.
func TestRuleJoinsNewConnections(t *testing.T) {
	e := setup(t)
	c, other := e.register(nil), e.register(nil)
	tok := c.connect(e.owner, "ops:read events:read", []core.ConnectionID{e.conA})
	otherTok := other.connect(e.owner, "ops:read events:read", []core.ConnectionID{e.conA})
	if err := c.consent(e.owner, core.ConsentChoice{Scopes: []string{"ops:read", "events:read"},
		Connections: []core.ConnectionID{e.conA}, Rules: []string{"github", "github"}}); err != nil {
		t.Fatal(err)
	}
	if ev := e.events(core.EventAppConsented); !slices.Equal(ev[len(ev)-1].Fields["rules"].([]string), []string{"github"}) {
		t.Fatalf("app.consented %+v", ev[len(ev)-1])
	}
	// A rule is about connections added later: conB exists already and stays out.
	if e.may(tok.AccessToken, e.conB) {
		t.Fatal("an existing connection joined by a rule")
	}
	app := e.mustVerify(tok.AccessToken)
	sub, err := e.subs.Create(e.ctx, app, core.SubscriptionRequest{SystemTypes: []string{"connection.granted"}})
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := e.subs.Create(e.ctx, e.mustVerify(otherTok.AccessToken), core.SubscriptionRequest{SystemTypes: []string{"connection.granted"}})
	if err != nil {
		t.Fatal(err)
	}

	id, joined := e.add(e.ctx, e.web(e.owner), "github", "second", "shared", "")
	if len(joined) != 1 || joined[0].App != c.app.App || joined[0].Name != "Board" {
		t.Fatalf("joined %+v", joined)
	}
	if !e.may(tok.AccessToken, id) || e.may(otherTok.AccessToken, id) {
		t.Fatal("the connection must be in the ruled app's grant and in no other")
	}
	if got := e.consentOf(e.owner, c.app.App); !slices.Contains(got.Connections, id) || len(got.Connections) != 2 {
		t.Fatalf("consent %+v", got)
	}
	ev := e.events(core.EventAppConsentChanged)
	if len(ev) != 1 || ev[0].Fields["change"] != "connection_added" || ev[0].Fields["by"] != "rule" ||
		ev[0].Fields["connection"] != string(id) || ev[0].Fields["connector"] != "github" || ev[0].Fields["app"] != string(c.app.App) {
		t.Fatalf("audit %+v", ev)
	}
	page, err := e.subs.Read(e.ctx, app, sub.ID, "", 10, 0)
	if err != nil || len(page.Events) != 1 {
		t.Fatalf("events %+v %v", page, err)
	}
	var body struct {
		Type string
		Data map[string]string
	}
	if err := json.Unmarshal(page.Events[0], &body); err != nil || body.Type != "connection.granted" ||
		body.Data["connection"] != string(id) || body.Data["label"] != "second" || body.Data["connector"] != "github" {
		t.Fatalf("event %s", page.Events[0])
	}
	if page, err := e.subs.Read(e.ctx, e.mustVerify(otherTok.AccessToken), theirs.ID, "", 10, 0); err != nil || len(page.Events) != 0 {
		t.Fatalf("another app heard of it: %+v %v", page, err)
	}

	if id, joined := e.add(e.ctx, e.web(e.owner), "slack", "team", "shared", ""); len(joined) != 0 || e.may(tok.AccessToken, id) {
		t.Fatal("a connection of another connector joined")
	}
	// The app keeps it through a refresh.
	r, err := c.refresh(tok.RefreshToken)
	if err != nil || !e.may(r.AccessToken, id) {
		t.Fatalf("refresh: %v", err)
	}
}

// Only the user's own additions join: not another user's, an app's, an agent's change set's or setup mode's, nor a
// personal connection of someone else.
func TestRuleCountsOnlyTheUsersOwnAdditions(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead)
	c := e.register(&reg)
	tok := c.connect(e.owner, "ops:read", []core.ConnectionID{e.conA})
	if _, err := e.reg.ChangeConsent(e.ctx, e.web(e.owner), c.app.App, core.ConsentChange{Rule: "github"}); err != nil {
		t.Fatal(err)
	}
	bob := e.addUser("bob")
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		p     core.Principal
		scope string
		owner ids.UserID
	}{
		{"another-user", e.ctx, e.web(bob), "shared", ""},
		{"an-app", e.ctx, e.mustVerify(tok.AccessToken), "shared", ""},
		{"a-change-set", core.WithAdminVia(e.ctx, core.AdminVia{}), e.web(e.owner), "shared", ""},
		{"personal-of-another", e.ctx, e.web(e.owner), "personal", bob},
	} {
		if id, joined := e.add(tc.ctx, tc.p, "github", tc.name, tc.scope, tc.owner); len(joined) != 0 || e.may(tok.AccessToken, id) {
			t.Fatalf("%s: joined %+v", tc.name, joined)
		}
	}
	if id, _ := e.add(e.ctx, e.web(e.owner), "github", "mine", "personal", e.owner); !e.may(tok.AccessToken, id) {
		t.Fatal("the user's own personal connection didn't join")
	}
}

// The user changes one connection or rule without a new consent; each change is in force at once and recorded, and a
// repeated one changes nothing.
func TestChangeConsent(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
	c := e.register(&reg)
	tok := c.connect(e.owner, "ops:read agents:mint", []core.ConnectionID{e.conA})
	agent, _, err := c.mintAgent(e.mustVerify(tok.AccessToken), tok.AccessToken, "", "")
	if err != nil {
		t.Fatal(err)
	}
	web := e.web(e.owner)
	change := func(ch core.ConsentChange) core.AppConsent {
		t.Helper()
		got, err := e.reg.ChangeConsent(e.ctx, web, c.app.App, ch)
		if err != nil {
			t.Fatalf("%+v: %v", ch, err)
		}
		return got
	}
	for range 2 {
		if got := change(core.ConsentChange{Connection: e.conB}); len(got.Connections) != 2 || got.Name != "Board" {
			t.Fatalf("added: %+v", got)
		}
	}
	if !e.may(tok.AccessToken, e.conB) {
		t.Fatal("an added connection isn't in force")
	}
	if e.may(agent.AccessToken, e.conB) {
		t.Fatal("an agent minted earlier gained a connection")
	}
	for range 2 {
		change(core.ConsentChange{Rule: "github"})
	}
	joined, _ := e.add(e.ctx, web, "github", "later", "shared", "")
	if got := change(core.ConsentChange{Rule: "github", Remove: true}); len(got.Rules) != 0 || !slices.Contains(got.Connections, joined) {
		t.Fatalf("removing a rule keeps what joined by it: %+v", got)
	}
	if id, _ := e.add(e.ctx, web, "github", "after", "shared", ""); e.may(tok.AccessToken, id) {
		t.Fatal("a removed rule still joins")
	}
	change(core.ConsentChange{Connection: e.conA, Remove: true})
	if e.may(tok.AccessToken, e.conA) {
		t.Fatal("a removed connection is still in force")
	}
	if p, err := e.verify(agent.AccessToken); err == nil && slices.Contains(p.Constraints.Connections, string(e.conA)) {
		t.Fatal("an agent of the app kept a removed connection")
	}
	var log []string
	for _, ev := range e.events(core.EventAppConsentChanged) {
		log = append(log, ev.Fields["change"].(string)+"/"+ev.Fields["by"].(string))
	}
	if want := []string{"connection_added/user", "rule_added/user", "connection_added/rule", "rule_removed/user",
		"connection_removed/user"}; !slices.Equal(log, want) {
		t.Fatalf("audit %v, want %v", log, want)
	}

	// Without a connection left the app may do nothing; adding one brings it back without a consent.
	for _, id := range []core.ConnectionID{e.conB, joined} {
		change(core.ConsentChange{Connection: id, Remove: true})
	}
	if _, err := e.verify(tok.AccessToken); err == nil {
		t.Fatal("a token with no connection left still works")
	}
	if _, err := c.refresh(tok.RefreshToken); err == nil {
		t.Fatal("a refresh with no connection left gave a token")
	}
	change(core.ConsentChange{Connection: e.conB})
	if !e.may(tok.AccessToken, e.conB) {
		t.Fatal("the grant didn't come back")
	}
	if r, err := c.refresh(tok.RefreshToken); err != nil || !e.may(r.AccessToken, e.conB) {
		t.Fatalf("refresh after a connection came back: %v", err)
	}
}

// A token the app exchanged for /mcp follows the consent as its own does; one it narrowed itself keeps its list.
func TestExchangedTokensFollowTheConsent(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeCatalogRead, core.ScopeOpsRead)
	c := e.register(&reg)
	tok := c.connect(e.owner, "catalog:read ops:read", []core.ConnectionID{e.conA})
	exchange := func(constraints string) core.TokenResult {
		t.Helper()
		req := core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: tok.AccessToken,
			SubjectTokenType: tokens.TokenTypeAccess, ClientID: c.app.ClientID, Resource: issuer + "/mcp", KelsoConstraints: constraints}
		req.Method, req.URL = "POST", issuer+"/oauth2/token"
		req.ClientAssertionType, req.ClientAssertion = tokens.ClientAssertionType, c.assertion(nil)
		req.DPoP = c.dpop.Proof(req.Method, req.URL, tokenstest.ProofOpts{AccessToken: tok.AccessToken, IAT: e.clock.Now()})
		r, err := e.svc.Token(e.ctx, e.wsp, req)
		if err != nil {
			t.Fatal(err)
		}
		e.keyOf[r.AccessToken] = c.dpop
		return r
	}
	mcp, narrowed := exchange(""), exchange(`{"connections":["`+string(e.conA)+`"]}`)
	holds := func(name string, r core.TokenResult, want ...core.ConnectionID) {
		t.Helper()
		p, err := e.verifyAt(r.AccessToken, "/mcp", "/mcp")
		if len(want) == 0 {
			if err == nil {
				t.Fatalf("%s: still works with %v", name, p.Constraints.Connections)
			}
			return
		}
		ids := make([]string, len(want))
		for i, id := range want {
			ids[i] = string(id)
		}
		slices.Sort(ids)
		if err != nil || !slices.Equal(p.Constraints.Connections, ids) {
			t.Fatalf("%s: %v %v, want %v", name, p.Constraints.Connections, err, ids)
		}
	}
	change := func(ch core.ConsentChange) {
		t.Helper()
		if _, err := e.reg.ChangeConsent(e.ctx, e.web(e.owner), c.app.App, ch); err != nil {
			t.Fatal(err)
		}
	}
	holds("before", mcp, e.conA)
	change(core.ConsentChange{Connection: e.conB})
	holds("added", mcp, e.conA, e.conB)
	holds("added, narrowed", narrowed, e.conA)
	change(core.ConsentChange{Connection: e.conA, Remove: true})
	holds("removed", mcp, e.conB)
	holds("removed, narrowed", narrowed)
	change(core.ConsentChange{Connection: e.conB, Remove: true})
	holds("nothing left", mcp)
}

// Removing a connection, here or at a new consent, pauses the app's watches on it and no other.
func TestRemovedConnectionPausesItsWatches(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeEventsRead, core.ScopeEventsWatch)
	c := e.register(&reg)
	scopes := "ops:read events:read events:watch"
	conC := e.connection("third", "shared", "")
	p := e.mustVerify(c.connect(e.owner, scopes, nil).AccessToken)
	sub, err := e.subs.Create(e.ctx, p, core.SubscriptionRequest{Name: "board"})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []core.ConnectionID{e.conA, e.conB, conC} {
		if _, err := e.watch.Create(e.ctx, p, core.WatchRequest{Connection: string(id), Kind: "issues",
			Events: []string{"item.changed"}, Subscription: sub.ID}); err != nil {
			t.Fatal(err)
		}
	}
	active := func(want ...core.ConnectionID) {
		t.Helper()
		page, err := e.watch.List(e.ctx, p, core.WatchFilter{})
		if err != nil || len(page.Items) != 3 {
			t.Fatalf("%+v %v", page, err)
		}
		for _, w := range page.Items {
			if on := w.Status == core.WatchActive; on != slices.Contains(want, w.Connection) || !on && w.PausedReason != core.PauseConsent {
				t.Fatalf("watch %+v, want active only on %v", w, want)
			}
		}
	}
	if _, err := e.reg.ChangeConsent(e.ctx, e.web(e.owner), c.app.App, core.ConsentChange{Connection: e.conA, Remove: true}); err != nil {
		t.Fatal(err)
	}
	active(e.conB, conC)
	c.connect(e.owner, scopes, []core.ConnectionID{conC})
	active(conC)
}

func TestChangeConsentRefusals(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead)
	c := e.register(&reg)
	bob := e.addUser("bob")
	add := core.ConsentChange{Connection: e.conB}
	if _, err := e.reg.ChangeConsent(e.ctx, e.web(e.owner), c.app.App, add); code(err) != problem.NotFound {
		t.Fatalf("no consent: %v", err)
	}
	tok := c.connect(e.owner, "ops:read", []core.ConnectionID{e.conA})
	theirs := e.connection("bobs", "personal", bob)
	for name, tc := range map[string]struct {
		p    core.Principal
		app  core.AppID
		ch   core.ConsentChange
		want problem.Code
	}{
		"another user":         {e.web(bob), c.app.App, add, problem.NotFound},
		"the app itself":       {e.mustVerify(tok.AccessToken), c.app.App, add, problem.InsufficientScope},
		"malformed app":        {e.web(e.owner), "x", add, problem.NotFound},
		"another's connection": {e.web(e.owner), c.app.App, core.ConsentChange{Connection: theirs}, problem.NotFound},
		"nothing named":        {e.web(e.owner), c.app.App, core.ConsentChange{}, problem.InvalidInput},
		"both named":           {e.web(e.owner), c.app.App, core.ConsentChange{Connection: e.conB, Rule: "github"}, problem.InvalidInput},
		"an unknown connector": {e.web(e.owner), c.app.App, core.ConsentChange{Rule: "githib"}, problem.InvalidInput},
		"a wildcard rule":      {e.web(e.owner), c.app.App, core.ConsentChange{Rule: "*"}, problem.InvalidInput},
	} {
		if _, err := e.reg.ChangeConsent(e.ctx, tc.p, tc.app, tc.ch); code(err) != tc.want {
			t.Errorf("%s: %v, want %s", name, err, tc.want)
		}
	}
	if err := c.consent(e.owner, core.ConsentChoice{Connections: []core.ConnectionID{e.conA}, Rules: []string{"Git Hub"}}); code(err) != problem.InvalidInput {
		t.Fatalf("a malformed rule at consent: %v", err)
	}
	if _, err := e.reg.ConsentStepUpDetails(e.ctx, e.web(e.owner), c.app.App, core.ConsentChange{Rule: "githib"}); code(err) != problem.InvalidInput {
		t.Fatalf("a step-up for an unknown connector: %v", err)
	}
	// A failure of the store is not "no such connection".
	var done *store.Queries
	e.q(func(q *store.Queries) error { done = q; return nil })
	if _, err := apps.OfferedOneForTest(e.ctx, done, e.wsp, e.owner, e.conB); code(err) != problem.Internal {
		t.Fatalf("a store failure: %v", err)
	}
	if err := e.reg.Disable(e.ctx, e.web(e.owner), c.app.App); err != nil {
		t.Fatal(err)
	}
	if _, err := e.reg.ChangeConsent(e.ctx, e.web(e.owner), c.app.App, add); code(err) != problem.NotFound {
		t.Fatalf("a disabled app: %v", err)
	}
}

// A later consent page starts from what the user has: their connections ticked, their rules returned. A decision
// without rules keeps them, an empty list removes them.
func TestReconsentStartsFromTheCurrentChoice(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	describe := func() core.AuthorizationConsent {
		t.Helper()
		_, ch := tokenstest.PKCE()
		d, err := e.svc.DescribeAuthorization(e.ctx, e.web(e.owner), core.AuthorizeRequest{ResponseType: "code",
			ClientID: c.app.ClientID, RedirectURI: redirect, CodeChallenge: ch, CodeChallengeMethod: "S256",
			Resource: issuer + "/v1", Scope: "ops:read"})
		if err != nil || d.Error != "" {
			t.Fatalf("describe: %+v %v", d, err)
		}
		return d
	}
	for _, con := range describe().Connections {
		if !con.Selected {
			t.Fatalf("a first consent offers every connection ticked: %+v", con)
		}
	}
	choice := core.ConsentChoice{Scopes: []string{"ops:read"}, Connections: []core.ConnectionID{e.conA}, Rules: []string{"slack", "github"}}
	if err := c.consent(e.owner, choice); err != nil {
		t.Fatal(err)
	}
	d := describe()
	if !slices.Equal(d.Rules, []string{"github", "slack"}) {
		t.Fatalf("rules %v", d.Rules)
	}
	for _, con := range d.Connections {
		if con.Selected != (con.ID == e.conA) {
			t.Fatalf("preselection %+v", d.Connections)
		}
	}
	choice.Rules = nil
	if err := c.consent(e.owner, choice); err != nil || len(e.consentOf(e.owner, c.app.App).Rules) != 2 {
		t.Fatalf("no rules sent must keep them: %v", err)
	}
	choice.Rules = []string{}
	if err := c.consent(e.owner, choice); err != nil || len(e.consentOf(e.owner, c.app.App).Rules) != 0 {
		t.Fatalf("an empty list must remove them: %v", err)
	}
}

func TestConsentStepUpDetails(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	c.connect(e.owner, "ops:read", []core.ConnectionID{e.conA})
	for _, tc := range []struct {
		ch   core.ConsentChange
		want string
	}{
		{core.ConsentChange{Connection: e.conB}, `App "Board" may use the github connection "chat".`},
		{core.ConsentChange{Rule: "github"}, `App "Board" may use every github connection you add later, without asking again.`},
	} {
		got, err := e.reg.ConsentStepUpDetails(e.ctx, e.web(e.owner), c.app.App, tc.ch)
		if err != nil || got[0] != tc.want || !strings.Contains(strings.Join(got[1:], "\n"), "ops:read") {
			t.Errorf("%+v: %q %v", tc.ch, got, err)
		}
	}
	if _, err := e.reg.ConsentStepUpDetails(e.ctx, e.web(e.addUser("bob")), c.app.App, core.ConsentChange{Rule: "github"}); code(err) != problem.NotFound {
		t.Fatalf("no consent: %v", err)
	}
}

// The add-account link's return_to follows the approval page's rule, for an app the user consented to.
func TestReturnToApp(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	to := "https://board.test/accounts?x=1"
	if _, err := e.reg.ReturnToApp(e.ctx, e.web(e.owner), c.app.App, to); code(err) != problem.NotFound {
		t.Fatalf("no consent: %v", err)
	}
	c.connect(e.owner, "ops:read", nil)
	r, err := e.reg.ReturnToApp(e.ctx, e.web(e.owner), c.app.App, to)
	if err != nil || r.URL != to || r.Origin != "https://board.test" || r.App != c.app.App || r.AppName != "Board" {
		t.Fatalf("%+v %v", r, err)
	}
	for _, bad := range []string{"", "https://evil.test/", "http://board.test/", "javascript:alert(1)", "https://board.test/#x"} {
		if _, err := e.reg.ReturnToApp(e.ctx, e.web(e.owner), c.app.App, bad); code(err) != problem.InvalidInput {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// A consent offers and accepts only what the user can use: a shared connection with other members is neither on the page
// nor taken by its id, and to a change of the consent it doesn't exist.
func TestConsentLeavesOutConnectionsOfOthers(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead)
	c := e.register(&reg)
	bob, carol := e.addUser("bob"), e.addUser("carol")
	storetest.AddConnectionMember(t, e.db, string(e.wsp), string(e.conB), string(carol), "")
	offered := func(user ids.UserID) (out []core.ConnectionID) {
		e.q(func(q *store.Queries) error {
			list, err := tokens.ConsentConnections(e.ctx, q, e.wsp, core.UserID(user))
			for _, o := range list {
				out = append(out, o.ID)
			}
			return err
		})
		return out
	}
	if got := offered(bob); !slices.Equal(got, []core.ConnectionID{e.conA}) {
		t.Fatalf("offered to bob: %v", got)
	}
	if got := offered(carol); len(got) != 2 {
		t.Fatalf("offered to carol: %v", got)
	}
	err := c.consent(bob, core.ConsentChoice{Scopes: []string{core.ScopeOpsRead}, Connections: []core.ConnectionID{e.conA, e.conB}})
	if kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("a consent to it: %v", err)
	}
	c.connect(bob, "ops:read", []core.ConnectionID{e.conA})
	_, hidden := e.reg.ChangeConsent(e.ctx, e.web(bob), c.app.App, core.ConsentChange{Connection: e.conB})
	_, missing := e.reg.ChangeConsent(e.ctx, e.web(bob), c.app.App, core.ConsentChange{Connection: core.ConnectionID(ids.New(ids.PrefixConnection))})
	if kelso.CodeOf(hidden) != problem.NotFound || missing == nil || hidden.Error() != missing.Error() {
		t.Fatalf("adding it: %v, one that isn't there: %v", hidden, missing)
	}
	// Disabled, it isn't offered to its members either.
	if _, err := e.db.Admin.Exec(e.ctx, `UPDATE connections SET status = 'disabled' WHERE id = $1`, string(e.conB)); err != nil {
		t.Fatal(err)
	}
	if got := offered(carol); !slices.Equal(got, []core.ConnectionID{e.conA}) {
		t.Fatalf("offered to carol while it is disabled: %v", got)
	}
}
