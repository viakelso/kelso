package tokens_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// With the optional collaborators unset, client assertions are invalid_client, "child" is a malformed kelso_session,
// and kelso_taint_from has nothing to apply to.
func TestOptionalHooksOffByDefault(t *testing.T) {
	e := setup(t)
	_, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantRefreshToken,
		ClientAssertionType: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ClientAssertion: "x.y.z"}))
	if oauthCode(err) != "invalid_client" {
		t.Fatalf("assertion: %v", err)
	}
	dev, _, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	parent := e.mustExchange(dev.AccessToken, a, ak, exch{session: "new"})
	b, bk := e.agent(e.mustVerify(parent.AccessToken, ak), "b")
	if _, err := e.exchange(parent.AccessToken, b, bk, exch{session: "child"}); oauthCode(err) != "invalid_request" {
		t.Fatalf("child: %v", err)
	}
	if _, err := e.exchange(parent.AccessToken, b, bk, exch{taintFrom: ids.New(ids.PrefixEvent)}); oauthCode(err) != "invalid_request" {
		t.Fatalf("taint_from without child: %v", err)
	}
	// An unknown client stays unknown.
	if _, err := e.svc.Authorize(e.ctx, e.wsp, nil, authorizeReq("app_nope")); oauthCode(err) != "invalid_client" {
		t.Fatalf("unknown client: %v", err)
	}
}

func authorizeReq(client string) core.AuthorizeRequest {
	return core.AuthorizeRequest{ResponseType: "code", ClientID: client, RedirectURI: "https://app.example/cb",
		CodeChallenge: strings.Repeat("a", 43), CodeChallengeMethod: "S256", Resource: issuer + "/v1"}
}

func TestAppClientsFromRegistry(t *testing.T) {
	apps := &fakes.Apps{Authenticate: func(_, assertion string) (string, error) {
		if !strings.HasPrefix(assertion, "good:") {
			return "", errors.New("bad signature")
		}
		return strings.TrimPrefix(assertion, "good:"), nil
	}}
	e := setupDeps(t, func(d *tokens.Deps) { d.Apps = apps }, func(c *tokens.Config) {
		c.Clients = append(tokens.DefaultClients(), tokens.Client{ID: "static", RedirectURIs: []string{"https://app.example/cb"},
			Grants: []string{tokens.GrantAuthorizationCode}})
	})
	app, err := apps.Register(e.ctx, e.web(e.owner), core.AppRegistration{Name: "Planner",
		RedirectURIs: []string{"https://app.example/cb"}, Grants: []string{tokens.GrantAuthorizationCode},
		Automation: core.AutomationInteractive}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := e.svc.Authorize(e.ctx, e.wsp, nil, authorizeReq(app.ClientID)); err != nil || r.Interaction != core.InteractionSignIn {
		t.Fatalf("app client: %+v %v", r, err)
	}
	if _, err := e.svc.Authorize(e.ctx, e.wsp, nil, authorizeReq("app_nope")); oauthCode(err) != "invalid_client" {
		t.Fatalf("unknown client: %v", err)
	}
	// Connections are chosen only for registered apps.
	none := []core.ConnectionID{}
	if _, err := e.svc.DecideAuthorization(e.ctx, e.web(e.owner), authorizeReq(app.ClientID), core.AuthorizationDecision{Connections: none}); err != nil {
		t.Fatalf("app decision: %v", err)
	}
	if _, err := e.svc.DecideAuthorization(e.ctx, e.web(e.owner), authorizeReq("static"), core.AuthorizationDecision{Connections: none}); code(err) != problem.InvalidInput {
		t.Fatalf("static client with connections: %v", err)
	}
	// Client assertions go to the registry; a valid one names the client, a mismatching client_id is refused.
	assert := func(assertion, client string) error {
		_, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(nil, core.TokenRequest{GrantType: "urn:x:none", ClientID: client,
			ClientAssertionType: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ClientAssertion: assertion}))
		return err
	}
	if err := assert("good:"+app.ClientID, ""); oauthCode(err) != "unsupported_grant_type" {
		t.Fatalf("valid assertion: %v", err)
	}
	if err := assert("bad", ""); oauthCode(err) != "invalid_client" {
		t.Fatalf("bad assertion: %v", err)
	}
	if err := assert("good:"+app.ClientID, "kelso-cli"); oauthCode(err) != "invalid_client" {
		t.Fatalf("mismatched client_id: %v", err)
	}
}

// children is a core.ChildSessions that stores the child in the exchange's transaction, high when references
// are named, else base.
type children struct {
	now     func() time.Time
	req     core.ChildRequest
	unknown bool // the references are unknown to the chain (taint_source_unknown)
}

func (c *children) Mint(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, r core.ChildRequest) (core.WorkSession, error) {
	c.req = r
	if c.unknown && len(r.TaintFrom) > 0 {
		return core.WorkSession{}, kelso.New(problem.TaintSourceUnknown, "")
	}
	taint := core.TaintBase
	if len(r.TaintFrom) > 0 {
		taint = core.TaintHigh
	}
	id := ids.New(ids.PrefixSession)
	p := string(r.Parent)
	now := c.now()
	parent, err := q.GetWorkSession(ctx, string(wsp), p)
	if err != nil {
		return core.WorkSession{}, err
	}
	// In the parent's lineage, as ChildSessions does: the minted agent may join it again.
	if _, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(wsp), ID: id,
		RootPrincipalID: string(r.Subject.Root()), CreatorFamilyID: parent.CreatorFamilyID,
		CreatorPrincipalID: parent.CreatorPrincipalID, ParentSessionID: &p, Taint: string(taint), ConfMax: "public",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		return core.WorkSession{}, err
	}
	return core.WorkSession{ID: core.SessionID(id), Taint: taint}, nil
}

// withSession exchanges a device login for a /v1 family of the same person in a new work session, so that it can
// mint agents in child sessions.
func (e *env) withSession(dev core.TokenResult, k *tokenstest.Key) core.TokenResult {
	e.t.Helper()
	req := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: dev.AccessToken,
		SubjectTokenType: tokens.TokenTypeAccess, Resource: issuer + "/v1", ClientID: "kelso-cli", KelsoSession: "new"})
	req.DPoP = e.proof(k, req.Method, req.URL, tokenstest.ProofOpts{AccessToken: dev.AccessToken})
	r, err := e.svc.Token(e.ctx, e.wsp, req)
	if err != nil {
		e.t.Fatalf("resource exchange: %v", err)
	}
	e.keep(r)
	e.keyOf[r.AccessToken] = k
	return r
}

func TestChildSession(t *testing.T) {
	ch := &children{}
	e := setupDeps(t, func(d *tokens.Deps) { d.Children = ch })
	ch.now = e.clock.Now
	dev, dk, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	// A child needs a session to inherit.
	if _, err := e.exchange(dev.AccessToken, a, ak, exch{session: "child"}); oauthCode(err) != "invalid_request" {
		t.Fatalf("child without a parent: %v", err)
	}
	parent := e.withSession(dev, dk)
	pp := e.mustVerify(parent.AccessToken, dk)
	// A resource exchange mints no agent, so it can't ask for a child.
	req := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: parent.AccessToken,
		SubjectTokenType: tokens.TokenTypeAccess, Resource: issuer + "/v1", ClientID: "kelso-cli", KelsoSession: "child"})
	req.DPoP = e.proof(dk, req.Method, req.URL, tokenstest.ProofOpts{AccessToken: parent.AccessToken})
	if _, err := e.svc.Token(e.ctx, e.wsp, req); oauthCode(err) != "invalid_request" {
		t.Fatalf("child by resource exchange: %v", err)
	}
	ref := ids.New(ids.PrefixEvent)
	r := e.mustExchange(parent.AccessToken, a, ak, exch{session: "child", taintFrom: ref + " " + ids.New(ids.PrefixItem)})
	cp := e.mustVerify(r.AccessToken, ak)
	if cp.Session == pp.Session || cp.Session == "" || len(ch.req.TaintFrom) != 2 || ch.req.TaintFrom[0] != core.Ref(ref) ||
		ch.req.Parent != pp.Session {
		t.Fatalf("child session %s (parent %s), request %+v", cp.Session, pp.Session, ch.req)
	}
	// The references are looked up under the subject's owner key; the subject chain excludes the new agent.
	if want := core.OwnerOf(pp); ch.req.Owner != want || !slices.Equal(ch.req.Subject.IDs, pp.Chain.IDs) || ch.req.App != "" {
		t.Fatalf("child request %+v, want owner %+v", ch.req, want)
	}
	if ws, err := e.svc.GetSession(e.ctx, cp, cp.Session); err != nil || ws.Taint != core.TaintHigh {
		t.Fatalf("child %+v %v", ws, err)
	}
	// Agents can't use child: they inherit.
	b, bk := e.agent(cp, "b")
	if _, err := e.exchange(r.AccessToken, b, bk, exch{session: "child"}); oauthCode(err) != "invalid_request" {
		t.Fatalf("child from an agent subject: %v", err)
	}
	// A reference this chain wasn't given (unknown, foreign or expired) is taint_source_unknown, a 400, never a server
	// error.
	ch.unknown = true
	u, uk := e.agent(pp, "u")
	_, err := e.exchange(parent.AccessToken, u, uk, exch{session: "child", taintFrom: ref})
	var oe *core.OAuthError
	if !errors.As(err, &oe) || oe.Code != "taint_source_unknown" || oe.Status != http.StatusBadRequest {
		t.Fatalf("unknown reference: %v", err)
	}
	ch.unknown = false
	for name, x := range map[string]exch{
		"malformed ref":  {session: "child", taintFrom: "x"},
		"too many refs":  {session: "child", taintFrom: strings.Repeat(ref+" ", core.MaxTaintFrom+1)},
		"explicit taint": {session: "child", taint: "high"},
	} {
		c, ck := e.agent(pp, "c-"+strings.ReplaceAll(name, " ", "-"))
		if _, err := e.exchange(parent.AccessToken, c, ck, x); oauthCode(err) != "invalid_request" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// TestAppClientGrants: a registered app authenticates with a client assertion on code redemption, refresh and
// token exchange (a bare client_id is invalid_client); its family acts with the app (principal.app), holds only
// what AppRegistry.Grant allows, carries the unticked connections as a constraint, and is re-granted at every
// refresh; minting an agent needs agents:mint.
func TestAppClientGrants(t *testing.T) {
	apps := &fakes.Apps{Authenticate: func(_, assertion string) (string, error) {
		if !strings.HasPrefix(assertion, "good:") {
			return "", errors.New("bad signature")
		}
		return strings.TrimPrefix(assertion, "good:"), nil
	}}
	ch := &children{}
	e := setupDeps(t, func(d *tokens.Deps) { d.Apps, d.Children = apps, ch })
	ch.now = e.clock.Now
	app, err := apps.Register(e.ctx, e.web(e.owner), core.AppRegistration{Name: "Planner",
		RedirectURIs: []string{"https://app.example/cb"},
		Grants:       []string{tokens.GrantAuthorizationCode, tokens.GrantRefreshToken, tokens.GrantTokenExchange},
		Scopes:       []string{core.ScopeOpsRead, core.ScopeAgentsMint}, Automation: core.AutomationInteractive,
		MintTaintFloor: core.TaintBase}, nil)
	if err != nil {
		t.Fatal(err)
	}
	good := "good:" + app.ClientID
	con := core.ConnectionID(ids.New(ids.PrefixConnection))
	k := tokenstest.NewES256()
	code := func(scope string) (string, string) {
		t.Helper()
		v, c := tokenstest.PKCE()
		req := authorizeReq(app.ClientID)
		req.CodeChallenge, req.Scope = c, scope
		r, err := e.svc.DecideAuthorization(e.ctx, e.web(e.owner), req, core.AuthorizationDecision{Allow: true,
			PasskeyAt: e.clock.Now(), Connections: []core.ConnectionID{con}})
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(r.RedirectURI)
		if err != nil || u.Query().Get("code") == "" {
			t.Fatalf("decide: %+v %v", r, err)
		}
		return u.Query().Get("code"), v
	}
	redeem := func(c, v, assertion string) (core.TokenResult, error) {
		req := core.TokenRequest{GrantType: tokens.GrantAuthorizationCode, ClientID: app.ClientID, Code: c, CodeVerifier: v,
			RedirectURI: "https://app.example/cb"}
		if assertion != "" {
			req.ClientAssertionType, req.ClientAssertion = assertionType, assertion
		}
		r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, req))
		if err == nil {
			e.keep(r)
			e.keyOf[r.AccessToken] = k
		}
		return r, err
	}
	c, v := code("ops:read agents:mint")
	if _, err := redeem(c, v, ""); oauthCode(err) != "invalid_client" {
		t.Fatalf("code without client authentication: %v", err)
	}
	tok, err := redeem(c, v, good)
	if err != nil {
		t.Fatalf("redeem: %v", err)
	}
	p := e.mustVerify(tok.AccessToken, k)
	if p.App != string(app.App) || p.ClientID != app.ClientID || core.OwnerOf(p).Client != string(app.App) ||
		!slices.Equal(p.Constraints.Connections, []string{string(con)}) {
		t.Fatalf("app principal %+v", p)
	}

	refresh := func(rt, client, assertion string) (core.TokenResult, error) {
		req := core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: rt, ClientID: client}
		if assertion != "" {
			req.ClientAssertionType, req.ClientAssertion = assertionType, assertion
		}
		return e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, req))
	}
	for name, try := range map[string][2]string{"no client": {"", ""}, "bare client_id": {app.ClientID, ""}} {
		if _, err := refresh(tok.RefreshToken, try[0], try[1]); oauthCode(err) != "invalid_client" {
			t.Fatalf("refresh, %s: %v", name, err)
		}
	}
	tok, err = refresh(tok.RefreshToken, "", good)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	e.keyOf[tok.AccessToken] = k

	// Minting an agent: the app authenticates, and holds agents:mint.
	ap := e.mustVerify(tok.AccessToken, k)
	ag, agk := e.agent(ap, "helper")
	if _, err := e.exchange(tok.AccessToken, ag, agk, exch{}); oauthCode(err) != "invalid_client" {
		t.Fatalf("agent exchange without client authentication: %v", err)
	}
	at, err := e.exchange(tok.AccessToken, ag, agk, exch{clientID: app.ClientID, assertion: good})
	if err != nil {
		t.Fatalf("agent exchange: %v", err)
	}
	if agp := e.mustVerify(at.AccessToken, agk); agp.App != string(app.App) {
		t.Fatalf("agent of the app: %+v", agp)
	}
	if _, err := e.exchange(tok.AccessToken, ag, agk, exch{clientID: app.ClientID}); oauthCode(err) != "invalid_client" {
		t.Fatalf("the app's own family with a bare client_id: %v", err)
	}
	// The agent holds only its own key: it refreshes and delegates with it, without the app's assertion.
	ar, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(agk, core.TokenRequest{GrantType: tokens.GrantRefreshToken,
		RefreshToken: at.RefreshToken, ClientID: app.ClientID}))
	if err != nil {
		t.Fatalf("the app's agent refreshes: %v", err)
	}
	e.keep(ar)
	e.keyOf[ar.AccessToken] = agk
	sub, subk := e.agent(e.mustVerify(ar.AccessToken, agk), "helper-sub")
	st, err := e.exchange(ar.AccessToken, sub, subk, exch{})
	if err != nil {
		t.Fatalf("the app's agent delegates: %v", err)
	}
	if sp := e.mustVerify(st.AccessToken, subk); sp.App != string(app.App) || len(sp.Chain.IDs) != len(ap.Chain.IDs)+2 ||
		sp.Consumer() != string(app.App) {
		t.Fatalf("sub-agent %+v", sp)
	}
	c, v = code("ops:read")
	plain, err := redeem(c, v, good)
	if err != nil {
		t.Fatal(err)
	}
	ag2, ag2k := e.agent(e.mustVerify(plain.AccessToken, k), "helper-2")
	if _, err := e.exchange(plain.AccessToken, ag2, ag2k, exch{clientID: app.ClientID, assertion: good}); oauthCode(err) != "invalid_scope" {
		t.Fatalf("agent exchange without agents:mint: %v", err)
	}

	// A second, narrower authorization adds to the consent: the first family still refreshes within its scopes;
	// both end when the consent is revoked.
	if _, err := refresh(tok.RefreshToken, "", good); err != nil {
		t.Fatalf("the earlier family after a narrower authorization: %v", err)
	}
	next, err := refresh(plain.RefreshToken, "", good)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if err := apps.Revoke(e.ctx, e.web(e.owner), app.App); err != nil {
		t.Fatal(err)
	}
	if _, err := refresh(next.RefreshToken, "", good); oauthCode(err) != "invalid_grant" {
		t.Fatalf("refresh after revocation: %v", err)
	}
	// A scope above the app's ceiling is dropped at authorization: the code carries only what the app may get.
	c, v = code("ops:read ops:write")
	if r, err := redeem(c, v, good); err != nil || strings.Contains(r.Scope, core.ScopeOpsWrite) {
		t.Fatalf("scope above the ceiling: %+v %v", r, err)
	}
}
