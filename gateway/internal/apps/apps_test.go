package apps_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// TestClientAuthentication: a client assertion whose aud is anything but the issuer identifier (the token endpoint
// URL included), a reused jti, an expired exp, an unknown kid after one refetch, or an HMAC algorithm is refused
// (invalid_client); a shared secret is never accepted.
func TestClientAuthentication(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	if got := e.authenticate(c.assertion(nil)); got != "unsupported_grant_type" {
		t.Fatalf("valid assertion: %s", got)
	}
	reused := c.assertion(nil)
	if got := e.authenticate(reused); got != "unsupported_grant_type" {
		t.Fatalf("first use: %s", got)
	}
	hmacAssertion := func() string {
		h, _ := json.Marshal(map[string]string{"alg": "HS256", "kid": "k1"})
		cl, _ := json.Marshal(map[string]any{"iss": c.app.ClientID, "sub": c.app.ClientID, "aud": issuer,
			"jti": tokenstest.Random(), "exp": e.clock.Now().Add(time.Minute).Unix()})
		in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(cl)
		m := hmac.New(sha256.New, []byte(c.app.ClientID))
		m.Write([]byte(in))
		return in + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
	}
	other := tokenstest.NewES256()
	for name, a := range map[string]string{
		"aud token endpoint": c.assertion(func(m map[string]any) { m["aud"] = issuer + "/oauth2/token" }),
		"aud another server": c.assertion(func(m map[string]any) { m["aud"] = "https://other.test" }),
		"aud list":           c.assertion(func(m map[string]any) { m["aud"] = []string{issuer, issuer + "/oauth2/token"} }),
		"reused jti":         reused,
		"expired":            c.assertion(func(m map[string]any) { m["exp"] = e.clock.Now().Add(-time.Second).Unix() }),
		"too long":           c.assertion(func(m map[string]any) { m["exp"] = e.clock.Now().Add(10 * time.Minute).Unix() }),
		"unknown kid":        other.Sign(map[string]any{"kid": "k9"}, map[string]any{"iss": c.app.ClientID, "sub": c.app.ClientID, "aud": issuer, "jti": "x", "exp": e.clock.Now().Add(time.Minute).Unix()}),
		"another key":        other.Sign(map[string]any{"kid": "k1"}, map[string]any{"iss": c.app.ClientID, "sub": c.app.ClientID, "aud": issuer, "jti": "y", "exp": e.clock.Now().Add(time.Minute).Unix()}),
		"hmac":               hmacAssertion(),
		"unknown client": c.assertion(func(m map[string]any) {
			m["iss"], m["sub"] = "app_bbbbbbbbbbbbbbbbbbbbbbbbbb", "app_bbbbbbbbbbbbbbbbbbbbbbbbbb"
		}),
		"shared secret": c.app.ClientID,
		"empty":         "",
	} {
		if got := e.authenticate(a); got != "invalid_client" {
			t.Errorf("%s: %s", name, got)
		}
	}
	// The wrong assertion type is refused too.
	_, err := e.svc.Token(e.ctx, e.wsp, core.TokenRequest{GrantType: "urn:x:none", ClientAssertionType: "client_secret",
		ClientAssertion: c.assertion(nil)})
	if oauthCode(err) != "invalid_client" {
		t.Fatalf("assertion type: %v", err)
	}
	// A key set with a symmetric key (a shared secret by another name) is refused at registration.
	r := registration(c.sign)
	r.JWKS = json.RawMessage(`{"keys":[{"kty":"oct","kid":"k1","k":"c2VjcmV0"}]}`)
	if _, err := e.reg.Register(e.ctx, e.web(e.owner), r, e.stepUp()); code(err) != problem.InvalidInput {
		t.Fatalf("oct key: %v", err)
	}
	// A disabled app's assertions are refused.
	if err := e.reg.Disable(e.ctx, e.web(e.owner), c.app.App); err != nil {
		t.Fatal(err)
	}
	if got := e.authenticate(c.assertion(nil)); got != "invalid_client" {
		t.Fatalf("disabled: %s", got)
	}
}

// TestJWKSURL: keys come from the URL, are cached, and an unknown kid causes one refetch (rate-limited); a kid still
// unknown after it is refused.
func TestJWKSURL(t *testing.T) {
	e := setup(t)
	k1, k2 := tokenstest.NewES256(), tokenstest.NewES256()
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k1": k1}))
	r := registration(k1)
	r.JWKS, r.JWKSURL = nil, e.jwks.url()
	c := e.register(&r)
	c.sign = k1
	if n := e.jwks.fetches.Load(); n != 1 {
		t.Fatalf("registration fetches: %d", n)
	}
	for range 3 {
		if got := e.authenticate(c.assertion(nil)); got != "unsupported_grant_type" {
			t.Fatalf("cached key: %s", got)
		}
	}
	if n := e.jwks.fetches.Load(); n != 1 {
		t.Fatalf("fetches after use: %d", n) // the registration's fetch is cached for the app
	}
	// The app rotates to k2: the first assertion with the new kid refetches once and succeeds.
	e.clock.Advance(2 * time.Minute)
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k2": k2}))
	c.sign, c.kid = k2, "k2"
	if got := e.authenticate(c.assertion(nil)); got != "unsupported_grant_type" {
		t.Fatalf("rotated key: %s", got)
	}
	before := e.jwks.fetches.Load()
	// An unknown kid right after: the refetch is rate-limited, so it is refused without another fetch.
	c.kid = "k9"
	if got := e.authenticate(c.assertion(nil)); got != "invalid_client" {
		t.Fatalf("unknown kid: %s", got)
	}
	if n := e.jwks.fetches.Load(); n != before {
		t.Fatalf("refetched within the interval: %d → %d", before, n)
	}
	// After the interval, one refetch, still unknown: refused.
	e.clock.Advance(2 * time.Minute)
	if got := e.authenticate(c.assertion(nil)); got != "invalid_client" {
		t.Fatalf("unknown kid after refetch: %s", got)
	}
	if n := e.jwks.fetches.Load(); n != before+1 {
		t.Fatalf("refetches: %d → %d", before, n)
	}
	// A URL that serves nothing usable is refused at registration.
	e.jwks.set(json.RawMessage(`{"keys":[{"kty":"oct","kid":"a","k":"AA"}]}`))
	if _, err := e.reg.Register(e.ctx, e.web(e.owner), r, e.stepUp()); code(err) != problem.InvalidInput {
		t.Fatalf("bad key set at the URL: %v", err)
	}
	for _, u := range []string{"http://board.test/jwks", "https://board.test/jwks?secret=1", "https://user@board.test/jwks"} {
		r.JWKSURL = u
		if _, err := e.reg.Register(e.ctx, e.web(e.owner), r, e.stepUp()); code(err) != problem.InvalidInput {
			t.Errorf("jwks_url %s: %v", u, err)
		}
	}
}

// TestJWKSURLGuard: the default client reaches no loopback or private address unless the host is allowed.
func TestJWKSURLGuard(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewES256()
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k1": k}))
	reg, err := apps.New(apps.Config{Tx: e.st.WithWorkspace, Clock: e.clock, Issuer: issuer})
	if err != nil {
		t.Fatal(err)
	}
	r := registration(k)
	r.JWKS, r.JWKSURL = nil, e.jwks.url()
	if _, err := reg.Register(e.ctx, e.web(e.owner), r, e.stepUp()); code(err) != problem.InvalidInput {
		t.Fatalf("loopback JWKS URL through the guard: %v", err)
	}
	if e.jwks.fetches.Load() != 0 {
		t.Fatal("the guard let a loopback fetch through")
	}
}

// TestCodeFlow: an app gets a DPoP-bound family for the user that acts with the app, within its ceilings and the
// consent; redirect URIs match exactly; no token without DPoP.
func TestCodeFlow(t *testing.T) {
	e := setup(t)
	c := e.register(nil)

	// The consent page lists the connections the app may use, all ticked.
	v, ch := tokenstest.PKCE()
	_ = v
	desc, err := e.svc.DescribeAuthorization(e.ctx, e.web(e.owner), core.AuthorizeRequest{ResponseType: "code",
		ClientID: c.app.ClientID, RedirectURI: redirect, CodeChallenge: ch, CodeChallengeMethod: "S256",
		Resource: issuer + "/v1", Scope: "ops:read"})
	if err != nil || desc.Error != "" || len(desc.Connections) != 2 || !desc.Connections[0].Selected {
		t.Fatalf("describe: %+v %v", desc, err)
	}

	// The user unticks conB: the family can use conA only.
	tok := c.connect(e.owner, "ops:read events:read", []core.ConnectionID{e.conA})
	p := e.mustVerify(tok.AccessToken)
	if p.App != string(c.app.App) || p.ClientID != c.app.ClientID || p.Root() != core.PrincipalID(e.owner) || !p.DPoP ||
		!slices.Equal(p.Constraints.Connections, []string{string(e.conA)}) {
		t.Fatalf("app principal %+v", p)
	}
	if got := core.OwnerOf(p); got.Client != string(c.app.App) || got.Root != core.PrincipalID(e.owner) {
		t.Fatalf("owner key %+v", got)
	}
	if ev := e.events(core.EventAppConsented); len(ev) != 1 || !slices.Equal(ev[0].Fields["connections"].([]string), []string{string(e.conA)}) {
		t.Fatalf("app.consented %+v", ev)
	}
	// Refresh keeps it within the consent.
	tok, err = c.refresh(tok.RefreshToken)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if p := e.mustVerify(tok.AccessToken); !slices.Equal(p.Constraints.Connections, []string{string(e.conA)}) {
		t.Fatalf("refreshed %+v", p)
	}

	// A scope above the app's ceiling is never granted: the consent page doesn't offer it, the code doesn't carry it.
	desc, err = e.svc.DescribeAuthorization(e.ctx, e.web(e.owner), core.AuthorizeRequest{ResponseType: "code",
		ClientID: c.app.ClientID, RedirectURI: redirect, CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: "S256", Resource: issuer + "/v1", Scope: "ops:read ops:write", State: "s"})
	if err != nil || slices.Contains(desc.Scopes, core.ScopeOpsWrite) || !slices.Contains(desc.Scopes, core.ScopeOpsRead) {
		t.Fatalf("consent page above the ceiling: %+v %v", desc.Scopes, err)
	}
	code1, v1, err := c.authorize(e.owner, "ops:read ops:write", []core.ConnectionID{e.conA}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := c.redeem(code1, v1, true); err != nil || strings.Contains(r.Scope, core.ScopeOpsWrite) {
		t.Fatalf("scope above the ceiling: %+v %v", r, err)
	}
	// A consent decision that names no connections is refused (an app's consent page always lists them).
	if _, _, err := c.authorize(e.owner, "ops:read", nil, nil); code(err) != problem.InvalidInput {
		t.Fatalf("a consent without connections: %v", err)
	}
	// Nor a level above it.
	if _, _, err := c.authorize(e.owner, "ops:read", nil, func(r *core.AuthorizeRequest) { r.Level = core.LevelTop }); oauthCode(err) != "invalid_request" {
		t.Fatalf("top level: %v", err)
	}
	// Nor a token without DPoP.
	code3, v3, err := c.authorize(e.owner, "ops:read", []core.ConnectionID{e.conA}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.redeem(code3, v3, false); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("no DPoP: %v", err)
	}
	// Nor a connection the consent page didn't offer (another user's personal connection).
	bob := e.addUser("bob")
	personal := e.connection("bobs", "personal", bob)
	if _, _, err := c.authorize(e.owner, "ops:read", []core.ConnectionID{personal}, nil); code(err) != problem.InvalidInput {
		t.Fatalf("a connection that wasn't offered: %v (want invalid_input, not a 500)", err)
	}
	// A consent that leaves no connection gets no family.
	code3, v3, err = c.authorize(e.owner, "ops:read", []core.ConnectionID{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.redeem(code3, v3, true); oauthCode(err) != "invalid_grant" {
		t.Fatalf("no connections: %v", err)
	}

	// A redirect URI that differs in any byte is refused, and never redirected to.
	for _, u := range []string{redirect + "/", "https://Board.test/cb", redirect + "?x=1", "https://board.test:443/cb",
		"https://board.test/cb#f", "https://board.test/CB", "http://board.test/cb"} {
		_, err := e.svc.Authorize(e.ctx, e.wsp, nil, core.AuthorizeRequest{ResponseType: "code", ClientID: c.app.ClientID,
			RedirectURI: u, CodeChallenge: ch, CodeChallengeMethod: "S256", Resource: issuer + "/v1"})
		if oauthCode(err) != "invalid_request" {
			t.Errorf("redirect %s: %v", u, err)
		}
	}
	// And a code is redeemable only at the exact URI it was issued for.
	code4, v4, err := c.authorize(e.owner, "ops:read", []core.ConnectionID{e.conA}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := c.tokenReq(core.TokenRequest{GrantType: tokens.GrantAuthorizationCode, ClientID: c.app.ClientID, Code: code4,
		CodeVerifier: v4, RedirectURI: redirect + "/"}, true)
	if _, err := e.svc.Token(e.ctx, e.wsp, r); oauthCode(err) != "invalid_grant" {
		t.Fatalf("redeem at another redirect URI: %v", err)
	}
}

// TestConsentsAreTheUsers: only the user, through kelso, lists and revokes their apps; never an app or an agent.
func TestConsentsAreTheUsers(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	list, err := e.reg.Consents(e.ctx, e.web(e.owner))
	if err != nil || len(list) != 1 || list[0].App != c.app.App || list[0].Name != "Board" || len(list[0].Connections) != 2 {
		t.Fatalf("consents %+v %v", list, err)
	}
	ap := e.mustVerify(tok.AccessToken)
	if _, err := e.reg.Consents(e.ctx, ap); code(err) != problem.InsufficientScope {
		t.Fatalf("an app lists consents: %v", err)
	}
	if err := e.reg.Revoke(e.ctx, ap, c.app.App); code(err) != problem.InsufficientScope {
		t.Fatalf("an app revokes: %v", err)
	}
	if err := e.reg.Revoke(e.ctx, e.web(e.owner), "app_bbbbbbbbbbbbbbbbbbbbbbbbbb"); code(err) != problem.NotFound {
		t.Fatalf("unknown app: %v", err)
	}
}

// TestRevocation: revoking the consent ends the app's families for that user at once (and the agents it minted),
// pauses its watches and deletes its subscriptions (no queued event readable afterwards); another user's stay. The fakes
// here don't delete a subscription's watches with it; TestSubscriptionDeleteLeavesNoWatch in events covers that.
func TestRevocation(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeEventsRead, core.ScopeEventsWatch, core.ScopeAgentsMint)
	c := e.register(&reg)
	bob := e.addUser("bob")
	mine := c.connect(e.owner, "ops:read events:read events:watch agents:mint", nil)
	bobs := c.connect(bob, "ops:read events:read", nil)
	ap := e.mustVerify(mine.AccessToken)
	bp := e.mustVerify(bobs.AccessToken)

	sub, err := e.subs.Create(e.ctx, ap, core.SubscriptionRequest{Name: "board"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.subs.Create(e.ctx, bp, core.SubscriptionRequest{Name: "board"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.watch.Create(e.ctx, ap, core.WatchRequest{Connection: string(e.conA), Kind: "issues",
		Events: []string{"item.changed"}, Subscription: sub.ID}); err != nil {
		t.Fatal(err)
	}
	agent, _, err := c.mintAgent(ap, mine.AccessToken, "", "")
	if err != nil {
		t.Fatalf("mint agent: %v", err)
	}
	e.mustVerify(agent.AccessToken)

	if err := e.reg.Revoke(e.ctx, e.web(e.owner), c.app.App); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(mine.AccessToken); err == nil {
		t.Fatal("the app's access token still verifies")
	}
	if _, err := e.verify(agent.AccessToken); err == nil {
		t.Fatal("the agent the app minted still verifies")
	}
	if _, err := c.refresh(mine.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Fatalf("refresh after revocation: %v", err)
	}
	if _, err := e.subs.Read(e.ctx, ap, sub.ID, "", 10, 0); err == nil {
		t.Fatal("a queued event is readable after revocation")
	}
	ws, err := e.watch.List(e.ctx, ap, core.WatchFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range ws.Items {
		if w.Status != core.WatchPaused || w.PausedReason != core.PauseConsent {
			t.Fatalf("watch after revocation %+v", w)
		}
	}
	if len(ws.Items) == 0 {
		t.Fatal("no watch listed")
	}
	if ev := e.events(core.EventAppRevoked); len(ev) != 1 {
		t.Fatalf("app.revoked %+v", ev)
	}
	// Bob's family and subscription are untouched.
	if _, err := e.verify(bobs.AccessToken); err != nil {
		t.Fatalf("another user's family: %v", err)
	}
	if subs, err := e.subs.List(e.ctx, bp, 10, ""); err != nil || len(subs.Items) != 1 {
		t.Fatalf("another user's subscriptions: %+v %v", subs, err)
	}
	// The app is gone from the user's list, and a second revoke finds nothing.
	if list, _ := e.reg.Consents(e.ctx, e.web(e.owner)); len(list) != 0 {
		t.Fatalf("consents after revoke %+v", list)
	}
	// Revoking again is idempotent (a retry after a failed second step repeats it); an app the user never
	// connected is not_found.
	if err := e.reg.Revoke(e.ctx, e.web(e.owner), c.app.App); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	carol := e.addUser("carol")
	if err := e.reg.Revoke(e.ctx, e.web(carol), c.app.App); code(err) != problem.NotFound {
		t.Fatalf("revoke of an app never connected: %v", err)
	}

	// Disabling the app ends it for everyone.
	if err := e.reg.Disable(e.ctx, e.web(e.owner), c.app.App); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(bobs.AccessToken); err == nil {
		t.Fatal("bob's family survived the disable")
	}
	if subs, _ := e.subs.List(e.ctx, bp, 10, ""); len(subs.Items) != 0 {
		t.Fatalf("bob's subscriptions survived the disable: %+v", subs)
	}
	if _, err := e.reg.Client(e.ctx, e.wsp, c.app.ClientID); code(err) != problem.NotFound {
		t.Fatalf("a disabled app's client: %v", err)
	}
	if _, _, err := c.authorize(bob, "ops:read", nil, nil); oauthCode(err) == "" && err == nil {
		t.Fatal("a disabled app was authorized")
	}
}

// TestChildSessions: an agent the app mints with kelso_session=child takes the taint of the references it names,
// or its parent's and the app's floor; references of another chain, unknown or expired ones refuse; agents can't
// ask for child.
func TestChildSessions(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
	reg.MintTaintFloor = core.TaintNone
	c := e.register(&reg)
	tok := c.connect(e.owner, "ops:read agents:mint", nil)
	// The code flow gives the app's family a new work session (ADR-0031 §3), the parent of the agents it mints.
	st := tok
	ap := e.mustVerify(st.AccessToken)
	if ap.Session == "" {
		t.Fatal("the app's family has no work session")
	}
	owner := core.OwnerOf(ap)
	injected, trusted := core.Ref(ids.New(ids.PrefixEvent)), core.Ref(ids.New(ids.PrefixEvent))
	item, handle := core.Ref(ids.New(ids.PrefixItem)), core.Ref(ids.New(ids.PrefixFileHandle))
	_ = e.taints.Record(e.ctx, nil, e.wsp, owner, []core.Ref{injected, handle}, core.TaintHigh)
	_ = e.taints.Record(e.ctx, nil, e.wsp, owner, []core.Ref{trusted}, core.TaintNone)
	_ = e.taints.Record(e.ctx, nil, e.wsp, owner, []core.Ref{item}, core.TaintBase)
	foreign := core.Ref(ids.New(ids.PrefixEvent))
	_ = e.taints.Record(e.ctx, nil, e.wsp, core.OwnerKey{Root: owner.Root, Client: "app_cccccccccccccccccccccccccc"}, []core.Ref{foreign}, core.TaintNone)

	taintOf := func(r core.TokenResult) core.Taint {
		t.Helper()
		p := e.mustVerify(r.AccessToken)
		ws, err := e.svc.GetSession(e.ctx, p, p.Session)
		if err != nil {
			t.Fatal(err)
		}
		if p.Session == ap.Session {
			t.Fatal("the child shares its parent's session")
		}
		return ws.Taint
	}
	for _, tc := range []struct {
		name string
		from string
		want core.Taint
	}{
		{"injected event", string(injected), core.TaintHigh},
		{"trusted events", string(trusted), core.TaintNone},
		{"an item the app read", string(item), core.TaintBase},
		{"a file the app downloaded", string(handle), core.TaintHigh},
		{"nothing named", "", core.TaintNone},
	} {
		r, _, err := c.mintAgent(ap, st.AccessToken, "child", tc.from)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := taintOf(r); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	for name, from := range map[string]string{
		"another chain's": string(foreign),
		"unknown":         ids.New(ids.PrefixEvent),
		"unknown handle":  ids.New(ids.PrefixFileHandle),
	} {
		if _, _, err := c.mintAgent(ap, st.AccessToken, "child", from); oauthCode(err) != "invalid_request" && code(err) != problem.TaintSourceUnknown {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An agent can't ask for child: it inherits.
	ag, agk, err := c.mintAgent(ap, st.AccessToken, "child", "")
	if err != nil {
		t.Fatal(err)
	}
	agp := e.mustVerify(ag.AccessToken)
	sub := tokenstest.NewES256()
	a2, err := e.svc.CreateAgent(e.ctx, agp, "sub", sub.JKT())
	if err != nil {
		t.Fatal(err)
	}
	req := core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: ag.AccessToken,
		SubjectTokenType: tokens.TokenTypeAccess, ClientID: c.app.ClientID,
		ActorToken:     sub.ActorToken(string(a2.ID), issuer+"/oauth2/token", e.clock.Now(), 30*time.Second),
		ActorTokenType: tokens.TokenTypeJWT, Resource: issuer + "/v1", KelsoSession: "child"}
	req.Method, req.URL = "POST", issuer+"/oauth2/token"
	req.DPoP = agk.Proof(req.Method, req.URL, tokenstest.ProofOpts{AccessToken: ag.AccessToken, IAT: e.clock.Now()})
	if _, err := e.svc.Token(e.ctx, e.wsp, req); oauthCode(err) != "invalid_request" {
		t.Fatalf("an agent asks for child: %v", err)
	}
	// Past the read-taint TTL a reference is unknown.
	e.clock.Advance(core.ReadTaintTTL + time.Hour)
	if _, _, err := c.mintAgent(ap, st.AccessToken, "child", string(trusted)); err == nil {
		t.Fatal("an expired reference was accepted")
	}
}

// TestMintFloorEverySession: an agent an app mints starts at least at the app's mint_taint_floor whatever
// kelso_session says (absent or child), in a session of its own, never the app's; naming a session is refused.
func TestMintFloorEverySession(t *testing.T) {
	e := setup(t)
	for _, floor := range []core.Taint{core.TaintNone, core.TaintBase, core.TaintHigh} {
		reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
		reg.MintTaintFloor = floor
		c := e.register(&reg)
		tok := c.connect(e.owner, "ops:read agents:mint", nil)
		ap := e.mustVerify(tok.AccessToken)
		for _, session := range []string{"", "child"} {
			r, _, err := c.mintAgent(ap, tok.AccessToken, session, "")
			if err != nil {
				t.Fatalf("floor %s, kelso_session %q: %v", floor, session, err)
			}
			p := e.mustVerify(r.AccessToken)
			if p.Session == "" || p.Session == ap.Session {
				t.Fatalf("floor %s, kelso_session %q: session %q (the app's is %q)", floor, session, p.Session, ap.Session)
			}
			ws, err := e.svc.GetSession(e.ctx, p, p.Session)
			if err != nil {
				t.Fatal(err)
			}
			if ws.Taint != floor {
				t.Errorf("floor %s, kelso_session %q: the agent starts at %s", floor, session, ws.Taint)
			}
		}
		if _, _, err := c.mintAgent(ap, tok.AccessToken, string(ap.Session), ""); oauthCode(err) != "invalid_request" {
			t.Errorf("floor %s: joining the app's session: %v", floor, err)
		}
		// A starting taint raises the default mint above the floor, never below it.
		for _, asked := range []core.Taint{core.TaintNone, core.TaintBase, core.TaintHigh} {
			c.mintTaint = string(asked)
			r, _, err := c.mintAgent(ap, tok.AccessToken, "", "")
			c.mintTaint = ""
			if err != nil {
				t.Fatalf("floor %s, kelso_session_taint %s: %v", floor, asked, err)
			}
			p := e.mustVerify(r.AccessToken)
			ws, err := e.svc.GetSession(e.ctx, p, p.Session)
			want := floor
			if asked == core.TaintHigh || (asked == core.TaintBase && floor == core.TaintNone) {
				want = asked
			}
			if err != nil || ws.Taint != want {
				t.Errorf("floor %s, kelso_session_taint %s: %s %v, want %s", floor, asked, ws.Taint, err, want)
			}
		}
	}
}

// TestAttestation: automation is required; app.registered and app.changed carry automation and mint_taint_floor;
// automated → interactive and a lower floor need step-up, the opposite changes don't; granting agents:mint needs
// mint_taint_floor.
func TestAttestation(t *testing.T) {
	e := setup(t)
	sign := tokenstest.NewES256()
	admin := e.web(e.owner)

	r := registration(sign)
	r.Automation = ""
	if _, err := e.reg.Register(e.ctx, admin, r, e.stepUp()); code(err) != problem.InvalidInput {
		t.Fatalf("no automation: %v", err)
	}
	r = registration(sign, core.ScopeOpsRead, core.ScopeAgentsMint)
	r.MintTaintFloor = ""
	if _, err := e.reg.Register(e.ctx, admin, r, e.stepUp()); code(err) != problem.InvalidInput {
		t.Fatalf("agents:mint without a floor: %v", err)
	}
	if _, err := e.reg.Register(e.ctx, admin, registration(sign), nil); code(err) != problem.StepUpRequired {
		t.Fatalf("API registration without step-up: %v", err)
	}
	r = registration(sign)
	r.Automation = core.AutomationAutomated
	a, err := e.reg.Register(e.ctx, admin, r, e.stepUp())
	if err != nil {
		t.Fatal(err)
	}
	ev := e.events(core.EventAppRegistered)
	if len(ev) != 1 || ev[0].Fields["automation"] != "automated" || ev[0].Fields["mint_taint_floor"] != "base" ||
		ev[0].Fields["actor"] != string(e.owner) || ev[0].Kind != core.AuditAdmin {
		t.Fatalf("app.registered %+v", ev)
	}
	ptr := func(s string) *string { return &s }
	auto := func(v core.AppAutomation) *core.AppAutomation { return &v }
	floor := func(v core.Taint) *core.Taint { return &v }

	for name, tc := range map[string]struct {
		patch  core.AppPatch
		widens bool
	}{
		"automated → interactive": {core.AppPatch{Automation: auto(core.AutomationInteractive)}, true},
		"lower floor":             {core.AppPatch{MintTaintFloor: floor(core.TaintNone)}, true},
		"more scopes":             {core.AppPatch{Scopes: []string{core.ScopeOpsRead, core.ScopeEventsRead, core.ScopeOpsWrite}}, true},
		"new redirect":            {core.AppPatch{RedirectURIs: []string{redirect, "https://board.test/cb2"}}, true},
		"new keys":                {core.AppPatch{JWKS: jwksOf(map[string]*tokenstest.Key{"k2": tokenstest.NewES256()})}, true},
		"higher floor":            {core.AppPatch{MintTaintFloor: floor(core.TaintHigh)}, false},
		"fewer scopes":            {core.AppPatch{Scopes: []string{core.ScopeOpsRead}}, false},
		"rename":                  {core.AppPatch{Name: ptr("Board 2")}, false},
	} {
		w, err := e.reg.Changed(e.ctx, admin, a.App, tc.patch)
		if err != nil || w.Widening != tc.widens {
			t.Errorf("%s: changed %+v %v", name, w, err)
		}
		_, err = e.reg.Change(e.ctx, admin, a.App, tc.patch, "", nil)
		switch {
		case tc.widens && code(err) != problem.StepUpRequired:
			t.Errorf("%s without step-up: %v", name, err)
		case !tc.widens && err != nil:
			t.Errorf("%s: %v", name, err)
		}
	}
	// The widening goes through with step-up, recorded with its evidence.
	got, err := e.reg.Change(e.ctx, admin, a.App, core.AppPatch{Automation: auto(core.AutomationInteractive),
		MintTaintFloor: floor(core.TaintNone)}, "", e.stepUp())
	if err != nil || got.Automation != core.AutomationInteractive || got.MintTaintFloor != core.TaintNone {
		t.Fatalf("widening with step-up: %+v %v", got, err)
	}
	ch := e.events(core.EventAppChanged)
	last := ch[len(ch)-1]
	if last.Fields["automation"] != "interactive" || last.Fields["mint_taint_floor"] != "none" || last.Fields["step_up"] == nil ||
		last.Fields["widening"] == nil {
		t.Fatalf("app.changed %+v", last.Fields)
	}
	// interactive → automated narrows: no step-up.
	if _, err := e.reg.Change(e.ctx, admin, a.App, core.AppPatch{Automation: auto(core.AutomationAutomated)}, "", nil); err != nil {
		t.Fatalf("interactive → automated: %v", err)
	}
	// Granting agents:mint needs the floor in the same change.
	if _, err := e.reg.Change(e.ctx, admin, a.App, core.AppPatch{Scopes: []string{core.ScopeOpsRead, core.ScopeAgentsMint}}, "", e.stepUp()); code(err) != problem.InvalidInput {
		t.Fatalf("agents:mint without a floor: %v", err)
	}
	if _, err := e.reg.Change(e.ctx, admin, a.App, core.AppPatch{Scopes: []string{core.ScopeOpsRead, core.ScopeAgentsMint},
		MintTaintFloor: floor(core.TaintBase)}, "", e.stepUp()); err != nil {
		t.Fatalf("agents:mint with a floor: %v", err)
	}
	// If-Match guards concurrent changes.
	cur, err := e.reg.Get(e.ctx, admin, a.App)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.reg.Change(e.ctx, admin, a.App, core.AppPatch{Name: ptr("x")}, `"stale"`, nil); code(err) != problem.Conflict {
		t.Fatalf("stale If-Match: %v", err)
	}
	if _, err := e.reg.Change(e.ctx, admin, a.App, core.AppPatch{Name: ptr("x")}, cur.ETag, nil); err != nil {
		t.Fatalf("current If-Match: %v", err)
	}
	// A host command needs no step-up for a widening, and says so in the audit.
	if _, err := e.reg.Change(apps.WithHost(e.ctx), admin, a.App, core.AppPatch{Automation: auto(core.AutomationInteractive)}, "", nil); err != nil {
		t.Fatalf("host widening: %v", err)
	}
	ch = e.events(core.EventAppChanged)
	if ch[len(ch)-1].Fields["via"] != "host" {
		t.Fatalf("host change %+v", ch[len(ch)-1].Fields)
	}
	// A stored record without automation reads as automated.
	e.q(func(q *storeQueries) error { return clearAutomation(e, q, a.App) })
	if got, err := e.reg.Get(e.ctx, admin, a.App); err != nil || got.Automation != core.AutomationAutomated {
		t.Fatalf("record without automation: %+v %v", got, err)
	}
	// Admin calls need admin:apps.
	member := admin
	member.Scopes = []string{core.ScopeEventsRead}
	if _, err := e.reg.List(e.ctx, member, 0, ""); code(err) != problem.InsufficientScope {
		t.Fatalf("member lists apps: %v", err)
	}
}

// TestRegistrationValidation: names, redirect URIs, grants, scopes and levels are checked.
func TestRegistrationValidation(t *testing.T) {
	e := setup(t)
	sign := tokenstest.NewES256()
	for name, mod := range map[string]func(*core.AppRegistration){
		"empty name":         func(r *core.AppRegistration) { r.Name = "" },
		"bidi name":          func(r *core.AppRegistration) { r.Name = "Board\u202e" },
		"device_code":        func(r *core.AppRegistration) { r.Grants = []string{tokens.GrantDeviceCode} },
		"device_code too":    func(r *core.AppRegistration) { r.Grants = append(r.Grants, tokens.GrantDeviceCode) },
		"long name":          func(r *core.AppRegistration) { r.Name = strings.Repeat("a", 65) },
		"no redirect":        func(r *core.AppRegistration) { r.RedirectURIs = nil },
		"http redirect":      func(r *core.AppRegistration) { r.RedirectURIs = []string{"http://board.test/cb"} },
		"loopback redirect":  func(r *core.AppRegistration) { r.RedirectURIs = []string{"http://127.0.0.1/cb"} },
		"fragment":           func(r *core.AppRegistration) { r.RedirectURIs = []string{"https://board.test/cb#x"} },
		"userinfo":           func(r *core.AppRegistration) { r.RedirectURIs = []string{"https://u@board.test/cb"} },
		"duplicate redirect": func(r *core.AppRegistration) { r.RedirectURIs = []string{redirect, redirect} },
		"raw http scope":     func(r *core.AppRegistration) { r.Scopes = []string{core.ScopeHTTPRaw} },
		"raw graphql scope":  func(r *core.AppRegistration) { r.Scopes = []string{core.ScopeGraphQLRaw} },
		"admin scope":        func(r *core.AppRegistration) { r.Scopes = []string{core.ScopeAdminApps} },
		"deciding approvals": func(r *core.AppRegistration) { r.Scopes = []string{core.ScopeApprovalsDecide} },
		"unknown grant":      func(r *core.AppRegistration) { r.Grants = []string{"client_credentials"} },
		"refresh only":       func(r *core.AppRegistration) { r.Grants = []string{tokens.GrantRefreshToken} },
		"top level":          func(r *core.AppRegistration) { r.Level = core.LevelTop },
		"both key sources":   func(r *core.AppRegistration) { r.JWKSURL = "https://board.test/jwks" },
		"no keys":            func(r *core.AppRegistration) { r.JWKS = nil },
		"bad floor":          func(r *core.AppRegistration) { r.MintTaintFloor = "medium" },
		"bad automation":     func(r *core.AppRegistration) { r.Automation = "manual" },
	} {
		r := registration(sign)
		mod(&r)
		if _, err := e.reg.Register(e.ctx, e.web(e.owner), r, e.stepUp()); code(err) != problem.InvalidInput {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Pages.
	for range 3 {
		e.register(nil)
	}
	p1, err := e.reg.List(e.ctx, e.web(e.owner), 2, "")
	if err != nil || len(p1.Items) != 2 || p1.Complete || p1.Next == "" {
		t.Fatalf("page 1 %+v %v", p1, err)
	}
	p2, err := e.reg.List(e.ctx, e.web(e.owner), 2, p1.Next)
	if err != nil || len(p2.Items) != 1 || !p2.Complete || p2.Items[0].App <= p1.Items[1].App {
		t.Fatalf("page 2 %+v %v", p2, err)
	}
	if _, err := e.reg.List(e.ctx, e.web(e.owner), 2, "!"); code(err) != problem.CursorInvalid {
		t.Fatalf("bad cursor: %v", err)
	}
}

// failingSubscriptions fails DeleteForChain while fail is set.
type failingSubscriptions struct {
	core.SubscriptionStore
	fail bool
}

func (f *failingSubscriptions) DeleteForChain(ctx context.Context, wsp core.WorkspaceID, root core.PrincipalID, client string) (int, error) {
	if f.fail {
		return 0, errors.New("subscription store down")
	}
	return f.SubscriptionStore.DeleteForChain(ctx, wsp, root, client)
}

// TestDisableRetry: a disable whose cleanup fails has still ended the families; disabling again repeats the cleanup,
// so the subscriptions go and the watches pause (with the fakes here, which leave them).
func TestDisableRetry(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeEventsRead, core.ScopeEventsWatch)
	c := e.register(&reg)
	tok := c.connect(e.owner, "ops:read events:read events:watch", nil)
	ap := e.mustVerify(tok.AccessToken)
	sub, err := e.subs.Create(e.ctx, ap, core.SubscriptionRequest{Name: "board"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.watch.Create(e.ctx, ap, core.WatchRequest{Connection: string(e.conA), Kind: "issues",
		Events: []string{"item.changed"}, Subscription: sub.ID}); err != nil {
		t.Fatal(err)
	}
	subs := &failingSubscriptions{SubscriptionStore: e.subs, fail: true}
	flaky, err := apps.New(apps.Config{Tx: e.st.WithWorkspace, Audit: e.audit, Clock: e.clock, Issuer: issuer,
		Watches: e.watch, Subscriptions: subs})
	if err != nil {
		t.Fatal(err)
	}
	admin := e.web(e.owner)
	if err := flaky.Disable(e.ctx, admin, c.app.App); code(err) != problem.Internal {
		t.Fatalf("a failed cleanup: %v", err)
	}
	if _, err := e.verify(tok.AccessToken); err == nil {
		t.Fatal("the family survived a disable whose cleanup failed")
	}
	if _, err := e.subs.Read(e.ctx, ap, sub.ID, "", 10, 0); err != nil {
		t.Fatalf("the subscription should still be there before the retry: %v", err)
	}
	subs.fail = false
	if err := flaky.Disable(e.ctx, admin, c.app.App); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if _, err := e.subs.Read(e.ctx, ap, sub.ID, "", 10, 0); err == nil {
		t.Fatal("a queued event is readable after the retried disable")
	}
	ws, err := e.watch.List(e.ctx, ap, core.WatchFilter{})
	if err != nil || len(ws.Items) == 0 {
		t.Fatalf("watches %+v %v", ws, err)
	}
	for _, w := range ws.Items {
		if w.Status != core.WatchPaused {
			t.Fatalf("watch after the retried disable %+v", w)
		}
	}
}

// TestGrantHoldsOffRevocation: a revocation or a disable waits for a redemption that has read the consent (Grant), so
// it can't miss the family the redemption creates.
func TestGrantHoldsOffRevocation(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead)
	c := e.register(&reg)
	c.connect(e.owner, "ops:read", nil)
	// Revoke first: after a disable there is nothing to grant.
	for _, tc := range []struct {
		name string
		end  func() error
	}{
		{"revoke", func() error { return e.reg.Revoke(e.ctx, e.web(e.owner), c.app.App) }},
		{"disable", func() error { return e.reg.Disable(e.ctx, e.web(e.owner), c.app.App) }},
	} {
		name, end := tc.name, tc.end
		granted, release, ended := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			<-granted
			ended <- end()
		}()
		err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
			if _, err := e.reg.Grant(e.ctx, q, e.wsp, core.AppGrantRequest{App: c.app.App, User: core.UserID(e.owner),
				Scopes: []string{"ops:read"}, Level: core.LevelStandard}); err != nil {
				return err
			}
			close(granted)
			select {
			case err := <-ended:
				return fmt.Errorf("%s did not wait for the redemption: %w", name, err)
			case <-time.After(300 * time.Millisecond):
			}
			close(release)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		<-release
		if err := <-ended; err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "revoke" {
			// The disable needs a consent to wait on: connect again.
			c.connect(e.owner, "ops:read", nil)
		}
	}
}

// TestReconsent: a later, narrower authorization adds to the consent, so the app's earlier family keeps refreshing
// within its own scopes; the user narrows the connections on each consent page (which pauses the watches), and the
// scopes only by revoking.
func TestReconsent(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeEventsRead, core.ScopeEventsWatch)
	c := e.register(&reg)
	first := c.connect(e.owner, "ops:read events:read events:watch", nil)
	second := c.connect(e.owner, "ops:read", nil)
	list, err := e.reg.Consents(e.ctx, e.web(e.owner))
	if err != nil || len(list) != 1 || !slices.Equal(list[0].Scopes, []string{"events:read", "events:watch", "ops:read"}) {
		t.Fatalf("consent after a narrower authorization: %+v %v", list, err)
	}
	r, err := c.refresh(first.RefreshToken)
	if err != nil {
		t.Fatalf("the earlier family after a narrower authorization: %v", err)
	}
	if p := e.mustVerify(r.AccessToken); !slices.Contains(p.Scopes, core.ScopeEventsWatch) {
		t.Fatalf("the earlier family lost its scopes: %+v", p.Scopes)
	}
	if p := e.mustVerify(second.AccessToken); slices.Contains(p.Scopes, core.ScopeEventsWatch) {
		t.Fatalf("the later family got more than it asked: %+v", p.Scopes)
	}
	if ev := e.events(core.EventAppConsented); len(ev) != 2 || ev[1].Fields["narrowed"] != false {
		t.Fatalf("app.consented %+v", ev)
	}
	// Unticking a connection is the user's narrowing: the consent says so, and a family that held the connection
	// loses it at once and refreshes without it.
	c.connect(e.owner, "ops:read", []core.ConnectionID{e.conA})
	if ev := e.events(core.EventAppConsented); ev[len(ev)-1].Fields["narrowed"] != true {
		t.Fatalf("unticking a connection: %+v", ev[len(ev)-1])
	}
	if p := e.mustVerify(r.AccessToken); !slices.Equal(p.Constraints.Connections, []string{string(e.conA)}) {
		t.Fatalf("an unticked connection is still in the earlier family: %+v", p.Constraints)
	}
	r, err = c.refresh(r.RefreshToken)
	if err != nil {
		t.Fatalf("the earlier family after unticking: %v", err)
	}
	if p := e.mustVerify(r.AccessToken); !slices.Equal(p.Constraints.Connections, []string{string(e.conA)}) {
		t.Fatalf("refreshed: %+v", p.Constraints)
	}
}

// TestSlowJWKSHost: while a refetch for an unknown kid hangs on a slow key host, the app's assertions with a cached
// key still authenticate at once.
func TestSlowJWKSHost(t *testing.T) {
	e := setup(t)
	k1 := tokenstest.NewES256()
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k1": k1}))
	r := registration(k1)
	r.JWKS, r.JWKSURL = nil, e.jwks.url()
	c := e.register(&r)
	c.sign = k1
	e.clock.Advance(2 * time.Minute)
	good := c.assertion(nil)
	hold := make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(hold) }) })
	e.jwks.mu.Lock()
	e.jwks.hold = hold
	e.jwks.mu.Unlock()
	before := e.jwks.fetches.Load()
	c.kid = "k9"
	unknown := c.assertion(nil)
	done := make(chan string, 1)
	go func() { done <- e.authenticate(unknown) }()
	for e.jwks.fetches.Load() == before {
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	if got := e.authenticate(good); got != "unsupported_grant_type" {
		t.Fatalf("cached key during a slow refetch: %s", got)
	}
	// The refetch is held until release, so a call that waited for it would wait until it gave up (jwksFetchTimeout,
	// 10 s).
	if d := time.Since(start); d > 8*time.Second {
		t.Fatalf("a cached key waited %s for the refetch", d)
	}
	release.Do(func() { close(hold) })
	if got := <-done; got != "invalid_client" {
		t.Fatalf("unknown kid: %s", got)
	}
}

// TestJWKSURLChangeFetchesLast: a change to a new jwks_url fetches nothing for an unknown app or without the step-up
// it needs.
func TestJWKSURLChangeFetchesLast(t *testing.T) {
	e := setup(t)
	k1 := tokenstest.NewES256()
	c := e.register(nil)
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k1": k1}))
	u := e.jwks.url()
	before := e.jwks.fetches.Load()
	if _, err := e.reg.Change(e.ctx, e.web(e.owner), c.app.App, core.AppPatch{JWKSURL: &u}, "", nil); code(err) != problem.StepUpRequired {
		t.Fatalf("without step-up: %v", err)
	}
	if _, err := e.reg.Change(e.ctx, e.web(e.owner), "app_bbbbbbbbbbbbbbbbbbbbbbbbbb", core.AppPatch{JWKSURL: &u}, "", e.stepUp()); code(err) != problem.NotFound {
		t.Fatalf("unknown app: %v", err)
	}
	if n := e.jwks.fetches.Load(); n != before {
		t.Fatalf("fetched %d times before the checks passed", n-before)
	}
	if _, err := e.reg.Change(e.ctx, e.web(e.owner), c.app.App, core.AppPatch{JWKSURL: &u}, "", e.stepUp()); err != nil {
		t.Fatalf("with step-up: %v", err)
	}
	if n := e.jwks.fetches.Load(); n != before+1 {
		t.Fatalf("fetches %d", n-before)
	}
}

// TestRefetchOutlivesTheCaller: a caller who drops its request while its unknown kid is being refetched doesn't
// cancel the fetch, so the app's rotated key works at once, not after the refetch interval.
func TestRefetchOutlivesTheCaller(t *testing.T) {
	e := setup(t)
	k1, k2 := tokenstest.NewES256(), tokenstest.NewES256()
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k1": k1}))
	r := registration(k1)
	r.JWKS, r.JWKSURL = nil, e.jwks.url()
	c := e.register(&r)
	c.sign = k1
	e.clock.Advance(2 * time.Minute)

	// The app rotates to k2; the key host is slow.
	hold := make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(hold) }) })
	e.jwks.mu.Lock()
	e.jwks.body, e.jwks.hold = jwksOf(map[string]*tokenstest.Key{"k1": k1, "k2": k2}), hold
	e.jwks.mu.Unlock()
	before := e.jwks.fetches.Load()

	// Someone sends an assertion with an unknown kid, then drops the request mid-fetch.
	c.kid = "k9"
	attack := c.assertion(nil)
	ctx, cancel := context.WithCancel(e.ctx)
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.Token(ctx, e.wsp, core.TokenRequest{GrantType: "urn:x:none", Method: "POST",
			URL: issuer + "/oauth2/token", ClientAssertionType: tokens.ClientAssertionType, ClientAssertion: attack})
		done <- err
	}()
	for e.jwks.fetches.Load() == before {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("the cancelled request succeeded")
	}
	release.Do(func() { close(hold) })

	// The fetch went on: the app's new key authenticates without waiting for the refetch interval.
	c.sign, c.kid = k2, "k2"
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := e.authenticate(c.assertion(nil))
		if got == "unsupported_grant_type" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the rotated key after a cancelled refetch: %s", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := e.jwks.fetches.Load(); n != before+1 {
		t.Fatalf("fetches %d, want one", n-before)
	}
}

// RFC 9449 §8 at the token endpoint: a proof without the server nonce is answered 400 use_dpop_nonce with a fresh
// DPoP-Nonce, and the client assertion's jti is not spent by that answer, so the app retries with the same
// assertion and the nonce. Once a grant succeeds, the assertion is spent.
func TestNonceRetryKeepsTheAssertion(t *testing.T) {
	e := setup(t, func(c *tokens.Config) { c.DisableDPoPNonces = false })
	c := e.register(nil)
	code, v, err := c.authorize(e.owner, "ops:read", []core.ConnectionID{e.conA}, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := c.tokenReq(core.TokenRequest{GrantType: tokens.GrantAuthorizationCode, ClientID: c.app.ClientID, Code: code,
		CodeVerifier: v, RedirectURI: redirect}, true)
	_, err = e.svc.Token(e.ctx, e.wsp, req)
	var oe *core.OAuthError
	if !errors.As(err, &oe) || oe.Code != "use_dpop_nonce" || oe.Status != 400 || oe.DPoPNonce == "" {
		t.Fatalf("first try: %v", err)
	}
	req.DPoP = c.dpop.Proof(req.Method, req.URL, tokenstest.ProofOpts{IAT: e.clock.Now(), Nonce: oe.DPoPNonce})
	if _, err := e.svc.Token(e.ctx, e.wsp, req); err != nil {
		t.Fatalf("retry with the same assertion: %v", err)
	}
	req.DPoP = c.dpop.Proof(req.Method, req.URL, tokenstest.ProofOpts{IAT: e.clock.Now(), Nonce: oe.DPoPNonce})
	if _, err := e.svc.Token(e.ctx, e.wsp, req); oauthCode(err) != "invalid_client" {
		t.Fatalf("the assertion again after a grant: %v", err)
	}
}

// TestConsentWithNoConnections: a user with no connection to offer sees an empty list (not none at all, which is
// kelso's own client), and the consent naming none is recorded; the app's code is then refused at the token
// endpoint, since a grant that may reach no service is refused (Grant).
func TestConsentWithNoConnections(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	e.q(func(q *store.Queries) error {
		for _, id := range []core.ConnectionID{e.conA, e.conB} {
			if err := q.ConnectionSetStatus(e.ctx, "disabled", e.clock.Now(), string(e.wsp), string(id)); err != nil {
				return err
			}
		}
		return nil
	})
	_, ch := tokenstest.PKCE()
	desc, err := e.svc.DescribeAuthorization(e.ctx, e.web(e.owner), core.AuthorizeRequest{ResponseType: "code",
		ClientID: c.app.ClientID, RedirectURI: redirect, CodeChallenge: ch, CodeChallengeMethod: "S256",
		Resource: issuer + "/v1", Scope: "ops:read"})
	if err != nil || desc.Error != "" || desc.Connections == nil || len(desc.Connections) != 0 {
		t.Fatalf("describe: %+v %v", desc, err)
	}
	code, v, err := c.authorize(e.owner, "ops:read", []core.ConnectionID{}, nil)
	if err != nil || code == "" {
		t.Fatalf("authorize with none: %q %v", code, err)
	}
	list, err := e.reg.Consents(e.ctx, e.web(e.owner))
	if err != nil || len(list) != 1 || list[0].Connections == nil || len(list[0].Connections) != 0 {
		t.Fatalf("consents %+v %v", list, err)
	}
	if _, err := c.redeem(code, v, true); oauthCode(err) != "invalid_grant" {
		t.Fatalf("redeem with no connection: %v", err)
	}
	// nil (a page that showed no list) is still refused.
	if _, _, err := c.authorize(e.owner, "ops:read", nil, nil); err == nil {
		t.Fatal("authorize with nil connections succeeded")
	}
}

// An app may be registered with approvals:wait and granted it: it waits on its own held requests, which are the only
// approvals it sees (approvals.visibleAsRequester).
func TestAppScopeApprovalsWait(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeApprovalsWait)
	c := e.register(&reg)
	tok := c.connect(e.owner, "ops:read ops:write approvals:wait", nil)
	if p := e.mustVerify(tok.AccessToken); !p.HasScope(core.ScopeApprovalsWait) || p.App == "" {
		t.Fatalf("scopes %v app %q", p.Scopes, p.App)
	}
}
