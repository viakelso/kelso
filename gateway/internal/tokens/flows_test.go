package tokens_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/screen/detectors"
)

const loopback = "http://127.0.0.1:53682/callback"

// authorize runs the browser's part of the code flow for the CLI holding k: GET /oauth2/authorize, which sends a
// signed-in user to the consent page, then the page's allow with a passkey step-up made at p.AuthTime. The request
// is bound to k (dpop_jkt), which is signed in as one of the user's devices first.
func (e *env) authorize(p *core.Principal, level core.Level, challenge string, k *tokenstest.Key) (core.AuthorizeResult, error) {
	req := core.AuthorizeRequest{
		ResponseType: "code", ClientID: "kelso-cli", RedirectURI: loopback, CodeChallenge: challenge,
		CodeChallengeMethod: "S256", State: "st-1", Resource: issuer + "/v1", Level: level, DPoPJKT: k.JKT(),
	}
	if p != nil {
		e.signedIn(ids.UserID(p.Root()), k)
	}
	r, err := e.svc.Authorize(e.ctx, e.wsp, p, req)
	if err != nil || r.Interaction != core.InteractionConsent {
		return r, err
	}
	return e.svc.DecideAuthorization(e.ctx, *p, req, core.AuthorizationDecision{Allow: true, PasskeyAt: p.AuthTime})
}

// signedIn signs k in as a device of user, once.
func (e *env) signedIn(user ids.UserID, k *tokenstest.Key) {
	e.t.Helper()
	if e.devices == nil {
		e.devices = map[string]bool{}
	}
	if !e.devices[string(user)+k.JKT()] {
		e.login(user, k, "ops:read events:read") // events:read: every user holds it
		e.devices[string(user)+k.JKT()] = true
	}
}

func codeOf(t *testing.T, r core.AuthorizeResult) string {
	t.Helper()
	u, err := url.Parse(r.RedirectURI)
	if err != nil || r.Interaction != "" {
		t.Fatalf("no redirect: %+v", r)
	}
	q := u.Query()
	if q.Get("state") != "st-1" || q.Get("iss") != issuer || q.Get("error") != "" {
		t.Fatalf("redirect %s", r.RedirectURI)
	}
	return q.Get("code")
}

func (e *env) redeem(k *tokenstest.Key, code, verifier string) (core.TokenResult, error) {
	r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{
		GrantType: tokens.GrantAuthorizationCode, ClientID: "kelso-cli", Code: code, CodeVerifier: verifier, RedirectURI: loopback,
	}))
	if err == nil {
		e.keep(r)
		e.keyOf[r.AccessToken] = k
	}
	return r, err
}

// topToken runs authorization code + PKCE with a fresh passkey assertion for the top level.
func (e *env) topToken(k *tokenstest.Key) core.TokenResult {
	e.t.Helper()
	v, c := tokenstest.PKCE()
	p := e.web(e.owner)
	r, err := e.authorize(&p, core.LevelTop, c, k)
	if err != nil {
		e.t.Fatal(err)
	}
	tok, err := e.redeem(k, codeOf(e.t, r), v)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// 05 Access levels: top only through authorization code + PKCE with a fresh passkey; TTL ≤ 15 min; not refreshable.
func TestTopLevel(t *testing.T) {
	e := setup(t)
	v, c := tokenstest.PKCE()
	k := tokenstest.NewEd25519()
	// No session: sign in first. A stale assertion: assert again.
	if r, err := e.authorize(nil, core.LevelTop, c, k); err != nil || r.Interaction != core.InteractionSignIn {
		t.Fatalf("%+v %v", r, err)
	}
	stale := e.web(e.owner)
	stale.AuthTime = e.clock.Now().Add(-10 * time.Minute)
	if r, err := e.authorize(&stale, core.LevelTop, c, k); code(err) != problem.StepUpRequired {
		t.Fatalf("%+v %v", r, err)
	}
	// A token is not a web session.
	tokenCaller := e.web(e.owner)
	tokenCaller.WebSession, tokenCaller.Family = "", "fam_x"
	if r, _ := e.authorize(&tokenCaller, core.LevelTop, c, k); r.Interaction != core.InteractionSignIn {
		t.Fatalf("token caller: %+v", r)
	}
	fresh := e.web(e.owner)
	r, err := e.authorize(&fresh, core.LevelTop, c, k)
	if err != nil {
		t.Fatal(err)
	}
	code := codeOf(t, r)
	// Wrong verifier, no DPoP, another key than the one the code is bound to.
	wrongV, _ := tokenstest.PKCE()
	if _, err := e.redeem(k, code, wrongV); oauthCode(err) != "invalid_grant" {
		t.Fatalf("wrong verifier: %v", err)
	}
	tok, err := e.redeem(nil, code, v)
	if oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("top without DPoP: %v", err)
	}
	if _, err := e.redeem(tokenstest.NewEd25519(), code, v); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("another key: %v", err)
	}
	if tok, err = e.redeem(k, code, v); err != nil {
		t.Fatal(err)
	}
	if tok.RefreshToken != "" || tok.ExpiresIn > 15*60 || tok.TokenType != "DPoP" {
		t.Fatalf("top token %+v", tok)
	}
	p := e.mustVerify(tok.AccessToken, k)
	if p.Level != core.LevelTop || p.Kind != "user" || p.AuthTime.IsZero() || p.Constraints.TTL > 15*time.Minute {
		t.Fatalf("principal %+v", p)
	}
	e.clock.Advance(15*time.Minute + time.Second)
	if _, err := e.verify(tok.AccessToken, k, "/v1"); code2(err) != problem.Unauthenticated {
		t.Fatalf("top after 15 min: %v", err)
	}
}

func code2(err error) problem.Code { return code(err) }

// OAuth 2.1 §4.1.3: a code is single-use; redeeming it again revokes what the first redemption issued.
func TestAuthorizationCodeReuseRevokes(t *testing.T) {
	e := setup(t)
	v, c := tokenstest.PKCE()
	p := e.web(e.owner)
	k := tokenstest.NewEd25519()
	r, _ := e.authorize(&p, core.LevelStandard, c, k)
	code := codeOf(t, r)
	tok, err := e.redeem(k, code, v)
	if err != nil || tok.RefreshToken == "" {
		t.Fatalf("%+v %v", tok, err)
	}
	e.mustVerify(tok.AccessToken, k)
	if _, err := e.redeem(k, code, v); oauthCode(err) != "invalid_grant" {
		t.Fatalf("second redemption: %v", err)
	}
	if _, err := e.verify(tok.AccessToken, k, "/v1"); code2(err) != problem.Unauthenticated {
		t.Fatalf("first redemption's token after reuse: %v", err)
	}
	// Expired codes, unknown clients, foreign redirect URIs, plain PKCE.
	r, _ = e.authorize(&p, core.LevelStandard, c, k)
	late := codeOf(t, r)
	e.clock.Advance(61 * time.Second)
	if _, err := e.redeem(k, late, v); oauthCode(err) != "invalid_grant" {
		t.Fatalf("late: %v", err)
	}
	bad := core.AuthorizeRequest{ResponseType: "code", ClientID: "kelso-cli", RedirectURI: "https://evil.example/cb",
		CodeChallenge: c, CodeChallengeMethod: "S256", Resource: issuer + "/v1"}
	if _, err := e.svc.Authorize(e.ctx, e.wsp, &p, bad); oauthCode(err) != "invalid_request" {
		t.Fatalf("foreign redirect must not redirect: %v", err)
	}
	bad.RedirectURI, bad.CodeChallengeMethod, bad.DPoPJKT = loopback, "plain", k.JKT()
	if r, err := e.svc.Authorize(e.ctx, e.wsp, &p, bad); err != nil || !strings.Contains(r.RedirectURI, "error=invalid_request") {
		t.Fatalf("plain PKCE: %+v %v", r, err)
	}
	bad.CodeChallengeMethod, bad.Resource = "S256", "https://elsewhere.example/v1"
	if r, _ := e.svc.Authorize(e.ctx, e.wsp, &p, bad); !strings.Contains(r.RedirectURI, "error=invalid_target") {
		t.Fatalf("resource: %+v", r)
	}
	bad.Resource, bad.Level = issuer+"/v1", core.LevelReviewer
	if r, _ := e.svc.Authorize(e.ctx, e.wsp, &p, bad); !strings.Contains(r.RedirectURI, "error=invalid_request") {
		t.Fatalf("reviewer level is refused: %+v", r)
	}
	bad.ClientID = "unknown"
	if _, err := e.svc.Authorize(e.ctx, e.wsp, &p, bad); oauthCode(err) != "invalid_client" {
		t.Fatalf("unknown client: %v", err)
	}
}

// Acceptance: refresh reuse revokes the family (and its subtree).
func TestRefreshRotationAndReuse(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	child := e.mustExchange(dev.AccessToken, a, ak, exch{})
	refresh := func(rt string, k *tokenstest.Key) (core.TokenResult, error) {
		r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: rt, ClientID: "kelso-cli"}))
		if err == nil {
			e.keep(r)
		}
		return r, err
	}
	r1, err := refresh(dev.RefreshToken, dk)
	if err != nil || r1.RefreshToken == dev.RefreshToken {
		t.Fatalf("rotation: %v", err)
	}
	e.mustVerify(r1.AccessToken, dk)
	// Another key can't refresh a DPoP-bound family.
	if _, err := refresh(r1.RefreshToken, tokenstest.NewEd25519()); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("other key: %v", err)
	}
	// A guessed secret for a real id is refused without consequences.
	id := r1.RefreshToken[:strings.LastIndexByte(r1.RefreshToken, '_')]
	if _, err := refresh(id+"_"+tokens.NewSecret(), dk); oauthCode(err) != "invalid_grant" {
		t.Fatalf("guess: %v", err)
	}
	r2, err := refresh(r1.RefreshToken, dk)
	if err != nil {
		t.Fatalf("after a failed guess the token still works: %v", err)
	}
	// Reuse of the first token: the family and its subtree are revoked.
	if _, err := refresh(dev.RefreshToken, dk); oauthCode(err) != "invalid_grant" {
		t.Fatalf("reuse: %v", err)
	}
	for _, c := range []struct {
		tok string
		k   *tokenstest.Key
	}{{r2.AccessToken, dk}, {child.AccessToken, ak}} {
		if _, err := e.verify(c.tok, c.k, "/v1"); code2(err) != problem.Unauthenticated {
			t.Fatalf("after reuse: %v", err)
		}
	}
	if _, err := refresh(r2.RefreshToken, dk); oauthCode(err) != "invalid_grant" {
		t.Fatalf("the newest refresh token after reuse: %v", err)
	}
	events := map[string]bool{}
	for _, a := range e.audit.Entries() {
		events[a.Event] = true
	}
	if !events["token.refresh_reused"] || !events["token.family_revoked"] {
		t.Fatalf("events %v", events)
	}
	e.noLeaks()
}

// Concurrent refreshes with one token, without the grace: exactly one wins; the losers count as reuse and the
// family is revoked. (With the grace, TestRefreshGraceConcurrent.)
func TestConcurrentRefresh(t *testing.T) {
	e := setup(t, func(c *tokens.Config) { c.RefreshGrace = -1 })
	dev, dk, _ := e.device("ops:read")
	var wg sync.WaitGroup
	res := make([]error, 6)
	toks := make([]core.TokenResult, 6)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			toks[i], res[i] = e.svc.Token(e.ctx, e.wsp, e.tokenReq(dk, core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: dev.RefreshToken, ClientID: "kelso-cli"}))
		}()
	}
	wg.Wait()
	wins := 0
	for i, err := range res {
		if err == nil {
			wins++
			if _, verr := e.verify(toks[i].AccessToken, dk, "/v1"); verr == nil {
				t.Fatal("the family survived a concurrent reuse")
			}
		} else if oauthCode(err) != "invalid_grant" {
			t.Fatalf("unexpected: %v", err)
		}
	}
	if wins > 1 {
		t.Fatalf("%d refreshes won", wins)
	}
}

// RFC 9449: binding, scheme, htm, htu, ath, iat window and replay.
func TestDPoPAtTheResourceServer(t *testing.T) {
	e := setup(t)
	dev, dk, _ := e.device("ops:read")
	tok := dev.AccessToken
	url := issuer + "/v1/catalog"
	try := func(scheme, proof string) error {
		_, err := e.svc.VerifyAccess(e.ctx, core.AccessRequest{Token: tok, Scheme: scheme, DPoP: proof, Method: "GET", URL: url, Resource: "/v1"})
		return err
	}
	good := e.proof(dk, "GET", url, tokenstest.ProofOpts{AccessToken: tok})
	if err := try("DPoP", good); err != nil {
		t.Fatal(err)
	}
	cases := map[string]error{
		"replayed":     try("DPoP", good),
		"bearer":       try("Bearer", ""),
		"no proof":     try("DPoP", ""),
		"other key":    try("DPoP", e.proof(tokenstest.NewEd25519(), "GET", url, tokenstest.ProofOpts{AccessToken: tok})),
		"htm":          try("DPoP", e.proof(dk, "POST", url, tokenstest.ProofOpts{AccessToken: tok})),
		"htu":          try("DPoP", e.proof(dk, "GET", issuer+"/v1/other", tokenstest.ProofOpts{AccessToken: tok})),
		"no ath":       try("DPoP", e.proof(dk, "GET", url, tokenstest.ProofOpts{})),
		"wrong ath":    try("DPoP", e.proof(dk, "GET", url, tokenstest.ProofOpts{AccessToken: tok + "x"})),
		"old iat":      try("DPoP", e.proof(dk, "GET", url, tokenstest.ProofOpts{AccessToken: tok, IAT: e.clock.Now().Add(-2 * time.Minute)})),
		"future iat":   try("DPoP", e.proof(dk, "GET", url, tokenstest.ProofOpts{AccessToken: tok, IAT: e.clock.Now().Add(time.Minute)})),
		"typ":          try("DPoP", e.proof(dk, "GET", url, tokenstest.ProofOpts{AccessToken: tok, Typ: "JWT"})),
		"garbage":      try("DPoP", "a.b.c"),
		"access as dp": try("DPoP", tok),
	}
	for name, err := range cases {
		if code(err) != problem.InvalidDPoP {
			t.Errorf("%s: %v", name, err)
		}
	}
	// htu normalisation: default port and host case don't matter; the query doesn't count.
	p := e.proof(dk, "GET", "https://KELSO.test:443/v1/catalog", tokenstest.ProofOpts{AccessToken: tok})
	if _, err := e.svc.VerifyAccess(e.ctx, core.AccessRequest{Token: tok, Scheme: "DPoP", DPoP: p, Method: "GET", URL: url + "?page=2", Resource: "/v1"}); err != nil {
		t.Fatalf("normalised htu: %v", err)
	}
	// Audience: a /v1 token is refused at /mcp; a tampered token is refused.
	if _, err := e.verify(tok, dk, "/mcp"); code(err) != problem.Unauthenticated {
		t.Fatalf("audience: %v", err)
	}
	// Change one signature character in the middle (the last ones may only carry padding bits).
	i := len(tok) - 20
	flip := map[bool]string{true: "B", false: "A"}[tok[i] == 'A']
	if _, err := e.verify(tok[:i]+flip+tok[i+1:], dk, "/v1"); code(err) != problem.Unauthenticated {
		t.Fatalf("tampered: %v", err)
	}
}

// 05 DPoP: server nonces are on by default; a proof without a current nonce gets use_dpop_nonce with a fresh one.
func TestDPoPNonces(t *testing.T) {
	e := setup(t, func(c *tokens.Config) { c.DisableDPoPNonces = false })
	k := tokenstest.NewEd25519()
	durl := issuer + "/oauth2/device_authorization"
	req := core.DeviceAuthorizationRequest{ClientID: "kelso-cli", Method: "POST", URL: durl, DPoP: e.proof(k, "POST", durl, tokenstest.ProofOpts{})}
	_, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, req)
	var oe *core.OAuthError
	if !errors.As(err, &oe) || oe.Code != "use_dpop_nonce" || oe.Status != 400 || oe.DPoPNonce == "" {
		t.Fatalf("%v", err)
	}
	req.DPoP = e.proof(k, "POST", durl, tokenstest.ProofOpts{Nonce: oe.DPoPNonce})
	g, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, req)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.approve(e.owner, g.UserCode); err != nil {
		t.Fatal(err)
	}
	nonce, err := e.svc.DPoPNonce(e.ctx, e.wsp)
	if err != nil || nonce != oe.DPoPNonce {
		t.Fatalf("nonce is stable within its epoch: %v", err)
	}
	tr := core.TokenRequest{GrantType: tokens.GrantDeviceCode, ClientID: "kelso-cli", DeviceCode: g.DeviceCode, Method: "POST", URL: issuer + "/oauth2/token"}
	tr.DPoP = e.proof(k, "POST", tr.URL, tokenstest.ProofOpts{Nonce: nonce})
	r, err := e.svc.Token(e.ctx, e.wsp, tr)
	if err != nil || r.DPoPNonce == "" {
		t.Fatalf("%+v %v", r, err)
	}
	// At the resource: the previous epoch's nonce still works, older ones don't.
	url := issuer + "/v1/x"
	verify := func(n string) error {
		_, err := e.svc.VerifyAccess(e.ctx, core.AccessRequest{Token: r.AccessToken, Scheme: "DPoP", Method: "GET", URL: url, Resource: "/v1",
			DPoP: e.proof(k, "GET", url, tokenstest.ProofOpts{AccessToken: r.AccessToken, Nonce: n})})
		return err
	}
	if err := verify(""); err == nil || !strings.Contains(err.Error(), "use_dpop_nonce") {
		t.Fatalf("no nonce: %v", err)
	}
	if err := verify(nonce); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(5 * time.Minute)
	if err := verify(nonce); err != nil {
		t.Fatalf("previous epoch: %v", err)
	}
	e.clock.Advance(5 * time.Minute)
	if err := verify(nonce); err == nil {
		t.Fatal("stale nonce accepted")
	}
	if err := verify("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); err == nil {
		t.Fatal("forged nonce accepted")
	}
}

// 11 Rotation, 06 Gateway keys: a staged token key is published before use; after activation old tokens still verify
// while the retiring key is published, and new tokens carry the new kid.
func TestTokenKeyRotation(t *testing.T) {
	e := setup(t)
	dev, dk, _ := e.device("ops:read")
	jwks := func() []map[string]string {
		raw, err := e.svc.JWKS(e.ctx, e.wsp)
		if err != nil {
			t.Fatal(err)
		}
		var set struct{ Keys []map[string]string }
		if err := json.Unmarshal(raw, &set); err != nil {
			t.Fatal(err)
		}
		return set.Keys
	}
	if ks := jwks(); len(ks) != 1 || ks[0]["alg"] != "EdDSA" || ks[0]["kty"] != "OKP" || ks[0]["kid"] == "" {
		t.Fatalf("jwks %v", ks)
	}
	staged, err := e.keys.Stage(e.ctx, e.wsp, keywrap.PurposeTokenSign)
	if err != nil {
		t.Fatal(err)
	}
	if ks := jwks(); len(ks) != 2 {
		t.Fatalf("staged key not published: %v", ks)
	}
	if _, err := e.keys.Activate(e.ctx, e.wsp, keywrap.PurposeTokenSign); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(2 * time.Second) // past the verifier cache's refresh guard
	e.mustVerify(dev.AccessToken, dk)
	r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(dk, core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: dev.RefreshToken, ClientID: "kelso-cli"}))
	if err != nil {
		t.Fatal(err)
	}
	hdr, _ := jsonPart(r.AccessToken, 0)
	if hdr["kid"] != staged.ID {
		t.Fatalf("new token kid %v, want %s", hdr["kid"], staged.ID)
	}
	e.mustVerify(r.AccessToken, dk)
	// After the overlap the old key is gone and its tokens with it (they expired long before anyway).
	e.clock.Advance(15 * 24 * time.Hour)
	if _, err := e.keys.ExpireRetired(e.ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	if ks := jwks(); len(ks) != 1 || ks[0]["kid"] != staged.ID {
		t.Fatalf("after overlap %v", ks)
	}
}

func jsonPart(tok string, i int) (map[string]any, error) {
	parts := strings.Split(tok, ".")
	b, err := b64dec(parts[i])
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

// RFC 9068 claims and the nested act chain of 05.
func TestAccessTokenClaims(t *testing.T) {
	e := setup(t)
	dev, _, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	r := e.mustExchange(dev.AccessToken, a, ak, exch{session: "new"})
	hdr, _ := jsonPart(r.AccessToken, 0)
	c, _ := jsonPart(r.AccessToken, 1)
	if hdr["typ"] != "at+jwt" || hdr["alg"] != "EdDSA" {
		t.Fatalf("header %v", hdr)
	}
	act, _ := c["act"].(map[string]any)
	inner, _ := act["act"].(map[string]any)
	k, _ := c["kelso"].(map[string]any)
	cnf, _ := c["cnf"].(map[string]any)
	if c["iss"] != issuer || c["aud"] != issuer+"/v1" || c["sub"] != string(a.ID) || act["sub"] != string(dp.ID) ||
		inner["sub"] != string(e.owner) || inner["act"] != nil || k["wsp"] != string(e.wsp) || k["lvl"] != "standard" ||
		k["wsid"] != string(r.Session) || cnf["jkt"] != ak.JKT() || c["jti"] == "" || c["client_id"] != "kelso-cli" {
		t.Fatalf("claims %v", c)
	}
}

func TestMetadata(t *testing.T) {
	e := setup(t)
	m, _ := e.svc.Metadata(e.ctx, e.wsp)
	if m["issuer"] != issuer || m["token_endpoint"] != issuer+"/oauth2/token" || m["jwks_uri"] != issuer+"/oauth2/jwks" {
		t.Fatalf("%v", m)
	}
	for _, r := range []string{"v1", "mcp"} {
		pr, err := e.svc.ProtectedResourceMetadata(e.ctx, e.wsp, r)
		if err != nil || pr["resource"] != issuer+"/"+r {
			t.Fatalf("%s: %v %v", r, pr, err)
		}
		want := tokens.AllScopes
		if r == "mcp" {
			want = []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeCatalogRead, core.ScopeApprovalsWait,
				core.ScopeContentRelease, core.ScopeHTTPRaw, core.ScopeGraphQLRaw}
		}
		if got, _ := pr["scopes_supported"].([]string); !slices.Equal(got, want) {
			t.Fatalf("%s scopes_supported: %v", r, got)
		}
	}
	if _, err := e.svc.ProtectedResourceMetadata(e.ctx, e.wsp, "admin"); code(err) != problem.NotFound {
		t.Fatalf("%v", err)
	}
	if _, err := tokens.New(tokens.Config{Issuer: "http://kelso.example"}, tokens.Deps{Store: e.st, Keys: e.keys}); err == nil {
		t.Fatal("http issuer accepted")
	}
}

// The filter finds a token as this service signs it, with and without knowing the issuer: it knows only the compact form, so
// one that the signing library wrote differently would reach an agent (10 Sensitive text).
func TestSignedTokenIsFoundByTheFilter(t *testing.T) {
	e := setup(t)
	dev, _, _ := e.device("ops:read")
	text := "Bearer " + dev.AccessToken + ", and more"
	for _, iss := range []string{issuer, ""} {
		if got := detectors.KelsoTokens(text, iss); len(got) != 1 || text[got[0].Start:got[0].End] != dev.AccessToken {
			t.Errorf("issuer %q: %d finds, want the whole token", iss, len(got))
		}
	}
}

// RFC 7009: a refresh or access token revokes its family; unknown tokens succeed silently.
func TestRevokeEndpoint(t *testing.T) {
	e := setup(t)
	dev, dk, _ := e.device("ops:read")
	for _, junk := range []string{"", "nope", "kelso_rt_x", dev.AccessToken + "x"} {
		if err := e.svc.Revoke(e.ctx, e.wsp, junk, ""); err != nil {
			t.Fatalf("junk %q: %v", junk, err)
		}
	}
	e.mustVerify(dev.AccessToken, dk)
	if err := e.svc.Revoke(e.ctx, e.wsp, dev.RefreshToken, "refresh_token"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(dev.AccessToken, dk, "/v1"); code(err) != problem.Unauthenticated {
		t.Fatalf("after revoke: %v", err)
	}
	dev2, dk2, _ := e.device("ops:read")
	if err := e.svc.Revoke(e.ctx, e.wsp, dev2.AccessToken, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(dev2.AccessToken, dk2, "/v1"); code(err) != problem.Unauthenticated {
		t.Fatalf("after access-token revoke: %v", err)
	}
}

// Child scopes ⊆ parent; revoked parent; the caller sees only its own lineage.
func TestTokenAdminVisibility(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	child := e.mustExchange(dev.AccessToken, a, ak, exch{})
	cp := e.mustVerify(child.AccessToken, ak)
	dev2, _, dp2 := e.device("ops:read")
	_ = dev2

	fams, _, err := e.svc.ListFamilies(e.ctx, e.web(e.owner), core.TokenPage{})
	if err != nil || len(fams) != 3 {
		t.Fatalf("user sees %d families: %v", len(fams), err)
	}
	fams, _, err = e.svc.ListFamilies(e.ctx, dp, core.TokenPage{})
	if err != nil || len(fams) != 2 {
		t.Fatalf("device sees %d families: %v", len(fams), err)
	}
	if fams, _, _ := e.svc.ListFamilies(e.ctx, dp, core.TokenPage{Limit: 1}); len(fams) != 1 {
		t.Fatal("limit")
	}
	if _, _, err := e.svc.ListFamilies(e.ctx, dp, core.TokenPage{Limit: 1000}); code(err) != problem.InvalidInput {
		t.Fatalf("limit cap: %v", err)
	}
	created := slices.IndexFunc(e.audit.Entries(), func(en core.AuditEntry) bool {
		return en.Event == "agent.created" && en.Fields["agent"] == string(a.ID)
	})
	if f := e.audit.Entries()[created].Fields; f["owner"] != string(e.owner) || f["by"] != string(dp.ID) {
		t.Errorf("agent.created names the owner %v and %v as who made it", f["owner"], f["by"])
	}
	// The second device can't see or revoke the first device's families, nor delete its agents.
	if err := e.svc.RevokeFamilyAs(e.ctx, dp2, dp.Family); code(err) != problem.NotFound {
		t.Fatalf("cross-lineage revoke: %v", err)
	}
	if err := e.svc.DeleteAgent(e.ctx, dp2, a.ID); code(err) != problem.NotFound {
		t.Fatalf("cross-lineage delete: %v", err)
	}
	if ag, _, _ := e.svc.ListAgents(e.ctx, dp2, core.TokenPage{}); len(ag) != 0 {
		t.Fatalf("agents of another device: %v", ag)
	}
	if ag, _, _ := e.svc.ListAgents(e.ctx, e.web(e.owner), core.TokenPage{}); len(ag) != 1 {
		t.Fatalf("owner's agents: %v", ag)
	}
	if _, err := e.svc.CreateAgent(e.ctx, dp, "a", tokenstest.NewES256().JKT()); code(err) != problem.Conflict {
		t.Fatalf("duplicate name: %v", err)
	}
	// A removed agent frees its name: `kelso agent token` that failed after registering removes the agent again, and a
	// retry under the same name registers a new one; two active agents still can't share it.
	gone, err := e.svc.CreateAgent(e.ctx, dp, "retry", tokenstest.NewES256().JKT())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteAgent(e.ctx, dp, gone.ID); err != nil {
		t.Fatal(err)
	}
	again, err := e.svc.CreateAgent(e.ctx, dp, "retry", tokenstest.NewES256().JKT())
	if err != nil || again.ID == gone.ID {
		t.Fatalf("the name of a removed agent: %+v %v", again, err)
	}
	if _, err := e.svc.CreateAgent(e.ctx, dp, "retry", tokenstest.NewES256().JKT()); code(err) != problem.Conflict {
		t.Fatalf("duplicate name after reuse: %v", err)
	}
	if err := e.svc.DeleteAgent(e.ctx, dp, again.ID); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct{ name, jkt string }{{"", "x"}, {"ok", "short"}, {"bad name", tokenstest.NewES256().JKT()}} {
		if _, err := e.svc.CreateAgent(e.ctx, dp, bad.name, bad.jkt); code(err) != problem.InvalidInput {
			t.Fatalf("%v: %v", bad, err)
		} else if bad.name != "ok" && !strings.Contains(err.Error(), "letters, digits, dots, hyphens or underscores, for example my-agent") {
			t.Fatalf("%v: the refusal doesn't say the rule: %v", bad, err)
		}
	}
	// The agent revokes nothing above itself; the device revokes the agent's family.
	if err := e.svc.RevokeFamilyAs(e.ctx, cp, dp.Family); code(err) != problem.NotFound {
		t.Fatalf("agent revokes its parent: %v", err)
	}
	if err := e.svc.RevokeFamilyAs(e.ctx, dp, cp.Family); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(child.AccessToken, ak, "/v1"); code(err) != problem.Unauthenticated {
		t.Fatalf("child after revoke: %v", err)
	}
	e.mustVerify(dev.AccessToken, dk)
	// A revoked principal's view: unauthenticated.
	if _, _, err := e.svc.ListFamilies(e.ctx, cp, core.TokenPage{}); code(err) != problem.Unauthenticated {
		t.Fatalf("revoked caller: %v", err)
	}
	// Sessions of another lineage are invisible.
	s, err := e.svc.CreateSession(e.ctx, dp, core.SessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.GetSession(e.ctx, dp2, s.ID); code(err) != problem.NotFound {
		t.Fatalf("cross-lineage session: %v", err)
	}
	if err := e.svc.CloseSession(e.ctx, dp2, s.ID); code(err) != problem.NotFound {
		t.Fatalf("cross-lineage close: %v", err)
	}
	if _, err := e.svc.CreateSession(e.ctx, dp, core.SessionRequest{TTL: 8 * 24 * time.Hour}); code(err) != problem.InvalidInput {
		t.Fatalf("ttl over 7 days: %v", err)
	}
}

// 08 rule 3: at execution the family must still be valid and the request still inside its constraints.
func TestCheckLineage(t *testing.T) {
	e := setup(t)
	dev, _, dp := e.device("ops:read ops:write")
	a, ak := e.agent(dp, "a")
	work := e.connection("work")
	child := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: `{"connections":["work"],"ops":["github.issue.*"]}`, session: "new"})
	cp := e.mustVerify(child.AccessToken, ak)
	d := core.Descriptor{Connection: core.ConnectionRef{ID: core.ConnectionID(work), Label: "work"}, Op: &core.OpRef{ID: "github.issue.create", Version: 1}}
	p, err := e.svc.CheckLineage(e.ctx, e.wsp, cp.Family, d)
	if err != nil || p.ID != cp.ID || p.Session != cp.Session {
		t.Fatalf("%+v %v", p, err)
	}
	d.Op.ID = "github.repo.delete"
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, cp.Family, d); code(err) != problem.PolicyDenied || layer(err) != kelso.LayerAuthorization {
		t.Fatalf("op outside: %v (%s)", err, layer(err))
	}
	d.Op.ID, d.Connection.ID = "github.issue.create", "con_x" // the same label, another connection
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, cp.Family, d); code(err) != problem.PolicyDenied || layer(err) != kelso.LayerAuthorization {
		t.Fatalf("connection outside: %v (%s)", err, layer(err))
	}
	d.Connection.ID = core.ConnectionID(work)
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, dp.Family, "gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, cp.Family, d); code(err) != problem.Unauthenticated {
		t.Fatalf("revoked ancestor: %v", err)
	}
}

// Tokens of one workspace don't authenticate in another (keys and rows are per workspace).
func TestTokenUnsupportedGrants(t *testing.T) {
	e := setup(t)
	for _, g := range []string{"", "password", "implicit", tokens.GrantClientCredentials, "urn:ietf:params:oauth:grant-type:jwt-bearer"} {
		if _, err := e.svc.Token(e.ctx, e.wsp, core.TokenRequest{GrantType: g}); oauthCode(err) != "unsupported_grant_type" {
			t.Fatalf("%q: %v", g, err)
		}
	}
	if _, err := e.svc.Token(e.ctx, e.wsp, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientAssertion: "x"}); oauthCode(err) != "invalid_client" {
		t.Fatalf("client assertion: %v", err)
	}
}

// TestConsent (05 Authorization server): /oauth2/authorize never issues a code by itself; the consent page shows the
// request (client, scopes, resource, level, the device it is bound to) and allows it with a fresh passkey step-up,
// or denies it.
func TestConsent(t *testing.T) {
	e := setup(t)
	v, c := tokenstest.PKCE()
	p := e.web(e.owner)
	k := tokenstest.NewEd25519()
	req := core.AuthorizeRequest{ResponseType: "code", ClientID: "kelso-cli", RedirectURI: loopback, CodeChallenge: c,
		CodeChallengeMethod: "S256", State: "st-1", Resource: issuer + "/v1", Level: core.LevelTop,
		Scope: "ops:read admin:audit", DPoPJKT: k.JKT()}
	// A loopback request must be bound to a key, and the key must be one of the user's signed-in devices: a link
	// someone else made with their own key is refused, on the page and when allowed anyway.
	unbound := req
	unbound.DPoPJKT = ""
	if r, err := e.svc.Authorize(e.ctx, e.wsp, &p, unbound); err != nil || !strings.Contains(r.RedirectURI, "error=invalid_request") {
		t.Fatalf("a loopback request without dpop_jkt: %+v %v", r, err)
	}
	if got, err := e.svc.DescribeAuthorization(e.ctx, p, req); err != nil || got.Error != "access_denied" || got.Scopes != nil {
		t.Fatalf("describe a request bound to a foreign key: %+v %v", got, err)
	}
	r, err := e.svc.DecideAuthorization(e.ctx, p, req, core.AuthorizationDecision{Allow: true, PasskeyAt: e.clock.Now()})
	if u, _ := url.Parse(r.RedirectURI); err != nil || u.Query().Get("error") != "access_denied" || u.Query().Get("code") != "" {
		t.Fatalf("allow a request bound to a foreign key: %+v %v", r, err)
	}
	other := e.addUser("bob")
	e.signedIn(other, k) // another user's device is not this user's
	if got, _ := e.svc.DescribeAuthorization(e.ctx, p, req); got.Error != "access_denied" {
		t.Fatalf("another user's device: %+v", got)
	}
	e.signedIn(e.owner, k)
	if r, err := e.svc.Authorize(e.ctx, e.wsp, &p, req); err != nil || r.Interaction != core.InteractionConsent || r.RedirectURI != "" {
		t.Fatalf("a signed-in navigation: %+v %v", r, err)
	}
	got, err := e.svc.DescribeAuthorization(e.ctx, p, req)
	if err != nil || got.ClientName != "kelso CLI" || got.Resource != issuer+"/v1" || got.Level != core.LevelTop ||
		strings.Join(got.Scopes, " ") != "admin:audit ops:read" || got.Error != "" || got.RedirectURI != loopback ||
		got.Device != "laptop" {
		t.Fatalf("describe: %+v %v", got, err)
	}
	std := req
	std.Level = ""
	if got, err := e.svc.DescribeAuthorization(e.ctx, p, std); err != nil || strings.Join(got.Scopes, " ") != "ops:read" || got.Level != core.LevelStandard {
		t.Fatalf("standard drops the session-only scopes: %+v %v", got, err)
	}
	plain := req
	plain.CodeChallengeMethod = "plain"
	if got, err := e.svc.DescribeAuthorization(e.ctx, p, plain); err != nil || got.Error != "invalid_request" || got.Scopes != nil {
		t.Fatalf("describe a refused request: %+v %v", got, err)
	}
	foreign := req
	foreign.RedirectURI = "https://evil.example/cb"
	if _, err := e.svc.DescribeAuthorization(e.ctx, p, foreign); code(err) != problem.InvalidInput {
		t.Fatalf("describe a foreign redirect: %v", err)
	}
	tok := p
	tok.WebSession, tok.Family = "", "fam_x"
	if _, err := e.svc.DescribeAuthorization(e.ctx, tok, req); code(err) != problem.InsufficientScope {
		t.Fatalf("a token caller: %v", err)
	}
	if _, err := e.svc.DecideAuthorization(e.ctx, p, req, core.AuthorizationDecision{Allow: true}); code(err) != problem.StepUpRequired {
		t.Fatalf("allow without a step-up: %v", err)
	}
	r, err = e.svc.DecideAuthorization(e.ctx, p, req, core.AuthorizationDecision{})
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(r.RedirectURI); u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "st-1" || u.Query().Get("code") != "" {
		t.Fatalf("deny: %s", r.RedirectURI)
	}
	r, err = e.svc.DecideAuthorization(e.ctx, p, req, core.AuthorizationDecision{Allow: true, PasskeyAt: e.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	top, err := e.redeem(k, codeOf(t, r), v)
	if err != nil || top.Scope != "admin:audit ops:read" || top.RefreshToken != "" {
		t.Fatalf("redeem: %+v %v", top, err)
	}
}

// The copy-the-code redirect (`kelso login --admin --remote`): the code comes back to the gateway's own page, not to
// a loopback listener, and keeps every guarantee of the loopback flow: dpop_jkt is required, the code is redeemed
// only with the device's key and its PKCE verifier, and the token is top level.
func TestCopyTheCodeRedirect(t *testing.T) {
	e := setup(t)
	v, c := tokenstest.PKCE()
	p := e.web(e.owner)
	k := tokenstest.NewEd25519()
	dev := e.mustVerify(e.login(ids.UserID(p.Root()), k, "ops:read events:read").AccessToken, k)
	page := issuer + tokens.CopyCodePath
	req := core.AuthorizeRequest{ResponseType: "code", ClientID: "kelso-cli", RedirectURI: page, CodeChallenge: c,
		CodeChallengeMethod: "S256", State: "st-1", Resource: issuer + "/v1", Level: core.LevelTop, Scope: "ops:read admin:policy"}
	if r, err := e.svc.Authorize(e.ctx, e.wsp, &p, req); err != nil || !strings.Contains(r.RedirectURI, "error=invalid_request") ||
		!strings.HasPrefix(r.RedirectURI, page+"?") {
		t.Fatalf("without dpop_jkt: %+v %v", r, err)
	}
	other := req
	other.RedirectURI, other.DPoPJKT = issuer+"/cli/other", k.JKT()
	if _, err := e.svc.Authorize(e.ctx, e.wsp, &p, other); oauthCode(err) != "invalid_request" {
		t.Fatalf("another page of the gateway must not be a redirect: %v", err)
	}
	req.DPoPJKT = k.JKT()
	if r, err := e.svc.Authorize(e.ctx, e.wsp, &p, req); err != nil || r.Interaction != core.InteractionConsent {
		t.Fatalf("consent: %+v %v", r, err)
	}
	// Without a ticket from the device, or with a stale, foreign or forged one, the consent refuses.
	if c, err := e.svc.DescribeAuthorization(e.ctx, p, req); err != nil || c.Error != "access_denied" {
		t.Fatalf("without a ticket: %+v %v", c, err)
	}
	if _, err := e.svc.StartRemoteSignIn(e.ctx, p, c, "192.0.2.7"); err == nil {
		t.Fatal("a web session started a remote sign-in")
	}
	tk, err := e.svc.StartRemoteSignIn(e.ctx, dev, c, "192.0.2.7")
	if err != nil || tk.Check != tokens.RemoteCheck(c) || len(tk.Check) != 7 {
		t.Fatalf("ticket: %+v %v", tk, err)
	}
	_, c2 := tokenstest.PKCE()
	other2, _ := e.svc.StartRemoteSignIn(e.ctx, dev, c2, "192.0.2.7")
	k2 := tokenstest.NewEd25519()
	dev2 := e.mustVerify(e.login(ids.UserID(p.Root()), k2, "ops:read events:read").AccessToken, k2)
	fromOther, _ := e.svc.StartRemoteSignIn(e.ctx, dev2, c, "192.0.2.8")
	// The MAC's first character changes for certain: a fixed ending could be the one the ticket already has.
	payload, mac, _ := strings.Cut(tk.Ticket, ".")
	first := "A"
	if mac[0] == 'A' {
		first = "B"
	}
	forged := payload + "." + first + mac[1:]
	for name, bad := range map[string]string{"another challenge": other2.Ticket, "another device": fromOther.Ticket,
		"forged": forged, "garbage": "x"} {
		r := req
		r.Ticket = bad
		if c, err := e.svc.DescribeAuthorization(e.ctx, p, r); err != nil || c.Error != "access_denied" {
			t.Fatalf("%s: %+v %v", name, c, err)
		}
	}
	req.Ticket = tk.Ticket
	cons, err := e.svc.DescribeAuthorization(e.ctx, p, req)
	if err != nil || cons.Error != "" || cons.Remote == nil || cons.Remote.AskedFrom != "192.0.2.7" || cons.Remote.Check != tk.Check ||
		cons.Remote.DeviceSignedInAt.IsZero() {
		t.Fatalf("consent: %+v %v", cons, err)
	}
	r, err := e.svc.DecideAuthorization(e.ctx, p, req, core.AuthorizationDecision{Allow: true, PasskeyAt: p.AuthTime})
	if err != nil || !strings.HasPrefix(r.RedirectURI, page+"?") {
		t.Fatalf("decide: %+v %v", r, err)
	}
	code := codeOf(t, r)
	redeem := func(k *tokenstest.Key, redirect string) (core.TokenResult, error) {
		return e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantAuthorizationCode,
			ClientID: "kelso-cli", Code: code, CodeVerifier: v, RedirectURI: redirect}))
	}
	if _, err := redeem(tokenstest.NewEd25519(), page); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("another key redeemed the code: %v", err)
	}
	if _, err := redeem(k, loopback); oauthCode(err) != "invalid_grant" {
		t.Fatalf("redeemed with another redirect: %v", err)
	}
	r, err = e.svc.DecideAuthorization(e.ctx, p, req, core.AuthorizationDecision{Allow: true, PasskeyAt: p.AuthTime})
	if err != nil {
		t.Fatal(err)
	}
	code = codeOf(t, r)
	tok, err := redeem(k, page)
	if err != nil || tok.RefreshToken != "" {
		t.Fatalf("redeem: %+v %v", tok, err)
	}
	e.mustVerify(tok.AccessToken, k)
	// A ticket names the MAC key version that made it: a MAC key rotation leaves it good for the overlap, and revoking
	// the previous version ends it, while a ticket made after the rotation still holds (ADR-0053).
	if _, err := e.keys.RotateMAC(e.ctx, e.wsp, keywrap.PurposeMAC, keys.RotateSigningOptions{}); err != nil {
		t.Fatal(err)
	}
	if c, err := e.svc.DescribeAuthorization(e.ctx, p, req); err != nil || c.Error != "" || c.Remote == nil {
		t.Fatalf("a ticket after a MAC key rotation: %+v %v", c, err)
	}
	tk3, err := e.svc.StartRemoteSignIn(e.ctx, dev, c, "192.0.2.7")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.keys.RotateMAC(e.ctx, e.wsp, keywrap.PurposeMAC, keys.RotateSigningOptions{RevokePrevious: true}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ticket string
		holds  bool
	}{{tk.Ticket, false}, {tk3.Ticket, false}} {
		r := req
		r.Ticket = tc.ticket
		if c, err := e.svc.DescribeAuthorization(e.ctx, p, r); err != nil || (c.Error == "") != tc.holds {
			t.Fatalf("after revoking the previous MAC keys: %+v %v", c, err)
		}
	}
	tk4, err := e.svc.StartRemoteSignIn(e.ctx, dev, c, "192.0.2.7")
	if err != nil {
		t.Fatal(err)
	}
	req.Ticket = tk4.Ticket
	if c, err := e.svc.DescribeAuthorization(e.ctx, p, req); err != nil || c.Error != "" {
		t.Fatalf("a ticket under the new MAC key: %+v %v", c, err)
	}
	// The ticket is good for 10 minutes.
	e.clock.Advance(tokens.RemoteTicketTTL + time.Second)
	if c, err := e.svc.DescribeAuthorization(e.ctx, p, req); err != nil || c.Error != "access_denied" {
		t.Fatalf("stale ticket: %+v %v", c, err)
	}
}

// OAuth Security BCP (RFC 9700 §4.14.2): the refresh token just rotated, presented again within the grace window by
// the same client with the family's DPoP key (a retry after a lost response), gets the same token pair back and
// the family lives on. Presented with another key, by another client, after the window, or once the successor was
// used, it is reuse: the family is revoked, as without the grace.
func TestRefreshGrace(t *testing.T) {
	refresh := func(e *env, rt, client string, k *tokenstest.Key) (core.TokenResult, error) {
		return e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: rt, ClientID: client}))
	}
	t.Run("retry", func(t *testing.T) {
		e := setup(t)
		dev, dk, _ := e.device("ops:read")
		r1, err := refresh(e, dev.RefreshToken, "kelso-cli", dk)
		if err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(tokens.DefaultRefreshGrace - time.Second)
		again, err := refresh(e, dev.RefreshToken, "kelso-cli", dk)
		if err != nil || again.AccessToken != r1.AccessToken || again.RefreshToken != r1.RefreshToken {
			t.Fatalf("retry: %v", err)
		}
		e.mustVerify(r1.AccessToken, dk)
		if _, err := refresh(e, r1.RefreshToken, "kelso-cli", dk); err != nil {
			t.Fatalf("the successor after a retry: %v", err)
		}
		found := false
		for _, a := range e.audit.Entries() {
			found = found || a.Event == "token.refresh_retried"
		}
		if !found {
			t.Fatal("no token.refresh_retried entry")
		}
	})
	// With only the old refresh token the client would be taken for a thief once the user is enabled.
	t.Run("user disabled", func(t *testing.T) {
		e := setup(t)
		u, dk := e.addUser("ann", "member"), tokenstest.NewES256()
		dev := e.login(u, dk, "ops:read")
		r1, err := refresh(e, dev.RefreshToken, "kelso-cli", dk)
		if err != nil {
			t.Fatal(err)
		}
		status := func(to string) {
			if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
				_, err := q.TeamSetUserStatus(e.ctx, to, e.clock.Now(), string(e.wsp), string(u))
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		status("disabled")
		again, err := refresh(e, dev.RefreshToken, "kelso-cli", dk)
		if err != nil || again.RefreshToken != r1.RefreshToken {
			t.Fatalf("retry: %v", err)
		}
		if _, err := e.verify(again.AccessToken, dk, "/v1"); code2(err) != problem.UserDisabled {
			t.Fatalf("the token of the answer: %v", err)
		}
		status("active")
		if _, err := refresh(e, again.RefreshToken, "kelso-cli", dk); err != nil {
			t.Fatalf("the successor, once enabled: %v", err)
		}
	})
	for _, c := range []struct {
		name string
		try  func(e *env, rt string, next core.TokenResult, dk *tokenstest.Key) error
	}{
		{"another key", func(e *env, rt string, _ core.TokenResult, _ *tokenstest.Key) error {
			_, err := refresh(e, rt, "kelso-cli", tokenstest.NewEd25519())
			return err
		}},
		{"another client", func(e *env, rt string, _ core.TokenResult, dk *tokenstest.Key) error {
			_, err := refresh(e, rt, "some-other-client", dk)
			return err
		}},
		{"after the window", func(e *env, rt string, _ core.TokenResult, dk *tokenstest.Key) error {
			e.clock.Advance(tokens.DefaultRefreshGrace + time.Second)
			_, err := refresh(e, rt, "kelso-cli", dk)
			return err
		}},
		// Within the window, but the client already redeemed the successor: it has the answer, so a retry of the
		// old token is reuse.
		{"after the successor was used", func(e *env, rt string, next core.TokenResult, dk *tokenstest.Key) error {
			if _, err := refresh(e, next.RefreshToken, "kelso-cli", dk); err != nil {
				return fmt.Errorf("the successor: %w", err) // not invalid_grant: fails the case
			}
			_, err := refresh(e, rt, "kelso-cli", dk)
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t)
			dev, dk, _ := e.device("ops:read")
			r1, err := refresh(e, dev.RefreshToken, "kelso-cli", dk)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.try(e, dev.RefreshToken, r1, dk); oauthCode(err) != "invalid_grant" {
				t.Fatalf("reuse: %v", err)
			}
			if _, err := e.verify(r1.AccessToken, dk, "/v1"); code2(err) != problem.Unauthenticated {
				t.Fatalf("the family survived: %v", err)
			}
		})
	}
}

// Concurrent refreshes with one token and one key, as a client retrying a request it lost: one rotates, the others
// get the same pair, and the family lives on.
func TestRefreshGraceConcurrent(t *testing.T) {
	e := setup(t)
	dev, dk, _ := e.device("ops:read")
	var wg sync.WaitGroup
	res := make([]error, 6)
	toks := make([]core.TokenResult, 6)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			toks[i], res[i] = e.svc.Token(e.ctx, e.wsp, e.tokenReq(dk, core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: dev.RefreshToken, ClientID: "kelso-cli"}))
		}()
	}
	wg.Wait()
	for i, err := range res {
		if err != nil || toks[i].RefreshToken != toks[0].RefreshToken || toks[i].AccessToken != toks[0].AccessToken {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	e.mustVerify(toks[0].AccessToken, dk)
}

// layer is the place err names as the one that decided.
func layer(err error) kelso.Layer {
	if ke, ok := errors.AsType[*kelso.Error](err); ok && ke.DecidedBy() != nil {
		return ke.DecidedBy().Layer
	}
	return ""
}
