package tokens_test

import (
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// topRequest is the CLI's top-level authorization request, bound to k, asking for an admin session of ttl.
func topRequest(challenge string, k *tokenstest.Key, ttl time.Duration) core.AuthorizeRequest {
	return core.AuthorizeRequest{ResponseType: "code", ClientID: "kelso-cli", RedirectURI: loopback, CodeChallenge: challenge,
		CodeChallengeMethod: "S256", State: "st-1", Resource: issuer + "/v1", Level: core.LevelTop, DPoPJKT: k.JKT(), TTL: ttl}
}

// 05 Access levels: the admin session's length is chosen at the consent, within the operator's cap. A session
// longer than an access token is refreshable with the code's key until it ends; the access tokens stay 15 minutes;
// the audit records the length chosen.
func TestTopSessionTTL(t *testing.T) {
	e := setup(t, func(c *tokens.Config) { c.TopMaxTTL = 8 * time.Hour })
	k := tokenstest.NewEd25519()
	p := e.web(e.owner)
	e.signedIn(ids.UserID(p.Root()), k)

	// The consent offers the default and the cap, and preselects what the CLI asked for.
	v, c := tokenstest.PKCE()
	req := topRequest(c, k, time.Hour)
	d, err := e.svc.DescribeAuthorization(e.ctx, p, req)
	if err != nil || d.Error != "" || d.TopSession == nil || d.TopSession.Default != 15*time.Minute ||
		d.TopSession.Max != 8*time.Hour || d.TopSession.Requested != time.Hour {
		t.Fatalf("describe: %+v %v", d.TopSession, err)
	}
	// The user chose 8 h on the page: the decision carries it.
	req.TTL = 8 * time.Hour
	r, err := e.svc.DecideAuthorization(e.ctx, p, req, core.AuthorizationDecision{Allow: true, PasskeyAt: p.AuthTime})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.redeem(k, codeOf(t, r), v)
	if err != nil {
		t.Fatal(err)
	}
	if tok.RefreshToken == "" || tok.ExpiresIn > 15*60 {
		t.Fatalf("an 8 h session: %+v", tok)
	}
	if pr := e.mustVerify(tok.AccessToken, k); pr.Level != core.LevelTop {
		t.Fatalf("principal %+v", pr)
	}
	refresh := func(rt string, key *tokenstest.Key) (core.TokenResult, error) {
		return e.svc.Token(e.ctx, e.wsp, e.tokenReq(key, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli", RefreshToken: rt}))
	}
	// Another key can't refresh it.
	if _, err := refresh(tok.RefreshToken, tokenstest.NewEd25519()); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("refresh with another key: %v", err)
	}
	e.pass(7*time.Hour + 50*time.Minute)
	next, err := refresh(tok.RefreshToken, k)
	if err != nil {
		t.Fatal(err)
	}
	e.keep(next)
	e.keyOf[next.AccessToken] = k
	// The access token is still a top one, and ends with the session (10 minutes left), not 15 minutes later.
	if pr := e.mustVerify(next.AccessToken, k); pr.Level != core.LevelTop || next.ExpiresIn > 10*60 {
		t.Fatalf("refreshed: %+v %+v", next, pr)
	}
	e.pass(10*time.Minute + time.Second)
	if _, err := refresh(next.RefreshToken, k); oauthCode(err) != "invalid_grant" {
		t.Fatalf("refresh after the session: %v", err)
	}
	var allowed, created bool
	for _, a := range e.audit.Entries() {
		switch {
		case a.Event == "authorization.allowed" && a.Fields["level"] == "top":
			allowed = a.Fields["session_ttl_s"] == int64(8*3600)
		case a.Event == "token.family_created" && a.Fields["level"] == "top":
			end, err := time.Parse(time.RFC3339, a.Fields["not_after"].(string))
			created = err == nil && (time.Until(end)-8*time.Hour).Abs() < time.Minute // by the database's clock
		}
	}
	if !allowed || !created {
		t.Fatalf("audit: session_ttl_s %v, not_after %v", allowed, created)
	}
	e.noLeaks()
}

// The default session is the access token's 15 minutes, not refreshable, and audited as such.
func TestTopSessionDefault(t *testing.T) {
	e := setup(t)
	tok := e.topToken(tokenstest.NewEd25519())
	if tok.RefreshToken != "" || tok.ExpiresIn > 15*60 {
		t.Fatalf("default top session: %+v", tok)
	}
	for _, a := range e.audit.Entries() {
		if a.Event == "authorization.allowed" && a.Fields["session_ttl_s"] != int64(15*60) {
			t.Fatalf("audit %v", a.Fields)
		}
	}
}

// kelso_ttl goes with the top level only, from a minute to the operator's cap (default 8 h, at most 24 h); a
// refused request is sent back to the CLI with invalid_request.
func TestTopSessionTTLRefused(t *testing.T) {
	e := setup(t, func(c *tokens.Config) { c.TopMaxTTL = time.Hour })
	k := tokenstest.NewEd25519()
	p := e.web(e.owner)
	e.signedIn(ids.UserID(p.Root()), k)
	_, c := tokenstest.PKCE()
	for name, req := range map[string]core.AuthorizeRequest{
		"above the cap":  topRequest(c, k, 2*time.Hour),
		"under a minute": topRequest(c, k, 30*time.Second),
		"negative":       topRequest(c, k, -1),
		"standard level": func() core.AuthorizeRequest { r := topRequest(c, k, time.Hour); r.Level = core.LevelStandard; return r }(),
	} {
		d, err := e.svc.DescribeAuthorization(e.ctx, p, req)
		if err != nil || d.Error != "invalid_request" || d.TopSession != nil {
			t.Errorf("%s: describe %+v %v", name, d, err)
		}
		r, err := e.svc.DecideAuthorization(e.ctx, p, req, core.AuthorizationDecision{Allow: true, PasskeyAt: p.AuthTime})
		if err != nil || !strings.Contains(r.RedirectURI, "error=invalid_request") {
			t.Errorf("%s: decide %+v %v", name, r, err)
		}
	}
	// The operator's cap is from the access token's lifetime to 24 h.
	for _, bad := range []time.Duration{time.Minute, 25 * time.Hour} {
		if _, err := tokens.New(tokens.Config{Issuer: issuer, TopMaxTTL: bad}, tokens.Deps{Store: e.st, Keys: e.keys}); err == nil {
			t.Errorf("cap %s accepted", bad)
		}
	}
}
