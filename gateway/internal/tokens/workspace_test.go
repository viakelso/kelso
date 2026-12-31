package tokens_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// locators is the identity side's table of refresh tokens; fail makes the next write fail.
type locators struct {
	mu   sync.Mutex
	rows map[string]ids.WorkspaceID
	fail bool
	kept []string // the calls of KeepLocator
}

func (l *locators) AddLocator(_ context.Context, kind store.LocatorKind, id string, wsp ids.WorkspaceID, exp *time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		l.fail = false
		return errors.New("the identity side is away")
	}
	if kind != store.LocatorRefreshToken || exp != nil {
		return errors.New("the locator of a refresh token bound to a key has its kind and no expiry")
	}
	l.rows[id] = wsp
	return nil
}

func (l *locators) ExpireLocator(context.Context, store.LocatorKind, string, ids.WorkspaceID, time.Time) error {
	return nil
}

func (l *locators) KeepLocator(_ context.Context, _ store.LocatorKind, id string, _ ids.WorkspaceID) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		l.fail = false
		return errors.New("the identity side is away")
	}
	l.kept = append(l.kept, id)
	return nil
}

func (l *locators) DropLocator(_ context.Context, _ store.LocatorKind, id string, _ ids.WorkspaceID) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.rows, id)
	return nil
}

func (l *locators) Locate(_ context.Context, _ store.LocatorKind, id string) (ids.WorkspaceID, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if w, ok := l.rows[id]; ok {
		return w, nil
	}
	return "", store.ErrNoLocator
}

// setupTwo is a service whose home is e.wsp, and a second workspace with a signed-in device of its owner.
func setupTwo(t *testing.T, mod ...func(*tokens.Config)) (e *env, loc *locators, other storetest.Workspace, k *tokenstest.Key, tok core.TokenResult) {
	t.Helper()
	loc = &locators{rows: map[string]ids.WorkspaceID{}}
	e = setupDeps(t, func(d *tokens.Deps) { d.Locators = loc }, mod...)
	other = storetest.NewWorkspace(t, e.db, e.st, "bob", e.keys.Provision)
	home := e.wsp
	k, e.wsp = tokenstest.NewES256(), other.ID
	tok = e.login(other.Owner, k, "ops:read catalog:read")
	e.wsp = home
	return e, loc, other, k, tok
}

func (e *env) refreshAs(k *tokenstest.Key, tok string) (core.TokenResult, error) {
	r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli",
		RefreshToken: tok}))
	if err == nil {
		e.keep(r)
		e.keyOf[r.AccessToken] = k
	}
	return r, err
}

// The token endpoint serves the workspace a refresh token or a subject token belongs to, and everything minted from it
// stays there. A reuse is still noticed there.
func TestTokenRequestsOfAnotherWorkspace(t *testing.T) {
	e, _, other, k, tok := setupTwo(t)
	first := tok.RefreshToken
	tok, err := e.refreshAs(k, first)
	if err != nil {
		t.Fatal(err)
	}
	p := e.mustVerify(tok.AccessToken, k)
	if p.Workspace != other.ID || p.Root() != core.PrincipalID(other.Owner) {
		t.Fatalf("refreshed into %s as %s", p.Workspace, p.Root())
	}
	a, ak := e.agent(p, "helper")
	ex := e.mustExchange(tok.AccessToken, a, ak, exch{scope: "ops:read"})
	if q := e.mustVerify(ex.AccessToken, ak); q.Workspace != other.ID || q.ID != core.PrincipalID(a.ID) {
		t.Fatalf("exchanged into %s as %s", q.Workspace, q.ID)
	}
	if ex, err = e.refreshAs(ak, ex.RefreshToken); err != nil {
		t.Fatalf("the agent's refresh: %v", err)
	}
	e.clock.Advance(tokens.DefaultRefreshGrace + time.Second)
	if _, err := e.refreshAs(k, first); oauthCode(err) != "invalid_grant" {
		t.Fatalf("reuse: %v", err)
	}
	for _, c := range []struct {
		tok string
		k   *tokenstest.Key
	}{{tok.AccessToken, k}, {ex.AccessToken, ak}} {
		if _, err := e.verify(c.tok, c.k, "/v1"); code(err) != problem.Unauthenticated {
			t.Errorf("after the reuse: %v", err)
		}
	}
}

// A disabled user of another workspace is told so, and it costs them nothing: the same refresh token and the same actor
// assertion work once they are enabled again, and the refusals leave no locator.
func TestDisabledUserOfAnotherWorkspace(t *testing.T) {
	e, loc, other, k, tok := setupTwo(t)
	a, ak := e.agent(e.mustVerify(tok.AccessToken, k), "helper")
	status := func(s string) {
		t.Helper()
		if err := e.st.WithWorkspace(e.ctx, other.ID, func(q *store.Queries) error {
			n, err := q.TeamSetUserStatus(e.ctx, s, e.clock.Now(), string(other.ID), string(other.Owner))
			if err == nil && n != 1 {
				err = errors.New("no such user")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	assertion := ak.ActorToken(string(a.ID), issuer+"/oauth2/token", e.clock.Now(), 30*time.Second)
	exchange := func() (core.TokenResult, error) {
		r := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: tok.AccessToken,
			SubjectTokenType: tokens.TokenTypeAccess, ActorToken: assertion, ActorTokenType: tokens.TokenTypeJWT,
			Resource: issuer + "/v1", Scope: "ops:read"})
		r.DPoP = e.proof(k, r.Method, r.URL, tokenstest.ProofOpts{AccessToken: tok.AccessToken})
		return e.svc.Token(e.ctx, e.wsp, r)
	}
	before := len(loc.rows)
	status(core.UserDisabled)
	_, refreshed := e.refreshAs(k, tok.RefreshToken)
	_, exchanged := exchange()
	for what, err := range map[string]error{"refresh": refreshed, "exchange": exchanged} {
		var oe *core.OAuthError
		if !errors.As(err, &oe) || oe.Problem != problem.UserDisabled {
			t.Errorf("%s: %+v", what, err)
		}
	}
	// Enabling them wouldn't help a request with another fault, so that is what it is told.
	if _, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli",
		RefreshToken: tok.RefreshToken, Resource: issuer + "/mcp"})); oauthCode(err) != "invalid_target" {
		t.Errorf("refresh for another resource: %v", err)
	}
	if len(loc.rows) != before {
		t.Errorf("the refusals wrote %d locators", len(loc.rows)-before)
	}
	status(core.UserActive)
	ex, err := exchange()
	if err != nil {
		t.Fatalf("the same assertion, enabled again: %v", err)
	}
	if q := e.mustVerify(ex.AccessToken, ak); q.Workspace != other.ID || q.ID != core.PrincipalID(a.ID) {
		t.Fatalf("exchanged into %s as %s", q.Workspace, q.ID)
	}
	if _, err := e.refreshAs(k, tok.RefreshToken); err != nil {
		t.Fatalf("the same refresh token, enabled again: %v", err)
	}
	if _, err := exchange(); oauthCode(err) != "invalid_request" {
		t.Fatalf("the assertion a second time: %v", err)
	}
}

// A locator says where to look and nothing else: a wrong secret, a locator that names the wrong workspace, and a missing
// one get the answer of an unknown token.
func TestLocatorIsNoAuthority(t *testing.T) {
	e, loc, other, k, tok := setupTwo(t)
	id, _, err := tokens.ParseSecret(tokens.KindRefresh, tok.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what, tok string) {
		t.Helper()
		if _, err := e.refreshAs(k, tok); oauthCode(err) != "invalid_grant" || oauthDesc(err) != "" {
			t.Errorf("%s: %v", what, err)
		}
	}
	refused("a wrong secret", tokens.FormatSecret(tokens.KindRefresh, id, tokens.NewSecret()))
	refused("an unknown token", tokens.FormatSecret(tokens.KindRefresh, ids.New(ids.PrefixRefreshToken), tokens.NewSecret()))
	loc.rows[id] = e.wsp
	refused("a locator that names home", tok.RefreshToken)
	delete(loc.rows, id)
	refused("no locator", tok.RefreshToken)
	loc.rows[id] = other.ID
	if _, err := e.refreshAs(k, tok.RefreshToken); err != nil {
		t.Fatalf("the refusals spent the token: %v", err)
	}
}

// Refresh tokens from before they had locators are home's.
func TestRefreshTokenWithoutLocatorIsHomes(t *testing.T) {
	e, loc, _, _, _ := setupTwo(t)
	k := tokenstest.NewES256()
	tok := e.login(e.owner, k, "ops:read")
	clear(loc.rows)
	if _, err := e.refreshAs(k, tok.RefreshToken); err != nil {
		t.Fatal(err)
	}
}

// When the locator can't be written, the rotation didn't happen: the client's retry with the same token succeeds. Were it
// written after the commit, the retry would be a reuse and end the family.
func TestRefreshSurvivesAFailedLocator(t *testing.T) {
	for name, grace := range map[string]time.Duration{"with the grace window": 0, "without": -1} {
		t.Run(name, func(t *testing.T) {
			e, loc, _, k, tok := setupTwo(t, func(c *tokens.Config) { c.RefreshGrace = grace })
			loc.fail = true
			if _, err := e.refreshAs(k, tok.RefreshToken); oauthCode(err) != "server_error" {
				t.Fatalf("%v", err)
			}
			if _, err := e.refreshAs(k, tok.RefreshToken); err != nil {
				t.Fatalf("the retry: %v", err)
			}
		})
	}
}

// Revocation ends the family in the token's own workspace, by either token.
func TestRevokeInAnotherWorkspace(t *testing.T) {
	for name, pick := range map[string]func(core.TokenResult) string{
		"refresh token": func(r core.TokenResult) string { return r.RefreshToken },
		"access token":  func(r core.TokenResult) string { return r.AccessToken },
	} {
		t.Run(name, func(t *testing.T) {
			e, _, _, k, tok := setupTwo(t)
			e.mustVerify(tok.AccessToken, k)
			if err := e.svc.Revoke(e.ctx, e.wsp, pick(tok), ""); err != nil {
				t.Fatal(err)
			}
			if _, err := e.verify(tok.AccessToken, k, "/v1"); code(err) != problem.Unauthenticated {
				t.Fatalf("still valid: %v", err)
			}
		})
	}
}

// A proof refused for its nonce says whose nonce it wants: the token's workspace's, which is the only one that then passes.
func TestNonceOfTheTokensWorkspace(t *testing.T) {
	var cfg *tokens.Config
	e, _, other, k, tok := setupTwo(t, func(c *tokens.Config) { cfg = c })
	cfg.DisableDPoPNonces = false // only now: the sign-in's proofs carry no nonce
	e.restart()
	url := issuer + "/v1/catalog"
	verify := func(nonce string) error {
		_, err := e.svc.VerifyAccess(e.ctx, core.AccessRequest{Token: tok.AccessToken, Scheme: "DPoP", Method: "GET", URL: url,
			Resource: "/v1", DPoP: e.proof(k, "GET", url, tokenstest.ProofOpts{AccessToken: tok.AccessToken, Nonce: nonce})})
		return err
	}
	nonce := func(w core.WorkspaceID) string {
		n, err := e.svc.DPoPNonce(e.ctx, w)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, n := range []string{"", nonce(e.wsp)} {
		err := verify(n)
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.InvalidDPoP || ke.Detail != "use_dpop_nonce" ||
			core.NonceWorkspace(err, e.wsp) != other.ID {
			t.Fatalf("nonce %q: %v", n, err)
		}
	}
	if err := verify(nonce(other.ID)); err != nil {
		t.Fatal(err)
	}
}
