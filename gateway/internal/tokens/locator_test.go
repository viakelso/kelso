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
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// between runs then after each locator is written, before the grant runs again.
type between struct {
	*store.Identity
	then func(ctx context.Context)
}

func (b *between) AddLocator(ctx context.Context, kind store.LocatorKind, id string, wsp ids.WorkspaceID, exp *time.Time) error {
	err := b.Identity.AddLocator(ctx, kind, id, wsp, exp)
	if err == nil && b.then != nil {
		b.then(ctx)
	}
	return err
}

func setupBetween(t *testing.T, mod ...func(*tokens.Config)) (*env, *between, *tokenstest.Key, core.TokenResult) {
	t.Helper()
	b := &between{}
	e := setupDeps(t, func(d *tokens.Deps) {
		b.Identity = d.Locators.(*store.Identity)
		d.Locators = b
	}, mod...)
	k := tokenstest.NewES256()
	return e, b, k, e.login(e.owner, k, "ops:read")
}

// What ends a credential between the check of a refresh and the refresh itself still ends it: no token comes of it, and
// the locator that was written for one names nothing and goes with its expiry.
func TestRefreshChecksAgainAfterTheLocator(t *testing.T) {
	for name, c := range map[string]struct {
		end     func(e *env, tok core.TokenResult) error
		code    string
		problem problem.Code
	}{
		"family revoked": {func(e *env, tok core.TokenResult) error { return e.svc.Revoke(e.ctx, e.wsp, tok.AccessToken, "") },
			"invalid_grant", ""},
		"user disabled": {func(e *env, _ core.TokenResult) error {
			return e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
				_, err := q.TeamSetUserStatus(e.ctx, "disabled", e.clock.Now(), string(e.wsp), string(e.owner))
				return err
			})
		}, "unauthorized_client", problem.UserDisabled},
	} {
		t.Run(name, func(t *testing.T) {
			e, b, k, tok := setupBetween(t)
			b.then = func(context.Context) {
				if err := c.end(e, tok); err != nil {
					t.Error(err)
				}
			}
			r, err := e.refreshAs(k, tok.RefreshToken)
			var oe *core.OAuthError
			if !errors.As(err, &oe) || oe.Code != c.code || oe.Problem != c.problem || r.AccessToken != "" {
				t.Fatalf("%v %v", r, err)
			}
			at, err := b.Located(e.ctx, store.LocatorRefreshToken)
			if err != nil || len(at) != 2 { // the sign-in's and the one left over
				t.Fatalf("locators %v %v", at, err)
			}
			for _, id := range at {
				if _, err := e.refreshAs(k, tokens.FormatSecret(tokens.KindRefresh, id, tokens.NewSecret())); oauthCode(err) != "invalid_grant" {
					t.Fatalf("a made-up token with a locator: %v", err)
				}
			}
			if _, err := b.SweepLocators(e.ctx, e.clock.Now().Add(365*24*time.Hour)); err != nil {
				t.Fatal(err)
			}
			if at, err = b.Located(e.ctx, store.LocatorRefreshToken); err != nil || len(at) != 0 {
				t.Fatalf("after the sweep: %v %v", at, err)
			}
		})
	}
}

// Two refreshes with one token that both passed the check: one rotates it. The other gets the same answer within the
// grace window, and is a reuse without it, which ends the family.
func TestTwoRefreshesAtOnce(t *testing.T) {
	for name, grace := range map[string]time.Duration{"with the grace window": 0, "without": -1} {
		t.Run(name, func(t *testing.T) {
			e, b, k, tok := setupBetween(t, func(c *tokens.Config) { c.RefreshGrace = grace })
			var both sync.WaitGroup
			both.Add(2)
			b.then = func(context.Context) { both.Done(); both.Wait() }
			type answer struct {
				r   core.TokenResult
				err error
			}
			got := make(chan answer, 2)
			for range 2 {
				req := e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli", RefreshToken: tok.RefreshToken})
				go func() {
					r, err := e.svc.Token(e.ctx, e.wsp, req)
					got <- answer{r, err}
				}()
			}
			x, y := <-got, <-got
			if x.err != nil {
				x, y = y, x
			}
			if x.err != nil {
				t.Fatalf("both failed: %v, %v", x.err, y.err)
			}
			e.keep(x.r)
			_, live := e.verify(x.r.AccessToken, k, "/v1")
			if grace == 0 {
				if y.err != nil || y.r.RefreshToken != x.r.RefreshToken || live != nil {
					t.Fatalf("the other: %v, same token %v; the family: %v", y.err, y.r.RefreshToken == x.r.RefreshToken, live)
				}
				return
			}
			if oauthCode(y.err) != "invalid_grant" || code(live) != problem.Unauthenticated {
				t.Fatalf("the other: %v; the family: %v", y.err, live)
			}
		})
	}
}

// A refresh that fails after its locator was written rotated nothing: the client's retry succeeds.
func TestRefreshFailsAfterTheLocator(t *testing.T) {
	e, b, k, tok := setupBetween(t)
	ctx, cancel := context.WithCancel(e.ctx)
	b.then = func(context.Context) { cancel() }
	_, err := e.svc.Token(ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli",
		RefreshToken: tok.RefreshToken}))
	if err == nil || !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("the refresh went on: %v", err)
	}
	b.then = nil
	if _, err := e.refreshAs(k, tok.RefreshToken); err != nil {
		t.Fatalf("the retry: %v", err)
	}
}

// A request that is refused writes no locator, so a stranger can't fill the table.
func TestRefusedGrantWritesNoLocator(t *testing.T) {
	e, b, k, tok := setupBetween(t)
	id, _, err := tokens.ParseSecret(tokens.KindRefresh, tok.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	b.then = func(context.Context) { t.Error("a refused refresh wrote a locator") }
	if _, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli",
		RefreshToken: tok.RefreshToken, Resource: issuer + "/mcp"})); oauthCode(err) != "invalid_target" {
		t.Errorf("another resource: %v", err)
	}
	a, err := e.svc.CreateAgent(e.ctx, e.web(e.owner), "ci-bot", tokenstest.NewES256().JKT())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{TTL: time.Hour,
		Scopes: []string{"events:read"}}); code(err) != problem.InvalidInput {
		t.Errorf("an agent's sign-in without a scope for MCP: %v", err)
	}
	for name, c := range map[string]struct {
		k   *tokenstest.Key
		tok string
	}{
		"wrong secret":  {k, tokens.FormatSecret(tokens.KindRefresh, id, tokens.NewSecret())},
		"unknown token": {k, tokens.FormatSecret(tokens.KindRefresh, ids.New(ids.PrefixRefreshToken), tokens.NewSecret())},
		"another key":   {tokenstest.NewES256(), tok.RefreshToken},
	} {
		if _, err := e.refreshAs(c.k, c.tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A refresh that fails after its locator leaves the answer of the one that won in the grace window: a client that lost
// that answer still gets it.
func TestFailedRefreshKeepsTheWinnersAnswer(t *testing.T) {
	e, b, k, tok := setupBetween(t)
	ctx, cancel := context.WithCancel(e.ctx)
	var won core.TokenResult
	b.then = func(context.Context) {
		b.then = nil
		var err error
		if won, err = e.refreshAs(k, tok.RefreshToken); err != nil {
			t.Error(err)
		}
		cancel()
	}
	if _, err := e.svc.Token(ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli",
		RefreshToken: tok.RefreshToken})); err == nil {
		t.Fatal("the refresh went on")
	}
	if r, err := e.refreshAs(k, tok.RefreshToken); err != nil || r.RefreshToken != won.RefreshToken {
		t.Fatalf("the winner's answer is gone: %v", err)
	}
}

// Roles narrowed between the two runs narrow the token: the scopes the first run found aren't a request of the client.
func TestRolesNarrowedDuringARefresh(t *testing.T) {
	e, b, _, _ := setupBetween(t)
	user, k := e.addUser("carol", store.RoleAuditor, store.RoleMember), tokenstest.NewES256()
	tok := e.login(user, k, "ops:read audit:read")
	if tok.Scope != "ops:read audit:read" && tok.Scope != "audit:read ops:read" {
		t.Fatalf("scope %q", tok.Scope)
	}
	b.then = func(context.Context) {
		if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
			if _, err := q.DeleteUserRoleBindings(e.ctx, string(e.wsp), string(user)); err != nil {
				return err
			}
			r, err := q.GetRoleByName(e.ctx, string(e.wsp), store.RoleMember)
			if err != nil {
				return err
			}
			_, err = q.CreateRoleBinding(e.ctx, store.CreateRoleBindingParams{WorkspaceID: string(e.wsp),
				ID: ids.New(ids.PrefixRoleBinding), UserID: string(user), RoleID: r.ID, Scope: "workspace"})
			return err
		}); err != nil {
			t.Error(err)
		}
	}
	r, err := e.refreshAs(k, tok.RefreshToken)
	if err != nil || r.Scope != "ops:read" {
		t.Fatalf("scope %q, %v", r.Scope, err)
	}
}
