package apps_test

import (
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// userStatus sets a membership's status as team.Service.Update does.
func (e *env) userStatus(user ids.UserID, status string) {
	e.t.Helper()
	e.q(func(q *store.Queries) error {
		_, err := q.TeamSetUserStatus(e.ctx, status, e.clock.Now(), string(e.wsp), string(user))
		return err
	})
}

// waits fails the test unless a token request was refused with user_disabled, as something that can pass.
func waits(t *testing.T, err error) {
	t.Helper()
	var oe *core.OAuthError
	if !errors.As(err, &oe) || oe.Code != "unauthorized_client" || oe.Status != 400 ||
		oe.Problem != "user_disabled" || oe.CanPass == nil || !*oe.CanPass {
		t.Fatalf("got %+v, want unauthorized_client with user_disabled that can pass", err)
	}
}

// over fails the test unless a token request was refused as access that has ended, with no cause of its own.
func over(t *testing.T, err error) {
	t.Helper()
	var oe *core.OAuthError
	if !errors.As(err, &oe) || oe.Code != "invalid_grant" || oe.Problem != "" || oe.CanPass != nil {
		t.Fatalf("got %+v, want a bare invalid_grant", err)
	}
}

// A client drops its refresh token on invalid_grant. A disabled user's access isn't over: enabling them brings back the
// same tokens, the app's and those of an agent it minted, so the answer says to wait.
func TestDisabledUserCanPass(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
	c := e.register(&reg)
	tok := c.connect(e.owner, "ops:read agents:mint", nil)
	p := e.mustVerify(tok.AccessToken)
	agent, _, err := c.mintAgent(p, tok.AccessToken, "", "")
	if err != nil {
		t.Fatal(err)
	}

	e.userStatus(e.owner, "disabled")
	for name, at := range map[string]string{"app": tok.AccessToken, "agent": agent.AccessToken} {
		if _, err := e.verify(at); code(err) != problem.UserDisabled {
			t.Fatalf("%s's request: %v", name, err)
		}
	}
	for range 2 { // the refused token stays unused: a second try is no reuse
		_, err = c.refresh(tok.RefreshToken)
		waits(t, err)
	}

	// Whoever holds the tokens without proving who they are learns nothing of the user.
	r := c.tokenReq(core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: tok.RefreshToken,
		ClientID: c.app.ClientID}, true)
	r.ClientAssertion, r.ClientAssertionType = "", ""
	if _, err := e.svc.Token(e.ctx, e.wsp, r); oauthCode(err) != "invalid_client" {
		t.Fatalf("refresh without client authentication: %v", err)
	}
	thief := *c
	thief.dpop = tokenstest.NewES256()
	if _, err := thief.refresh(tok.RefreshToken); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("refresh with another key: %v", err)
	}
	e.keyOf[tok.AccessToken] = thief.dpop
	if _, err := e.verify(tok.AccessToken); code(err) != problem.InvalidDPoP {
		t.Fatalf("request with another key: %v", err)
	}
	e.keyOf[tok.AccessToken] = c.dpop

	e.userStatus(e.owner, "active")
	e.mustVerify(tok.AccessToken)
	e.mustVerify(agent.AccessToken)
	if tok, err = c.refresh(tok.RefreshToken); err != nil {
		t.Fatalf("refresh once enabled: %v", err)
	}
	e.mustVerify(tok.AccessToken)
}

// A client that lost the answer of a refresh repeats it. When the user is disabled in between it still gets that answer:
// without its refresh token it could only repeat the old one once the user is enabled, which would end the access as reuse.
func TestDisabledUserRefreshRetryGetsItsAnswer(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	lost, err := c.refresh(tok.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	e.userStatus(e.owner, "disabled")
	got, err := c.refresh(tok.RefreshToken)
	if err != nil || got.RefreshToken != lost.RefreshToken || got.AccessToken != lost.AccessToken {
		t.Fatalf("retry: %v, want the lost answer", err)
	}
	if _, err := e.verify(got.AccessToken); code(err) != problem.UserDisabled {
		t.Fatalf("request while disabled: %v", err)
	}
	_, err = c.refresh(got.RefreshToken)
	waits(t, err)
	e.clock.Advance(tokens.DefaultRefreshGrace + time.Second)
	e.userStatus(e.owner, "active")
	if _, err := c.refresh(got.RefreshToken); err != nil {
		t.Fatalf("refresh once enabled: %v", err)
	}
}

// Enabling the user doesn't bring back what the app may no longer have, so that is the answer.
func TestLoweredCeilingComesBeforeDisabled(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
	c := e.register(&reg)
	tok := c.connect(e.owner, "ops:read agents:mint", nil)
	if _, err := e.reg.Change(e.ctx, e.web(e.owner), c.app.App, core.AppPatch{Scopes: []string{core.ScopeOpsRead}}, "", nil); err != nil {
		t.Fatal(err)
	}
	e.userStatus(e.owner, "disabled")
	_, err := c.refresh(tok.RefreshToken)
	over(t, err)
}

// What ends the access for good is invalid_grant, also for a user who is disabled at the same time.
func TestEndedAccessIsNotDisabled(t *testing.T) {
	for name, end := range map[string]func(*env, *client, ids.UserID) error{
		"removed": func(e *env, _ *client, u ids.UserID) error {
			e.q(func(q *store.Queries) error {
				if _, err := q.MemberLeave(e.ctx, e.clock.Now(), string(e.wsp), string(u)); err != nil {
					return err
				}
				_, err := q.MemberRevokeFamilies(e.ctx, e.clock.Now(), "member_left", string(e.wsp), string(u))
				return err
			})
			return nil
		},
		"consent withdrawn": func(e *env, c *client, u ids.UserID) error {
			return e.reg.Revoke(e.ctx, e.web(u), c.app.App)
		},
		"app stopped": func(e *env, c *client, _ ids.UserID) error {
			return e.reg.Disable(e.ctx, e.web(e.owner), c.app.App)
		},
	} {
		for _, disabled := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				e := setup(t)
				c := e.register(nil)
				u := e.addUser("ann")
				tok := c.connect(u, "ops:read", nil)
				if err := end(e, c, u); err != nil {
					t.Fatal(err)
				}
				if disabled && name != "removed" {
					e.userStatus(u, "disabled")
				}
				if _, err := e.verify(tok.AccessToken); code(err) != problem.Unauthenticated {
					t.Fatalf("request: %v", err)
				}
				_, err := c.refresh(tok.RefreshToken)
				if name == "app stopped" { // its client no longer authenticates, so it learns nothing more
					if oauthCode(err) != "invalid_client" {
						t.Fatalf("refresh: %v", err)
					}
					return
				}
				over(t, err)
			})
		}
	}
}
