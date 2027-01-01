package tokens_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// oneApp is a managing app whose client authentication is always good.
type oneApp struct {
	app   core.AppID
	check error // the live check's answer
}

func (a *oneApp) VerifyManaging(context.Context, string, string, string) (tokens.ManagingClient, error) {
	return tokens.ManagingClient{App: a.app, Kid: "m1", Issue: func(context.Context, string) (string, error) { return "hst_x", nil }}, nil
}

func (a *oneApp) MayManage(_ context.Context, app core.AppID, kid string, _ time.Time) error {
	if app != a.app || kid != "m1" {
		return errors.New("asked for another app or key")
	}
	return a.check
}

// A management token ends after five minutes without an allowance, is good for its own path of verification only, and what
// the live check says comes through.
func TestManagingTokenVerified(t *testing.T) {
	const path = issuer + "/v1/managing-app/keys"
	apps := &oneApp{app: core.AppID(ids.New(ids.PrefixApp))}
	e := setupDeps(t, func(d *tokens.Deps) { d.ManagingApps = apps })
	k := tokenstest.NewES256()
	res, err := e.svc.Token(e.ctx, e.wsp, core.TokenRequest{GrantType: "client_credentials", Scope: core.ScopeWorkspacesManage,
		DPoP: k.Proof(http.MethodPost, issuer+"/oauth2/token", tokenstest.ProofOpts{IAT: e.clock.Now()}), Method: http.MethodPost, URL: issuer + "/oauth2/token"})
	if err != nil {
		t.Fatal(err)
	}
	request := func(token string) core.AccessRequest {
		return core.AccessRequest{Token: token, Scheme: "DPoP", Method: http.MethodGet, URL: path, Resource: "/v1",
			DPoP: k.Proof(http.MethodGet, path, tokenstest.ProofOpts{AccessToken: token, IAT: e.clock.Now()})}
	}
	verify := func(token string) error {
		by, err := e.svc.VerifyManaging(e.ctx, e.wsp, request(token))
		// Named once it is proven, also when the live check refuses, and never by what a token only claims.
		if proven := err == nil || kelso.CodeOf(err) != problem.Unauthenticated; proven != (by.App == apps.app && by.Kid == "m1") || !proven && by.App != "" {
			t.Errorf("%+v with %v", by, err)
		}
		return err
	}
	if err := verify(res.AccessToken); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.VerifyAccess(e.ctx, request(res.AccessToken)); kelso.CodeOf(err) != problem.Unauthenticated {
		t.Errorf("as an access token: %v", err)
	}
	bearer := request(res.AccessToken)
	bearer.Scheme = "Bearer"
	if _, err := e.svc.VerifyManaging(e.ctx, e.wsp, bearer); kelso.CodeOf(err) != problem.Unauthenticated {
		t.Errorf("as a bearer token: %v", err)
	}
	forged := k.Sign(map[string]any{"typ": "kelso-app+jwt", "kid": "key_x"}, map[string]any{"iss": issuer, "sub": string(apps.app)})
	if err := verify(forged); kelso.CodeOf(err) != problem.Unauthenticated {
		t.Errorf("signed by another key: %v", err)
	}
	apps.check = kelso.New(problem.CheckUnavailable, "")
	if err := verify(res.AccessToken); kelso.CodeOf(err) != problem.CheckUnavailable {
		t.Errorf("without an answer to the live check: %v", err)
	}
	apps.check = nil
	e.clock.Advance(tokens.ManagingTTL - time.Second)
	if err := verify(res.AccessToken); err != nil {
		t.Errorf("a second before its end: %v", err)
	}
	e.clock.Advance(time.Second)
	if err := verify(res.AccessToken); kelso.CodeOf(err) != problem.Unauthenticated {
		t.Errorf("at its end: %v", err)
	}
	if _, err := setup(t).svc.Token(t.Context(), e.wsp, core.TokenRequest{GrantType: "client_credentials"}); oauthCode(err) != "unsupported_grant_type" {
		t.Errorf("without managing apps: %v", err)
	}
}
