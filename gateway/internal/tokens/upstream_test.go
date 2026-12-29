package tokens_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// scriptedRecheck is the upstream relying party's recheck, scripted (the relying party's own tests drive the real one
// against the fake provider).
type scriptedRecheck struct {
	core.UpstreamIdentity
	mu    sync.Mutex
	asked []core.UserID
	res   core.RecheckResult
	err   error
}

func (s *scriptedRecheck) Recheck(_ context.Context, _ core.WorkspaceID, u core.UserID) (core.RecheckResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, u)
	return s.res, s.err
}

// A refresh asks the upstream provider about the family's root user first (ADR-0026 §6): a provider that doesn't
// answer fails it with upstream_unavailable and spends nothing; a link that needs a fresh upstream sign-in ends it
// with invalid_grant. A token that doesn't match asks nobody.
func TestRefreshRechecksTheUpstreamLink(t *testing.T) {
	up := &scriptedRecheck{}
	e := setupDeps(t, func(d *tokens.Deps) { d.Upstream = up })
	dev, k, _ := e.device("ops:read")
	refresh := func(rt string) (core.TokenResult, error) {
		return e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken,
			RefreshToken: rt, ClientID: "kelso-cli"}))
	}
	r, err := refresh(dev.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if len(up.asked) != 1 || up.asked[0] != core.UserID(e.owner) {
		t.Fatalf("asked %v", up.asked)
	}
	// A wrong secret asks nobody.
	if _, err := refresh(r.RefreshToken + "x"); oauthCode(err) != "invalid_grant" || len(up.asked) != 1 {
		t.Fatalf("wrong secret: %v, asked %v", err, up.asked)
	}
	// Unavailable: 503 temporarily_unavailable (upstream_unavailable), and the token still refreshes later.
	up.err = kelso.New(problem.UpstreamUnavailable, "")
	_, err = refresh(r.RefreshToken)
	var oe *core.OAuthError
	if !errors.As(err, &oe) || oe.Code != "temporarily_unavailable" || oe.Description != string(problem.UpstreamUnavailable) ||
		oe.Status != 503 {
		t.Fatalf("unavailable: %v", err)
	}
	up.err = nil
	if r, err = refresh(r.RefreshToken); err != nil {
		t.Fatal(err)
	}
	// A fresh upstream sign-in needed (the reauth rule, or the provider's definitive answer): invalid_grant.
	up.err = kelso.New(problem.UpstreamAuthFailed, "")
	if _, err := refresh(r.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Fatalf("stale upstream sign-in: %v", err)
	}
}
