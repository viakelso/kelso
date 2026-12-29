package tokens_test

import (
	"log/slog"
	"testing"
	"time"

	ofakes "viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// upstreamRef is the relying party the token service asks, built once the environment's store exists.
type upstreamRef struct{ core.UpstreamIdentity }

// A CLI token family issued before the provider's definitive answer is refused at refresh until the user signs in
// again: a confirmation shortly before the answer (last_auth_at within the provider's skew of it) doesn't keep the
// recheck passing, and neither does one after it (the real relying party's recheck, on a link without a refresh
// token).
func TestRefreshAfterTheDefinitiveAnswerNeedsASignIn(t *testing.T) {
	ref := &upstreamRef{}
	e := setupDeps(t, func(d *tokens.Deps) { d.Upstream = ref })
	op := ofakes.StartOIDC(t, ofakes.OIDCOptions{})
	op.SetClock(e.clock.Now)
	up, err := upstream.New(upstream.Config{Workspace: e.wsp, Store: e.st, Keys: e.keys, Audit: e.audit,
		PublicOrigin: "https://gw.example", Confirmer: &fakes.Confirmer{}, RootCAs: op.CA.Pool, Clock: e.clock,
		Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	ref.UpstreamIdentity = up
	allow, secret := true, "s3cret-0f9e8d7c"
	p, err := up.Create(e.ctx, upstream.ProviderInput{Issuer: op.Issuer, ClientID: "kelso",
		ClientAuth: upstream.ClientSecretBasic, ClientSecret: &secret, AllowPrivateNetwork: &allow},
		upstream.ChangeOptions{By: e.owner, Host: true})
	if err != nil {
		t.Fatal(err)
	}
	in := func(fn func(q *store.Queries) error) {
		t.Helper()
		if err := e.st.WithWorkspace(e.ctx, e.wsp, fn); err != nil {
			t.Fatal(err)
		}
	}
	// The owner's link, accepted at a sign-in now; then the CLI's family.
	link := ids.New(ids.PrefixOIDCLink)
	now := e.clock.Now()
	in(func(q *store.Queries) error {
		_, err := q.UpstreamLinkInsert(e.ctx, store.UpstreamLinkInsertParams{WorkspaceID: string(e.wsp), ID: link,
			UserID: string(e.owner), IdpID: string(p.ID), Issuer: op.Issuer, Subject: "alice", LastAuthAt: &now, Now: now})
		return err
	})
	dev, k, _ := e.device("ops:read")
	refresh := func(rt string) (core.TokenResult, error) {
		e.clock.Advance(2 * upstream.DefaultRecheckInterval) // past the relying party's cached answer
		return e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken,
			RefreshToken: rt, ClientID: "kelso-cli"}))
	}
	r, err := refresh(dev.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	answer := e.clock.Now().Add(time.Minute)
	in(func(q *store.Queries) error {
		// A confirmation 30 s before the answer moves last_auth_at; then the answer.
		if _, err := q.ConfirmLinkAdvance(e.ctx, answer.Add(-30*time.Second), string(e.wsp), link); err != nil {
			return err
		}
		_, err := q.UpstreamLinkSignInRequired(e.ctx, store.UpstreamLinkSignInRequiredParams{Now: answer,
			WorkspaceID: string(e.wsp), ID: link})
		return err
	})
	if _, err := refresh(r.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Fatalf("a confirmation before the answer kept the family: %v", err)
	}
	// A confirmation after the answer is no sign-in either.
	in(func(q *store.Queries) error {
		_, err := q.ConfirmLinkAdvance(e.ctx, e.clock.Now(), string(e.wsp), link)
		return err
	})
	if _, err := refresh(r.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Fatalf("a confirmation after the answer kept the family: %v", err)
	}
}
