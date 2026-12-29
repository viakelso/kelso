package authn_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// After a definitive answer (signin_required_at) a link without a refresh token passes the recheck only after a
// sign-in the gateway accepted later than the answer, both on the database's clock. The link's last_auth_at, which a
// confirmation moves too, doesn't count: neither a confirmation within the provider's skew before the answer nor
// one after it.
func TestUpstreamRecheckNeedsASignInAfterTheDefinitiveAnswer(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	bob, _ := u.member("bob")
	u.mustLink(bob, "bob")
	if _, err := u.up.Recheck(u.ctx, u.wsp, bob); err != nil {
		t.Fatalf("a fresh link: %v", err)
	}
	u.clock.Advance(10 * time.Minute)
	answer := u.clock.Now()
	recheck := func() error {
		u.clock.Advance(2 * upstream.DefaultRecheckInterval) // past any cached answer
		_, err := u.up.Recheck(u.ctx, u.wsp, bob)
		return err
	}
	for _, tc := range []struct {
		name     string
		lastAuth time.Time
	}{
		{"a confirmation before the answer, within the skew", answer.Add(-upstream.DefaultSkew / 2)},
		{"a confirmation after the answer", answer.Add(time.Second)},
	} {
		// The answer is recorded on the database's clock, as the recheck records it.
		u.admin(`UPDATE oidc_links SET last_auth_at = $3, signin_required_at = now() WHERE workspace_id = $1 AND user_id = $2`,
			string(u.wsp), string(bob), tc.lastAuth)
		if err := recheck(); kelso.CodeOf(err) != problem.UpstreamAuthFailed {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	// A sign-in the gateway accepts now, after the answer, gives the link back.
	if _, err := u.signIn("bob"); err != nil {
		t.Fatal(err)
	}
	if err := recheck(); err != nil {
		t.Fatalf("after a fresh sign-in: %v", err)
	}
}

// signed_in_at and signin_required_at are written on the database's clock, so the clocks of the gateway instances that
// record them don't decide which came first: an answer recorded by an instance whose clock runs ahead, then a sign-in
// accepted by one on time, gives the link and the new session back; the session from before the answer stays ended.
func TestUpstreamRecheckUsesTheDatabaseClock(t *testing.T) {
	u := newUpWorld(t, upOpts{offline: true})
	u.mustLink(u.owner, "alice")
	before, err := u.signIn("alice")
	if err != nil {
		t.Fatal(err)
	}
	// The instance that asks the provider runs ten minutes ahead; the provider answers invalid_grant.
	u.op.Inject(fakes.FaultInvalidGrant)
	u.clock.Advance(61 * time.Minute)
	onTime := u.clock.Now()
	u.clock.Advance(10 * time.Minute)
	_, err = u.up.Recheck(u.ctx, u.wsp, u.owner)
	code(t, err, problem.UpstreamAuthFailed)
	if len(u.events("upstream.reauth_required")) != 1 {
		t.Fatal("no definitive answer was recorded")
	}
	// The next sign-in is accepted by an instance on time, after the answer; the provider no longer gives a refresh
	// token, so the recheck decides by signed_in_at.
	u.clock.Set(onTime.Add(time.Second))
	off := false
	if _, err := u.up.Update(u.ctx, u.idp, upstream.ProviderInput{Issuer: u.op.Issuer, ClientID: upClientID,
		ClientAuth: upstream.ClientSecretBasic, OfflineAccess: &off}, upstream.ChangeOptions{By: u.owner, Host: true}); err != nil {
		t.Fatal(err)
	}
	again, err := u.signIn("alice")
	if err != nil {
		t.Fatal(err)
	}
	// The sign-in dropped the cached recheck, so this one reads the link again.
	if _, err := u.up.Recheck(u.ctx, u.wsp, u.owner); err != nil {
		t.Fatalf("a sign-in after the answer, on a slower clock: %v", err)
	}
	if _, err := u.auth(again.Cookie); err != nil {
		t.Fatalf("the new session: %v", err)
	}
	_, err = u.auth(before.Cookie)
	code(t, err, problem.Unauthenticated)
}
