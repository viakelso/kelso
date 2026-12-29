package authn_test

import (
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/pkg/keywrap"
)

// TestUpstreamRewrapKeepsEverySealOpen: the re-wrap job (ADR-0053) moves every data key the relying party seals (the
// provider's client secret and events secret, a link's refresh token, a pending sign-in's PKCE verifier, a session's
// ID token) to the new data KEK version, and each still opens after the old version is retired.
func TestUpstreamRewrapKeepsEverySealOpen(t *testing.T) {
	u := newUpWorld(t, upOpts{offline: true})
	bob, _ := u.member("bob")
	u.mustLink(bob, "bob")
	si, err := u.signIn("bob")
	if err != nil {
		t.Fatal(err)
	}
	p, err := u.auth(si.Cookie)
	if err != nil {
		t.Fatal(err)
	}
	const eventsSecret = "an-events-secret-of-the-provider"
	pv, err := u.up.Provider(u.ctx, u.idp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.up.Update(u.ctx, u.idp, upstream.ProviderInput{Issuer: pv.Issuer, ClientID: pv.ClientID,
		ClientAuth: pv.ClientAuth, EventsSecret: ptr(eventsSecret)}, upstream.ChangeOptions{Host: true}); err != nil {
		t.Fatal(err)
	}
	pending := u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: "bob"})

	sources := []rewrap.Source{upstream.SecretKeys{}, upstream.EventSecretKeys{}, upstream.RefreshKeys{}, upstream.RequestKeys{}, upstream.SessionKeys{}}
	if _, err := rewrap.Start(u.ctx, u.store, u.keys, u.wsp, keywrap.PurposeData, u.clock.Now()); err != nil {
		t.Fatal(err)
	}
	left := func() map[string]int64 {
		t.Helper()
		m, err := rewrap.Left(u.ctx, u.store, u.keys, sources, u.wsp, keywrap.PurposeData, u.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	before := left()
	for _, s := range sources {
		if before[s.Name()] < 1 {
			t.Fatalf("nothing of %s under the old version: %v", s.Name(), before)
		}
	}
	r, err := rewrap.New(rewrap.Config{Store: u.store, Keys: u.keys, Sources: sources, Clock: u.clock, Batch: 1, Grace: -1,
		Runner: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(u.ctx, u.wsp, 0); err != nil {
		t.Fatal(err)
	}
	for n, c := range left() {
		if c != 0 {
			t.Fatalf("%s: %d left after the job", n, c)
		}
	}
	jobs, err := rewrap.Jobs(u.ctx, u.store, u.wsp)
	if err != nil || len(jobs) != 1 || jobs[0].State != rewrap.StateRetired {
		t.Fatalf("jobs %+v %v", jobs, err)
	}

	// The pending sign-in completes (its verifier, and the client secret at the token endpoint).
	if _, err := u.complete(pending); err != nil {
		t.Fatal(err)
	}
	// The session's ID token opens for the provider's sign-out.
	if end, err := u.up.EndSessionURL(u.ctx, p.WebSession); err != nil || end == "" {
		t.Fatalf("end session %q %v", end, err)
	}
	// The link's refresh token opens for the backstop's recheck.
	u.clock.Advance(61 * time.Minute)
	if _, err := u.up.Recheck(u.ctx, u.wsp, bob); err != nil {
		t.Fatal(err)
	}
	// The events secret opens to check an event's signature.
	body := []byte(`{"sub":"bob"}`)
	hdr := http.Header{"X-Event-Signature": {upstream.SignEvent(u.clock.Now(), body, []byte(eventsSecret))}}
	if err := u.up.Event(u.ctx, u.idp, hdr, body); err != nil {
		t.Fatalf("event: %v", err)
	}
}
