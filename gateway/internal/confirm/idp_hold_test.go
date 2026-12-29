package confirm_test

import (
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

// ADR-0027 §4: weakening what the identity provider must prove (clearing acr_any or amr_any, raising the skew,
// accepting new hosts) through the API is held for a second owner or admin, as the confirmation settings are; with one
// owner or admin it is the host command's.

// updateAs is p's API change of the provider with a verified step-up.
func (w *world) updateAs(p core.Principal, in upstream.ProviderInput) (upstream.Provider, error) {
	in.Issuer, in.ClientID, in.ClientAuth = w.op.Issuer, clientID, upstream.ClientSecretBasic
	return w.up.Update(w.ctx, w.idp, in, upstream.ChangeOptions{By: core.UserID(p.Root()), StepUp: true, Principal: p})
}

func (w *world) amrAny() []string {
	w.t.Helper()
	p, err := w.up.Provider(w.ctx, w.idp)
	if err != nil {
		w.t.Fatal(err)
	}
	return p.Settings.AMRAny
}

func TestIdPWeakeningHeldForSecondAdmin(t *testing.T) {
	w := newWorld(t, opts{team: true})
	ownerKey, carolKey := newKey(), newKey()
	w.enrolPasskey(w.ownerID, ownerKey)
	carol := w.admin("Carol", "carol", carolKey)
	none := []string{}
	_, err := w.updateAs(w.owner, upstream.ProviderInput{AMRAny: &none})
	var held *core.HeldError
	if !errors.As(err, &held) || held.Approval.Op != core.OpSettingsIdP {
		t.Fatalf("not held: %v", err)
	}
	if got := w.amrAny(); len(got) != 1 {
		t.Fatalf("weakened before the approval: %v", got)
	}
	if err := w.approvePasskey(w.owner, ownerKey, held.Approval.ID); err == nil {
		t.Fatal("the requester approved their own weakening")
	}
	if err := w.approvePasskey(carol, carolKey, held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.execute(held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if got := w.amrAny(); len(got) != 0 {
		t.Fatalf("not applied: %v", got)
	}
	var logged bool
	for _, e := range w.audit.Entries() {
		logged = logged || e.Event == audit.EventSettingsIdPChanged && e.Fields["approval"] == string(held.Approval.ID)
	}
	if !logged {
		t.Fatal("no settings.idp_changed naming the approval")
	}
	// A narrowing isn't held.
	if _, err := w.updateAs(w.owner, upstream.ProviderInput{AMRAny: &[]string{"hwk"}}); err != nil {
		t.Fatalf("a narrowing: %v", err)
	}
}

// With one owner or admin the API refuses a weakening (host_only); the host command makes it at once.
func TestIdPWeakeningOneAdminHostOnly(t *testing.T) {
	w := newWorld(t, opts{team: true})
	skew := 90
	_, err := w.updateAs(w.owner, upstream.ProviderInput{SkewSeconds: &skew})
	code(t, err, problem.HostOnly)
	if _, err := w.update(upstream.ProviderInput{SkewSeconds: &skew}); err != nil {
		t.Fatalf("host: %v", err)
	}
}

// A held weakening runs only against the provider it was asked for: changed since, it fails and changes nothing.
func TestIdPWeakeningRunsAgainstItsBase(t *testing.T) {
	w := newWorld(t, opts{team: true})
	carolKey := newKey()
	carol := w.admin("Carol", "carol", carolKey)
	none := []string{}
	_, err := w.updateAs(w.owner, upstream.ProviderInput{AMRAny: &none})
	var held *core.HeldError
	if !errors.As(err, &held) {
		t.Fatalf("not held: %v", err)
	}
	if _, err := w.update(upstream.ProviderInput{AMRAny: &[]string{"hwk", "otp"}}); err != nil {
		t.Fatal(err)
	}
	if err := w.approvePasskey(carol, carolKey, held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	code(t, w.execute(held.Approval.ID), problem.Conflict)
	if got := w.amrAny(); len(got) != 2 {
		t.Fatalf("ran against another provider version: %v", got)
	}
}

// In the passkey method an issuer or client change through the API is held for a second owner or admin too (ADR-0027
// §4): whoever controls the new client or provider would sign users in.
func TestIdPClientChangeHeldInPasskeyMode(t *testing.T) {
	w := newWorld(t, opts{team: true})
	carolKey := newKey()
	carol := w.admin("Carol", "carol", carolKey)
	in := upstream.ProviderInput{Issuer: w.op.Issuer, ClientID: "kelso-2", ClientAuth: upstream.ClientSecretBasic}
	_, err := w.up.Update(w.ctx, w.idp, in, upstream.ChangeOptions{By: w.ownerID, StepUp: true, Principal: w.owner})
	var held *core.HeldError
	if !errors.As(err, &held) || held.Approval.Op != core.OpSettingsIdP {
		t.Fatalf("not held: %v", err)
	}
	if p, _ := w.up.Provider(w.ctx, w.idp); p.ClientID != clientID {
		t.Fatalf("changed before the approval: %s", p.ClientID)
	}
	if err := w.approvePasskey(carol, carolKey, held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.execute(held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if p, _ := w.up.Provider(w.ctx, w.idp); p.ClientID != "kelso-2" || !p.SecretSet {
		t.Fatalf("not applied: %s %v", p.ClientID, p.SecretSet)
	}
}

// Removing the provider and adding a weaker one through the API is held the same way: an API creation waits for a
// second owner or admin, and with one owner or admin it is the host command's.
func TestIdPCreateHeld(t *testing.T) {
	w, _, _, in := noProviderWorld(t, false)
	_, err := w.up.Create(w.ctx, in, upstream.ChangeOptions{By: w.ownerID, StepUp: true, Principal: w.owner})
	code(t, err, problem.HostOnly)

	w, carol, carolKey, in := noProviderWorld(t, true)
	_, err = w.up.Create(w.ctx, in, upstream.ChangeOptions{By: w.ownerID, StepUp: true, Principal: w.owner})
	var held *core.HeldError
	if !errors.As(err, &held) || held.Approval.Op != core.OpSettingsIdP {
		t.Fatalf("not held: %v", err)
	}
	if ps, _ := w.up.Providers(w.ctx); len(ps) != 0 {
		t.Fatalf("created before the approval: %d", len(ps))
	}
	if err := w.approvePasskey(carol, carolKey, held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.execute(held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	ps, _ := w.up.Providers(w.ctx)
	if len(ps) != 1 || ps[0].Issuer != w.op.Issuer || len(ps[0].Settings.ClientJWK) == 0 || !ps[0].SecretSet {
		t.Fatalf("not created: %+v", ps)
	}
}

// A held new issuer with a new client_auth, once approved, runs as the host command's change does: every link at the
// provider is removed (a new root of trust, ADR-0026) and a private_key_jwt key is made (a held change carries no
// secret), recorded as issuer_changed with the approval.
func TestIdPHeldIssuerAndClientAuthChangeRuns(t *testing.T) {
	w := newWorld(t, opts{team: true})
	carolKey := newKey()
	carol := w.admin("Carol", "carol", carolKey)
	w.enrolPasskey(w.ownerID, newKey())
	w.enrolPasskey(w.bobID, newKey()) // the links are no one's only way in
	other := fakes.StartOIDC(t, fakes.OIDCOptions{})
	w.op.CA.Pool.AppendCertsFromPEM(other.CA.PEM) // the pool the relying party trusts
	for _, u := range []core.UserID{w.ownerID, w.bobID} {
		if links, err := w.up.Links(w.ctx, u); err != nil || len(links) != 1 {
			t.Fatalf("links of %s before: %v %v", u, links, err)
		}
	}

	in := upstream.ProviderInput{Issuer: other.Issuer, ClientID: clientID, ClientAuth: upstream.PrivateKeyJWT}
	_, err := w.up.Update(w.ctx, w.idp, in, upstream.ChangeOptions{By: w.ownerID, StepUp: true, Principal: w.owner})
	var held *core.HeldError
	if !errors.As(err, &held) || held.Approval.Op != core.OpSettingsIdP {
		t.Fatalf("not held: %v", err)
	}
	if links, _ := w.up.Links(w.ctx, w.bobID); len(links) != 1 {
		t.Fatalf("links removed before the approval: %v", links)
	}
	if err := w.approvePasskey(carol, carolKey, held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.execute(held.Approval.ID); err != nil {
		t.Fatal(err)
	}

	p, err := w.up.Provider(w.ctx, w.idp)
	if err != nil {
		t.Fatal(err)
	}
	if p.Issuer != other.Issuer || p.ClientAuth != upstream.PrivateKeyJWT || len(p.Settings.ClientJWK) == 0 || !p.SecretSet {
		t.Fatalf("not applied: %s %s jwk=%d secret=%v", p.Issuer, p.ClientAuth, len(p.Settings.ClientJWK), p.SecretSet)
	}
	for _, u := range []core.UserID{w.ownerID, w.bobID, core.UserID(carol.Root())} {
		if links, err := w.up.Links(w.ctx, u); err != nil || len(links) != 0 {
			t.Fatalf("links of %s kept: %v %v", u, links, err)
		}
	}
	logged := false
	for _, e := range w.audit.Entries() {
		logged = logged || e.Event == audit.EventSettingsIdPChanged && e.Fields["change"] == "issuer_changed" &&
			e.Fields["approval"] == string(held.Approval.ID)
	}
	if !logged {
		t.Fatal("no settings.idp_changed issuer_changed with the approval")
	}
}

// A held change from private_key_jwt to client_secret_basic carries no secret: once it ran the provider has none,
// and is plainly unusable rather than broken. A round trip begun before answers provider_secret_missing at its token
// request, a new one at its start, and the admin's view warns; the secret, set by a step-up change of its own (not
// held), makes the provider usable again.
func TestIdPHeldChangeToSecretBasicWaitsForTheSecret(t *testing.T) {
	w := newWorld(t, opts{team: true})
	carolKey := newKey()
	carol := w.admin("Carol", "carol", carolKey)
	jwt := upstream.ProviderInput{Issuer: w.op.Issuer, ClientID: clientID, ClientAuth: upstream.PrivateKeyJWT}
	if _, err := w.up.Update(w.ctx, w.idp, jwt, upstream.ChangeOptions{By: w.ownerID, Host: true}); err != nil {
		t.Fatal(err)
	}
	if p, _ := w.up.Provider(w.ctx, w.idp); len(p.Settings.ClientJWK) == 0 || !p.SecretSet {
		t.Fatalf("no key from the host: %+v", p.Settings)
	}
	begun := w.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}}, strong("owner"))

	basic := upstream.ProviderInput{Issuer: w.op.Issuer, ClientID: clientID, ClientAuth: upstream.ClientSecretBasic}
	_, err := w.up.Update(w.ctx, w.idp, basic, upstream.ChangeOptions{By: w.ownerID, StepUp: true, Principal: w.owner})
	var held *core.HeldError
	if !errors.As(err, &held) {
		t.Fatalf("not held: %v", err)
	}
	if err := w.approvePasskey(carol, carolKey, held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.execute(held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	p, err := w.up.Provider(w.ctx, w.idp)
	if err != nil {
		t.Fatal(err)
	}
	if p.ClientAuth != upstream.ClientSecretBasic || len(p.Settings.ClientJWK) != 0 || p.SecretSet {
		t.Fatalf("key kept: %s jwk=%d secret=%v", p.ClientAuth, len(p.Settings.ClientJWK), p.SecretSet)
	}
	secretWaits(t, w, p, begun)

	// The secret is set by a step-up change of its own, not held.
	basic.ClientSecret = ptr(secret)
	if _, err := w.up.Update(w.ctx, w.idp, basic, upstream.ChangeOptions{By: w.ownerID, StepUp: true, Principal: w.owner}); err != nil {
		t.Fatal(err)
	}
	w.signIn("owner")
}

// A held addition of a client_secret_basic provider is the same: it runs without a secret, the provider answers
// provider_secret_missing until a step-up change sets one, and then signs users in.
func TestIdPHeldCreateSecretBasicWaitsForTheSecret(t *testing.T) {
	w, carol, carolKey, in := noProviderWorld(t, true)
	in.ClientAuth = upstream.ClientSecretBasic
	_, err := w.up.Create(w.ctx, in, upstream.ChangeOptions{By: w.ownerID, StepUp: true, Principal: w.owner})
	var held *core.HeldError
	if !errors.As(err, &held) {
		t.Fatalf("not held: %v", err)
	}
	if err := w.approvePasskey(carol, carolKey, held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.execute(held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	ps, err := w.up.Providers(w.ctx)
	if err != nil || len(ps) != 1 || ps[0].ClientAuth != upstream.ClientSecretBasic || ps[0].SecretSet {
		t.Fatalf("not created without a secret: %+v %v", ps, err)
	}
	p := ps[0]
	secretWaits(t, w, p, nil)

	set := upstream.ProviderInput{Issuer: p.Issuer, ClientID: p.ClientID, ClientAuth: p.ClientAuth, ClientSecret: ptr(secret)}
	if _, err := w.up.Update(w.ctx, p.ID, set, upstream.ChangeOptions{By: w.ownerID, StepUp: true, Principal: w.owner}); err != nil {
		t.Fatal(err)
	}
	q := w.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}}, strong("owner"))
	if _, err := w.up.CompleteRequest(w.ctx, q, w.binder); err != nil {
		t.Fatalf("token request with the secret: %v", err)
	}
}

// secretWaits checks that p, without its secret, is plainly unusable: begun (if any) fails at its token request and a
// new sign-in at its start with provider_secret_missing, and the admin's view warns.
func secretWaits(t *testing.T, w *world, p upstream.Provider, begun map[string]string) {
	t.Helper()
	if begun != nil {
		_, err := w.up.CompleteRequest(w.ctx, begun, w.binder)
		code(t, err, problem.ProviderSecretMissing)
	}
	b := upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}}
	b.Workspace, b.Binder, b.ReturnTo = w.wsp, w.binder, "/"
	_, err := w.up.BeginFor(w.ctx, b)
	code(t, err, problem.ProviderSecretMissing)
	warned := false
	for _, m := range p.Warnings() {
		warned = warned || strings.Contains(m, "client secret isn't set")
	}
	if !warned {
		t.Fatalf("no warning: %v", p.Warnings())
	}
}

// noProviderWorld is a team world whose provider the host removed, after carol joined as an admin when withCarol
// (she signs in through it), and the input of a weaker provider at the same issuer.
func noProviderWorld(t *testing.T, withCarol bool) (*world, core.Principal, *webauthntest.Key, upstream.ProviderInput) {
	t.Helper()
	w := newWorld(t, opts{team: true})
	var carol core.Principal
	var carolKey *webauthntest.Key
	if withCarol {
		carolKey = newKey()
		carol = w.admin("Carol", "carol", carolKey)
	}
	w.enrolPasskey(w.ownerID, newKey())
	w.enrolPasskey(w.bobID, newKey()) // the provider is no one's only way in
	if err := w.up.Delete(w.ctx, w.idp, upstream.ChangeOptions{By: w.ownerID, Host: true}); err != nil {
		t.Fatal(err)
	}
	none := []string{}
	return w, carol, carolKey, upstream.ProviderInput{Issuer: w.op.Issuer, ClientID: clientID,
		ClientAuth: upstream.PrivateKeyJWT, AMRAny: &none, AllowPrivateNetwork: ptr(true)}
}
