package authn_test

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

// A definitive answer at the backstop's refresh (invalid_grant, or a refreshed ID token naming another subject) ends
// what the link admitted, never the membership (ADR-0026 §6): the user stays active, upstream.reauth_required records
// it, the user's upstream web sessions end, and the recheck answers upstream_auth_failed (the token families' refresh
// then ends with invalid_grant) until a fresh upstream sign-in. This holds for the owner, whom init --upstream may
// have set up with no passkey: a provider event never locks the workspace out.
func TestUpstreamDefinitiveAnswerNeedsAFreshSignIn(t *testing.T) {
	for _, f := range []fakes.OIDCFault{fakes.FaultInvalidGrant, fakes.FaultOtherSubOnRefresh} {
		t.Run(string(f), func(t *testing.T) {
			u := newUpWorld(t, upOpts{offline: true})
			u.mustLink(u.owner, "alice")
			si, err := u.signIn("alice")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := u.auth(si.Cookie); err != nil {
				t.Fatal(err)
			}
			u.op.Inject(f)
			u.clock.Advance(61 * time.Minute)
			// The session began before the answer: it ends.
			_, err = u.auth(si.Cookie)
			code(t, err, problem.Unauthenticated)
			if dis := u.events("user.disabled"); len(dis) != 0 {
				t.Fatalf("user.disabled %s", dump(dis))
			}
			re := u.events("upstream.reauth_required")
			if len(re) != 1 || re[0].Fields["user"] != string(u.owner) || re[0].Fields["idp"] != string(u.idp) {
				t.Fatalf("upstream.reauth_required %s", dump(re))
			}
			// Until a fresh sign-in the recheck refuses (the families' refresh ends with invalid_grant).
			_, err = u.up.Recheck(u.ctx, u.wsp, u.owner)
			code(t, err, problem.UpstreamAuthFailed)
			// The owner is still an active member: a fresh sign-in at the provider works, and passes the recheck.
			u.clock.Advance(2 * time.Minute)
			again, err := u.signIn("alice")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := u.auth(again.Cookie); err != nil {
				t.Fatal(err)
			}
			if _, err := u.up.Recheck(u.ctx, u.wsp, u.owner); err != nil {
				t.Fatal(err)
			}
			// The ended session stays ended.
			_, err = u.auth(si.Cookie)
			code(t, err, problem.Unauthenticated)
		})
	}
}

// insertFamily adds a token family rooted at user, as a CLI sign-in makes one.
func (u *upWorld) insertFamily(user core.UserID) string {
	u.t.Helper()
	id := ids.New(ids.PrefixFamily)
	u.admin(`INSERT INTO token_families (workspace_id, id, principal_id, root_principal_id, level, expires_at)
		VALUES ($1, $2, $3, $3, 'standard', now() + interval '1 day')`, string(u.wsp), id, string(user))
	return id
}

func (u *upWorld) familyRevoked(id string) bool {
	u.t.Helper()
	return team.New(u.t, u.db).Count(`SELECT count(*) FROM token_families WHERE id = $1 AND revoked_at IS NOT NULL`, id) == 1
}

// Removing a link ends what it admitted: the upstream web sessions of that user at that provider end at their next
// request, and the user's token families are revoked. Unlink and a new issuer both remove links.
func TestUpstreamRemovedLinkEndsWhatItAdmitted(t *testing.T) {
	t.Run("unlink", func(t *testing.T) {
		u := newUpWorld(t, upOpts{})
		u.mustLink(u.owner, "alice") // the owner keeps a passkey too (the world enrolled one)
		u.mustEnrol()
		si, err := u.signIn("alice")
		if err != nil {
			t.Fatal(err)
		}
		fam := u.insertFamily(u.owner)
		links, err := u.up.Links(u.ctx, u.owner)
		if err != nil || len(links) != 1 {
			t.Fatalf("links %v %v", links, err)
		}
		if err := u.up.Unlink(u.ctx, u.owner, links[0].ID); err != nil {
			t.Fatal(err)
		}
		_, err = u.auth(si.Cookie)
		code(t, err, problem.Unauthenticated)
		if !u.familyRevoked(fam) {
			t.Fatal("the user's token family survived the unlink")
		}
	})
	t.Run("new issuer", func(t *testing.T) {
		u := newUpWorld(t, upOpts{})
		bob, _ := u.member("bob")
		u.mustLink(bob, "bob")
		si, err := u.signIn("bob")
		if err != nil {
			t.Fatal(err)
		}
		fam := u.insertFamily(bob)
		other := fakes.StartOIDC(t, fakes.OIDCOptions{})
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(u.op.CA.PEM)
		pool.AppendCertsFromPEM(other.CA.PEM)
		u.restartRPWith(pool)
		p, err := u.up.Provider(u.ctx, u.idp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := u.up.Update(u.ctx, u.idp, upstream.ProviderInput{Issuer: other.Issuer, ClientID: p.ClientID,
			ClientAuth: p.ClientAuth}, upstream.ChangeOptions{By: u.owner, Host: true}); err != nil {
			t.Fatal(err)
		}
		_, err = u.auth(si.Cookie)
		code(t, err, problem.Unauthenticated)
		if !u.familyRevoked(fam) {
			t.Fatal("the user's token family survived the new issuer")
		}
	})
}

// A code the provider refuses at the exchange (expired, replayed, the back button) is the sign-in's refusal, not an
// internal error.
func TestUpstreamRefusedCodeIsAuthFailed(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.mustLink(u.owner, "alice")
	q := u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: "alice"})
	u.op.SetClock(func() time.Time { return u.clock.Now().Add(time.Hour) }) // the code expired at the provider
	_, err := u.complete(q)
	u.refusedFor(t, err, "invalid_grant")
}

// The relying party needs the workspace's Confirmer: the confirmation method decides whether issuer and client may
// change from the API and whether the provider may be removed, so a missing one must not read as "passkey".
func TestUpstreamNeedsAConfirmer(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	_, err := upstream.New(upstream.Config{Workspace: u.wsp, Store: u.store, Keys: u.keys, Audit: u.audit,
		PublicOrigin: origin, Passkeys: u.svc.Directory(), RootCAs: u.op.CA.Pool, Clock: u.clock})
	if err == nil {
		t.Fatal("a relying party without a Confirmer")
	}
}

// A known key republished under a new kid is logged again (upstream.key_seen), so offline verification, which
// matches a token's kid, finds it.
func TestUpstreamKeySeenUnderANewKid(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.mustLink(u.owner, "alice")
	if n := len(u.events("upstream.key_seen")); n != 1 {
		t.Fatalf("%d key_seen after the first sign-in", n)
	}
	u.op.Rekid()
	if _, err := u.signIn("alice"); err != nil {
		t.Fatal(err)
	}
	seen := u.events("upstream.key_seen")
	if len(seen) != 2 || seen[0].Fields["thumbprint"] != seen[1].Fields["thumbprint"] ||
		seen[0].Fields["kid"] == seen[1].Fields["kid"] {
		t.Fatalf("key_seen %s", dump(seen))
	}
}

// A provider that rotates its signing key is followed at once: a token under a kid the cached key set doesn't hold
// makes one refetch, each new kid its own, with no wait between them. A kid the provider doesn't publish is looked
// for once; a token naming it again within the minute is refused without a fetch.
func TestUpstreamKeyRotationRefetchesPerKid(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.mustLink(u.owner, "alice")
	for i := range 2 {
		if err := u.op.Rotate(); err != nil {
			t.Fatal(err)
		}
		before := u.op.JWKSRequests()
		if _, err := u.signIn("alice"); err != nil {
			t.Fatalf("a sign-in right after rotation %d: %v", i+1, err)
		}
		if n := u.op.JWKSRequests() - before; n != 1 {
			t.Fatalf("rotation %d: %d key set fetches", i+1, n)
		}
	}
	before := u.op.JWKSRequests()
	if _, err := u.signIn("alice"); err != nil {
		t.Fatal(err)
	}
	if n := u.op.JWKSRequests() - before; n != 0 {
		t.Fatalf("a known kid fetched the key set %d times", n)
	}
	u.op.Inject(fakes.FaultUnknownKid)
	_, err := u.signIn("alice")
	code(t, err, problem.UpstreamAuthFailed)
	if n := u.op.JWKSRequests() - before; n != 1 {
		t.Fatalf("an unknown kid fetched the key set %d times", n)
	}
}

// Callbacks that arrive together with a kid the cached set lacks share one key set fetch: the others wait for it
// rather than each fetching.
func TestUpstreamNewKidFetchedOnceForConcurrentCallbacks(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.mustLink(u.owner, "alice")
	if err := u.op.Rotate(); err != nil {
		t.Fatal(err)
	}
	const n = 4
	qs := make([]map[string]string, n)
	for i := range qs {
		qs[i] = u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
			fakes.OIDCLogin{Subject: "alice"})
	}
	before := u.op.JWKSRequests()
	release := u.op.HoldJWKS()
	defer release()
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i, q := range qs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = u.up.CompleteRequest(u.ctx, q, u.binder)
		}()
	}
	// Give every callback time to reach the key set (n fetches without the shared one), then answer.
	deadline := time.Now().Add(2 * time.Second)
	for u.op.JWKSRequests()-before < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	release()
	wg.Wait()
	if got := u.op.JWKSRequests() - before; got != 1 {
		t.Fatalf("%d callbacks with a new kid made %d key set fetches", n, got)
	}
	for i, err := range errs {
		if err != nil {
			t.Fatalf("callback %d: %v", i, err)
		}
	}
}

// A recovery by enrol code keeps the user's other links; upstream.linked names them, so the log shows what else
// still reaches the membership.
func TestUpstreamRecoveryNamesTheOtherLinks(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.mustLink(u.owner, "alice")
	links, err := u.up.Links(u.ctx, u.owner)
	if err != nil || len(links) != 1 {
		t.Fatalf("links %v %v", links, err)
	}
	u.mustLink(u.owner, "alice-recovered")
	ev := u.events("upstream.linked")
	if len(ev) != 2 {
		t.Fatalf("upstream.linked %s", dump(ev))
	}
	if other, _ := ev[1].Fields["other_links"].([]string); len(other) != 1 || other[0] != links[0].ID {
		t.Fatalf("other_links %s", dump(ev))
	}
}

// idpPasskey stores a passkey of user's account registered from an upstream session of this workspace (provenance
// idp), and returns its key.
func (u *upWorld) idpPasskey(acc core.AccountID) *webauthntest.Key {
	u.t.Helper()
	key := webauthntest.New(origin, rpID, webauthntest.ES256)
	wsp := string(u.wsp)
	u.insertPasskey(acc, key, string(core.ProvenanceIdP), &wsp)
	return key
}

// A passkey registered from an upstream session (provenance idp) holds the provider's authority, not an
// independent one: once the provider gave a definitive answer, the link was removed or the issuer changed, it signs
// in and confirms nothing (upstream_auth_failed, naming the fresh sign-in at the provider it needs), and the sessions
// it admitted end. An account passkey of the same user is unaffected.
func TestUpstreamIdPPasskeyFollowsTheProvider(t *testing.T) {
	for _, tc := range []struct {
		name    string
		offline bool
		cut     func(u *upWorld, bob core.UserID)
		again   bool // a fresh upstream sign-in makes the passkey work again
	}{
		{name: "definitive answer", offline: true, again: true, cut: func(u *upWorld, bob core.UserID) {
			u.op.Inject(fakes.FaultInvalidGrant)
			u.clock.Advance(61 * time.Minute)
			_, err := u.up.Recheck(u.ctx, u.wsp, bob)
			code(u.t, err, problem.UpstreamAuthFailed)
		}},
		{name: "unlink", cut: func(u *upWorld, bob core.UserID) {
			links, err := u.up.Links(u.ctx, bob)
			if err != nil || len(links) != 1 {
				u.t.Fatalf("links %v %v", links, err)
			}
			if err := u.up.Unlink(u.ctx, bob, links[0].ID); err != nil {
				u.t.Fatal(err)
			}
		}},
		{name: "new issuer", cut: func(u *upWorld, _ core.UserID) {
			other := fakes.StartOIDC(u.t, fakes.OIDCOptions{})
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(u.op.CA.PEM)
			pool.AppendCertsFromPEM(other.CA.PEM)
			u.restartRPWith(pool)
			p, err := u.up.Provider(u.ctx, u.idp)
			if err != nil {
				u.t.Fatal(err)
			}
			if _, err := u.up.Update(u.ctx, u.idp, upstream.ProviderInput{Issuer: other.Issuer, ClientID: p.ClientID,
				ClientAuth: p.ClientAuth}, upstream.ChangeOptions{By: u.owner, Host: true}); err != nil {
				u.t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := newUpWorld(t, upOpts{offline: tc.offline})
			bob, acc := u.member("bob")
			u.mustLink(bob, "bob")
			phone := u.idpPasskey(acc)
			laptop := webauthntest.New(origin, rpID, webauthntest.ES256)
			u.insertPasskey(acc, laptop, string(core.ProvenanceAccount), nil)
			byPhone, err := u.world.signIn(phone)
			if err != nil {
				t.Fatal(err)
			}
			byLaptop, err := u.world.signIn(laptop)
			if err != nil {
				t.Fatal(err)
			}
			p, err := u.auth(byLaptop.Cookie)
			if err != nil {
				t.Fatal(err)
			}
			h := hashOf("github-org")
			if err := u.svc.VerifyStepUp(u.ctx, p, h, u.stepUp(p, h, phone)); err != nil {
				t.Fatal(err)
			}
			tc.cut(u, bob)
			// The session the idp passkey admitted ends; the account passkey's stays.
			_, err = u.auth(byPhone.Cookie)
			code(t, err, problem.Unauthenticated)
			_, err = u.auth(byPhone.Cookie)
			code(t, err, problem.Unauthenticated)
			ended := u.events(audit.EventUpstreamSessionEnded)
			if len(ended) != 1 || ended[0].Fields["user"] != string(bob) || ended[0].Fields["admitted_by"] != "idp_passkey" {
				t.Fatalf("upstream.session_ended %s", dump(ended))
			}
			if p, err = u.auth(byLaptop.Cookie); err != nil {
				t.Fatal(err)
			}
			// The idp passkey neither signs in nor confirms, and says what it needs.
			_, err = u.world.signIn(phone)
			code(t, err, problem.UpstreamAuthFailed)
			if ke := (*kelso.Error)(nil); !errors.As(err, &ke) || !strings.Contains(ke.Detail, "fresh sign-in at the identity provider") {
				t.Fatalf("detail %v", err)
			}
			code(t, u.svc.VerifyStepUp(u.ctx, p, h, u.stepUp(p, h, phone)), problem.UpstreamAuthFailed)
			// The directory (approval decisions) refuses it too.
			_, err = u.svc.Directory().Credential(u.ctx, u.wsp, phone.CredentialID)
			code(t, err, problem.UpstreamAuthFailed)
			if _, err := u.world.signIn(laptop); err != nil {
				t.Fatal(err)
			}
			if !tc.again {
				return
			}
			// A fresh sign-in at the provider gives the passkey back; the ended session stays ended.
			u.clock.Advance(2 * time.Minute)
			if _, err := u.signIn("bob"); err != nil {
				t.Fatal(err)
			}
			if _, err := u.world.signIn(phone); err != nil {
				t.Fatal(err)
			}
			_, err = u.auth(byPhone.Cookie)
			code(t, err, problem.Unauthenticated)
		})
	}
}

// Only an account passkey is a way in independent of the provider: unlinking a user's last link, or removing the
// provider, is refused while the user's only passkeys are idp passkeys of this workspace.
func TestUpstreamIdPPasskeyIsNoOtherWayIn(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	bob, acc := u.member("bob")
	u.mustLink(bob, "bob")
	u.idpPasskey(acc)
	links, err := u.up.Links(u.ctx, bob)
	if err != nil || len(links) != 1 {
		t.Fatal(links, err)
	}
	code(t, u.up.Unlink(u.ctx, bob, links[0].ID), problem.Conflict)
	code(t, u.up.Delete(u.ctx, u.idp, upstream.ChangeOptions{By: u.owner, StepUp: true}), problem.Conflict)
	u.insertPasskey(acc, webauthntest.New(origin, rpID, webauthntest.ES256), string(core.ProvenanceAccount), nil)
	if err := u.up.Unlink(u.ctx, bob, links[0].ID); err != nil {
		t.Fatal(err)
	}
}

// A definitive answer drops only the refresh token that got it. What the link holds when the answer is recorded
// decides: a sign-in that stored a new token meanwhile stands (no upstream.reauth_required), and an answer another
// instance recorded first still needs the fresh sign-in.
func TestUpstreamDefinitiveAnswerMeetsAChangedLink(t *testing.T) {
	for _, tc := range []struct {
		name, meanwhile string
		want            problem.Code
	}{
		{name: "newer sign-in", meanwhile: `idp_refresh_token_wdek = 'newer'::bytea, last_checked_at = $3`},
		{name: "answer recorded elsewhere", meanwhile: `idp_refresh_token_enc = NULL, idp_refresh_token_wdek = NULL,
			idp_refresh_token_kref = NULL, last_auth_at = NULL, last_checked_at = $3, signin_required_at = $3`,
			want: problem.UpstreamAuthFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := newUpWorld(t, upOpts{offline: true})
			bob, _ := u.member("bob")
			u.mustLink(bob, "bob")
			u.op.Inject(fakes.FaultInvalidGrant)
			u.clock.Advance(61 * time.Minute)
			u.op.BeforeRefresh(func() {
				u.admin(`UPDATE oidc_links SET `+tc.meanwhile+` WHERE workspace_id = $1 AND user_id = $2`,
					string(u.wsp), string(bob), u.clock.Now())
			})
			_, err := u.up.Recheck(u.ctx, u.wsp, bob)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				code(t, err, tc.want)
			}
			if re := u.events("upstream.reauth_required"); len(re) != 0 {
				t.Fatalf("upstream.reauth_required %s", dump(re))
			}
		})
	}
}

// The step-ups that remove links say first that the users' token families are revoked: unlinking, a new issuer and
// removing the provider (the count of linked users only to a caller who may change the provider).
func TestUpstreamStepUpWarnsOfRevokedFamilies(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	bob, _ := u.member("bob")
	u.mustLink(bob, "bob")
	admin := core.Principal{ID: core.PrincipalID(u.owner), Workspace: u.wsp, Scopes: []string{core.ScopeAdminUsers}}
	route := "/v1/admin/identity-providers/{idp}"
	params := map[string]string{"idp": string(u.idp)}
	lines, err := u.up.StepUpDetails(u.ctx, admin, core.StepUpRequest{Method: "DELETE", Route: route, Params: params})
	if err != nil || len(lines) != 1 || !strings.Contains(lines[0], "Removing the provider removes the links of 1 user") ||
		!strings.Contains(lines[0], "token family") {
		t.Fatalf("delete: %v %v", lines, err)
	}
	put := func(issuer string) ([]string, error) {
		return u.up.StepUpDetails(u.ctx, admin, core.StepUpRequest{Method: "PUT", Route: route, Params: params,
			Body: []byte(`{"issuer":"` + issuer + `"}`)})
	}
	if lines, err := put("https://other.example"); err != nil || len(lines) != 1 || !strings.Contains(lines[0], "The new issuer") {
		t.Fatalf("new issuer: %v %v", lines, err)
	}
	if lines, err := put(u.op.Issuer); err != nil || len(lines) != 0 {
		t.Fatalf("same issuer: %v %v", lines, err)
	}
	_, err = u.up.StepUpDetails(u.ctx, core.Principal{ID: core.PrincipalID(bob), Workspace: u.wsp},
		core.StepUpRequest{Method: "DELETE", Route: route, Params: params})
	code(t, err, problem.InsufficientScope)
	lines, err = u.up.StepUpDetails(u.ctx, core.Principal{ID: core.PrincipalID(bob), Workspace: u.wsp},
		core.StepUpRequest{Method: "DELETE", Route: "/v1/me/identities/{identity}"})
	if err != nil || len(lines) != 1 || lines[0] != upstream.UnlinkWarning {
		t.Fatalf("unlink: %v %v", lines, err)
	}
}

// A new issuer removes every link at the provider, and an idp passkey follows its user's links: through the API it is
// refused, as removing the provider is, while the links are someone's only way in. Here the owner, set up by init
// --upstream, has only an idp passkey; the host's warning names who would need an enrol code.
func TestUpstreamNewIssuerNeverStrandsIdPPasskeyUsers(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.mustLink(u.owner, "alice")
	phone := u.idpPasskey(u.acct)
	other := fakes.StartOIDC(t, fakes.OIDCOptions{})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(u.op.CA.PEM)
	pool.AppendCertsFromPEM(other.CA.PEM)
	u.restartRPWith(pool)
	p, err := u.up.Provider(u.ctx, u.idp)
	if err != nil {
		t.Fatal(err)
	}
	in := upstream.ProviderInput{Issuer: other.Issuer, ClientID: p.ClientID, ClientAuth: p.ClientAuth}
	_, err = u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{By: u.owner, StepUp: true})
	code(t, err, problem.Conflict)
	code(t, u.up.Delete(u.ctx, u.idp, upstream.ChangeOptions{By: u.owner, StepUp: true}), problem.Conflict)
	if links, err := u.up.Links(u.ctx, u.owner); err != nil || len(links) != 1 {
		t.Fatalf("links %v %v", links, err)
	}
	if _, err := u.world.signIn(phone); err != nil {
		t.Fatal(err)
	}
	warn, err := u.up.RemovalWarning(u.ctx, u.idp, "The new issuer")
	if err != nil || !strings.Contains(warn, string(u.owner)) || !strings.Contains(warn, "admin enrol-code") {
		t.Fatalf("host warning %q %v", warn, err)
	}
	// With an account passkey the owner has another way in, and the issuer may change: through the API it waits for a
	// second owner or admin (host_only with one), so the host command changes it here.
	u.insertPasskey(u.acct, webauthntest.New(origin, rpID, webauthntest.ES256), string(core.ProvenanceAccount), nil)
	_, err = u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{By: u.owner, StepUp: true})
	code(t, err, problem.HostOnly)
	if _, err := u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{By: u.owner, Host: true}); err != nil {
		t.Fatal(err)
	}
	if warn, err := u.up.RemovalWarning(u.ctx, u.idp, "The new issuer"); err != nil || warn != "" {
		t.Fatalf("after: %q %v", warn, err)
	}
}

// The token endpoint's error answers to a refresh (RFC 6749 §5.2): a 4xx with any OAuth error code is definitive,
// as invalid_grant is (a provider may answer a deactivated user with invalid_request), and its code is the audited
// reason; the ones about kelso's own client (invalid_client, unauthorized_client) and the ones that ask to come back
// later (temporarily_unavailable, slow_down) end nothing and answer upstream_unavailable, as a 5xx does.
func TestUpstreamRefreshErrors(t *testing.T) {
	for _, tc := range []struct {
		status     int
		code       string
		retryAfter string
		definitive bool
	}{
		{http.StatusBadRequest, "invalid_request", "", true},
		{http.StatusBadRequest, "invalid_grant", "", true},
		{http.StatusForbidden, "access_denied", "", true},
		{http.StatusBadRequest, "invalid_scope", "", true},
		{http.StatusUnauthorized, "invalid_client", "", false},
		{http.StatusBadRequest, "unauthorized_client", "", false},
		{http.StatusBadRequest, "temporarily_unavailable", "", false},
		{http.StatusBadRequest, "slow_down", "", false},
		// A rate limit says nothing of the grant, whatever its body names: Auth0 answers 429 too_many_requests, and
		// a provider may send Retry-After with any 4xx.
		{http.StatusTooManyRequests, "too_many_requests", "", false},
		{http.StatusTooManyRequests, "invalid_grant", "", false},
		{http.StatusBadRequest, "invalid_grant", "30", false},
	} {
		t.Run(fmt.Sprintf("%d %s %s", tc.status, tc.code, tc.retryAfter), func(t *testing.T) {
			u := newUpWorld(t, upOpts{offline: true})
			bob, _ := u.member("bob")
			si := u.mustLink(bob, "bob")
			u.clock.Advance(61 * time.Minute)
			u.op.RefuseRefreshRetryAfter(tc.status, tc.code, tc.retryAfter)
			_, err := u.up.Recheck(u.ctx, u.wsp, bob)
			re := u.events("upstream.reauth_required")
			if !tc.definitive {
				code(t, err, problem.UpstreamUnavailable)
				if len(re) != 0 {
					t.Fatalf("a fresh sign-in required on %s: %s", tc.code, dump(re))
				}
				// Nothing ended: once the provider answers again, the session goes on.
				u.clock.Advance(time.Minute)
				if _, err := u.auth(si.Cookie); err != nil {
					t.Fatal(err)
				}
				return
			}
			code(t, err, problem.UpstreamAuthFailed)
			if len(re) != 1 || re[0].Fields["user"] != string(bob) || re[0].Fields["reason"] != tc.code {
				t.Fatalf("upstream.reauth_required %s", dump(re))
			}
			_, err = u.auth(si.Cookie)
			code(t, err, problem.Unauthenticated)
		})
	}
}

// A discovery document that isn't there (a 404 the body of which was read) logs its status, not a formatting error.
func TestUpstreamDiscoveryStatusLogged(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	_, err := u.up.Preview(u.ctx, u.op.Issuer+"/missing", true)
	code(t, err, problem.UpstreamUnavailable)
	if l := u.log.String(); !strings.Contains(l, "status 404") || strings.Contains(l, "%!") {
		t.Fatalf("log %s", l)
	}
}
