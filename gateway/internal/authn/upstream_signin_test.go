package authn_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/quick"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	corefakes "viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/evidence"
)

// The upstream sign-in (ADR-0026, ADR-0027 §2): the upstream relying party against the fake provider of
// conformance/fakes, through authn's sign-in and linking.

const (
	upClientID = "kelso-test"
	upSecret   = "s3cret-canary-0f9e8d7c"
)

// upWorld is a world with the workspace's upstream provider: the fake, the relying party, and a browser (its binder
// cookie).
type upWorld struct {
	*world
	op     *fakes.OIDC
	up     *upstream.Service
	conf   *corefakes.Confirmer
	idp    core.IdentityProviderID
	binder string
	log    *logBuffer
}

type upOpts struct {
	fake         fakes.OIDCOptions
	auth         string // client_secret_basic (default) or private_key_jwt
	offline      bool
	promptLogin  bool
	noPrivate    bool // leave allow_private_network off (the provider can't be added)
	reauthSecond int
}

func newUpWorld(t *testing.T, o upOpts) *upWorld {
	t.Helper()
	w := newWorld(t)
	op := fakes.StartOIDC(t, o.fake)
	op.SetClock(w.clock.Now)
	lb := &logBuffer{}
	log := slog.New(slog.NewTextHandler(lb, &slog.HandlerOptions{Level: slog.LevelDebug}))
	conf := &corefakes.Confirmer{Clock: w.clock}
	dir, err := authn.NewDirectory(w.store, w.idn, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	up, err := upstream.New(upstream.Config{Workspace: w.wsp, Store: w.store, Keys: w.keys, Audit: w.audit,
		PublicOrigin: origin, Confirmer: conf, Passkeys: dir, RootCAs: op.CA.Pool, Clock: w.clock, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	u := &upWorld{world: w, op: op, up: up, conf: conf, log: lb}
	if o.auth == "" {
		o.auth = upstream.ClientSecretBasic
	}
	in := upstream.ProviderInput{Issuer: op.Issuer, ClientID: upClientID, ClientAuth: o.auth,
		AllowPrivateNetwork: ptr(!o.noPrivate), OfflineAccess: ptr(o.offline), SigninPromptLogin: ptr(o.promptLogin)}
	if o.auth == upstream.ClientSecretBasic {
		in.ClientSecret = ptr(upSecret)
	}
	if o.reauthSecond > 0 {
		in.ReauthSeconds = &o.reauthSecond
	}
	p, err := up.Create(w.ctx, in, upstream.ChangeOptions{By: w.owner, Host: true})
	if o.noPrivate {
		code(t, err, problem.UpstreamUnavailable)
		return u
	}
	if err != nil {
		t.Fatal(err)
	}
	u.idp = p.ID
	c := fakes.OIDCClient{ID: upClientID, RedirectURIs: []string{up.RedirectURI()}}
	if o.auth == upstream.ClientSecretBasic {
		c.Secret = upSecret
	} else if c.PublicKey, err = fakes.ClientPublicKey(p.Settings.ClientJWK); err != nil {
		t.Fatalf("client jwk %s: %v", p.Settings.ClientJWK, err)
	}
	op.Register(c)
	cfg := w.config(true)
	cfg.Upstream, cfg.Confirmer = up, conf
	if w.svc, err = authn.New(cfg); err != nil {
		t.Fatal(err)
	}
	return u
}

func ptr[T any](v T) *T { return &v }

// authorize plays the browser at the provider: it follows the authorization URL and returns the callback query.
func (u *upWorld) authorize(red core.UpstreamRedirect) (map[string]string, error) {
	u.t.Helper()
	if red.SetBinder != "" {
		u.binder = red.SetBinder
	}
	resp, err := u.op.Client().Get(red.URL)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		return nil, fmt.Errorf("authorize answered %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || origin+loc.Path != u.up.RedirectURI() {
		u.t.Fatalf("authorize redirected to %q", resp.Header.Get("Location"))
	}
	q := map[string]string{}
	for k, v := range loc.Query() {
		q[k] = v[0]
	}
	return q, nil
}

// begin starts a round trip for b at the fake, with login signed in there.
func (u *upWorld) begin(b upstream.BeginRequest, login fakes.OIDCLogin) map[string]string {
	u.t.Helper()
	b.Workspace, b.Binder = u.wsp, u.binder
	if b.ReturnTo == "" {
		b.ReturnTo = "/"
	}
	red, err := u.up.BeginFor(u.ctx, b)
	if err != nil {
		u.t.Fatal(err)
	}
	if login.Subject != "" {
		u.op.SignIn(login)
	}
	q, err := u.authorize(red)
	if err != nil {
		u.t.Fatal(err)
	}
	return q
}

// complete is the callback: the relying party's checks, then authn's sign-in or link.
func (u *upWorld) complete(q map[string]string) (*core.SignedIn, error) {
	res, err := u.up.CompleteRequest(u.ctx, q, u.binder)
	if err != nil {
		return nil, err
	}
	return u.svc.CompleteUpstream(u.ctx, res, u.client)
}

// signIn signs in sub through the provider.
func (u *upWorld) signIn(sub string) (*core.SignedIn, error) {
	u.t.Helper()
	return u.complete(u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: sub, Email: sub + "@corp.example"}))
}

// enrolLink links sub to user with an enrol code, which signs them in.
func (u *upWorld) enrolLink(user core.UserID, sub string) (*core.SignedIn, error) {
	u.t.Helper()
	c, _, err := u.svc.NewEnrolCode(u.ctx, user)
	if err != nil {
		u.t.Fatal(err)
	}
	got, codeID, err := u.svc.UpstreamEnrolCode(u.ctx, c, u.client)
	if err != nil || got != user {
		u.t.Fatalf("enrol code: %v %v", got, err)
	}
	return u.complete(u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamLink},
		User: user, EnrolCode: codeID}, fakes.OIDCLogin{Subject: sub, Email: sub + "@corp.example"}))
}

func (u *upWorld) mustLink(user core.UserID, sub string) *core.SignedIn {
	u.t.Helper()
	si, err := u.enrolLink(user, sub)
	if err != nil {
		u.t.Fatal(err)
	}
	return si
}

func (u *upWorld) refusedFor(t *testing.T, err error, reason string) {
	t.Helper()
	code(t, err, problem.UpstreamAuthFailed)
	if !strings.Contains(u.log.String(), "reason=\""+reason+"\"") && !strings.Contains(u.log.String(), "reason="+reason) {
		t.Fatalf("refusal reason %q not logged:\n%s", reason, u.log.String())
	}
}

func TestUpstreamSignInWithEachClientAuthentication(t *testing.T) {
	for _, auth := range []string{upstream.ClientSecretBasic, upstream.PrivateKeyJWT} {
		t.Run(auth, func(t *testing.T) {
			u := newUpWorld(t, upOpts{auth: auth})
			linked := u.mustLink(u.owner, "alice")
			if linked == nil || linked.Principal.ID != core.PrincipalID(u.owner) {
				t.Fatalf("link signed in %+v", linked)
			}
			si, err := u.signIn("alice")
			if err != nil {
				t.Fatal(err)
			}
			p, err := u.auth(si.Cookie)
			if err != nil || p.ID != core.PrincipalID(u.owner) {
				t.Fatalf("session: %v %v", p.ID, err)
			}
			// One grant, for this workspace, method idp, naming the provider.
			if got := u.grants(p.WebSession); got != "1 1" {
				t.Fatalf("grants %q", got)
			}
			linkedEv := u.events(audit.EventUpstreamLinked)
			if len(linkedEv) != 1 || linkedEv[0].Fields["sub"] != "alice" || linkedEv[0].Fields["iss"] != u.op.Issuer ||
				linkedEv[0].Fields["idp"] != string(u.idp) || linkedEv[0].Fields["user"] != string(u.owner) {
				t.Fatalf("upstream.linked %s", dump(linkedEv))
			}
			seen := u.events(audit.EventUpstreamKeySeen)
			if len(seen) != 1 {
				t.Fatalf("upstream.key_seen %s", dump(seen))
			}
			for _, k := range []string{"idp", "iss", "kid", "jwk", "thumbprint", "jwks_uri"} {
				if seen[0].Fields[k] == nil || seen[0].Fields[k] == "" {
					t.Fatalf("upstream.key_seen lacks %s: %s", k, dump(seen))
				}
			}
			if idp := u.events(audit.EventSettingsIdPChanged); len(idp) != 1 || idp[0].Fields["client_id"] != upClientID ||
				idp[0].Fields["iss"] != u.op.Issuer || idp[0].Kind != core.AuditAdmin {
				t.Fatalf("settings.idp_changed %s", dump(idp))
			}
		})
	}
}

func TestUpstreamMatchesOnlyIssuerAndSubject(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.mustLink(u.owner, "alice")
	bob, _ := u.member("bob")
	u.mustLink(bob, "bob")
	// No other claim decides who signs in: whatever e-mail, acr or amr the provider sends, the subject does.
	f := func(email, acr string, amr []string, pickBob bool) bool {
		sub, want := "alice", core.PrincipalID(u.owner)
		if pickBob {
			sub, want = "bob", core.PrincipalID(bob)
		}
		si, err := u.complete(u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
			fakes.OIDCLogin{Subject: sub, Email: email, ACR: acr, AMR: amr}))
		return err == nil && si.Principal.ID == want
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 12}); err != nil {
		t.Fatal(err)
	}
	// A changed e-mail keeps the user; an e-mail naming another user's address doesn't sign in as them.
	si, err := u.complete(u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: "alice", Email: "bob@corp.example"}))
	if err != nil || si.Principal.ID != core.PrincipalID(u.owner) {
		t.Fatalf("changed e-mail: %v %v", si, err)
	}
	// An unlinked subject never signs in, even with a member's e-mail (a verified e-mail never makes a link).
	_, err = u.complete(u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: "mallory", Email: "alice@corp.example"}))
	code(t, err, problem.Unauthenticated)
}

func TestUpstreamInjectedFaultsAreRefused(t *testing.T) {
	cases := []struct {
		fault  fakes.OIDCFault
		reason string
		code   problem.Code
	}{
		{fakes.FaultWrongNonce, "nonce", problem.UpstreamAuthFailed},
		{fakes.FaultWrongAud, "aud", problem.UpstreamAuthFailed},
		{fakes.FaultWrongAzp, "azp", problem.UpstreamAuthFailed},
		{fakes.FaultAudWithAzp, "azp", problem.UpstreamAuthFailed},
		{fakes.FaultAudsNoAzp, "several audiences without azp", problem.UpstreamAuthFailed},
		{fakes.FaultWrongIss, "iss", problem.UpstreamAuthFailed},
		{fakes.FaultFutureIat, "iat", problem.UpstreamAuthFailed},
		{fakes.FaultNoIat, "iat", problem.UpstreamAuthFailed},
		{fakes.FaultAlgNone, "malformed id token", problem.UpstreamAuthFailed},
		{fakes.FaultHS256, "malformed id token", problem.UpstreamAuthFailed},
		{fakes.FaultUnknownKid, "unknown kid", problem.UpstreamAuthFailed},
		{fakes.FaultMixUp, "", problem.UpstreamAuthFailed},
		{fakes.FaultFutureAuthTime, "auth_time in the future", problem.UpstreamAuthFailed},
	}
	for _, tc := range cases {
		t.Run(string(tc.fault), func(t *testing.T) {
			u := newUpWorld(t, upOpts{})
			u.mustLink(u.owner, "alice")
			q := u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
				fakes.OIDCLogin{Subject: "alice"})
			// The fault applies to the token the code exchange returns.
			u.op.Inject(tc.fault)
			_, err := u.complete(q)
			if tc.reason == "" {
				code(t, err, tc.code)
			} else {
				u.refusedFor(t, err, tc.reason)
			}
			// Nothing was signed in, and the honest flow still works.
			if n := len(u.events(authn.EventSignIn)); n != 1 {
				t.Fatalf("%d sign-ins", n)
			}
			if _, err := u.signIn("alice"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUpstreamExpiredTokenAndStaleRequest(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.mustLink(u.owner, "alice")
	// The provider's clock is ten minutes behind: its token (5 minutes) expired before it arrives.
	q := u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: "alice"})
	u.op.SetClock(func() time.Time { return u.clock.Now().Add(-10 * time.Minute) })
	_, err := u.complete(q)
	u.refusedFor(t, err, "exp")
	u.op.SetClock(u.clock.Now)
	// A round trip older than five minutes is refused (the state expired).
	q = u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: "alice"})
	u.clock.Advance(upstream.RequestTTL + time.Second)
	_, err = u.complete(q)
	u.refusedFor(t, err, "unknown, reused or expired state")
}

func TestUpstreamCallbackBinding(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.mustLink(u.owner, "alice")
	begin := func() map[string]string {
		return u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
			fakes.OIDCLogin{Subject: "alice"})
	}
	// Without the binder cookie (another browser), or with another one: refused.
	q := begin()
	_, err := u.up.CompleteRequest(u.ctx, q, "")
	u.refusedFor(t, err, "binder")
	q = begin()
	_, err = u.up.CompleteRequest(u.ctx, q, upstream.NewBinder())
	code(t, err, problem.UpstreamAuthFailed)
	// A state is single use.
	q = begin()
	if _, err := u.complete(q); err != nil {
		t.Fatal(err)
	}
	_, err = u.complete(q)
	u.refusedFor(t, err, "unknown, reused or expired state")
	// Two tabs of one browser: both begun before either returns, both complete (one binder, set once).
	q1, q2 := begin(), begin()
	if _, err := u.complete(q2); err != nil {
		t.Fatal(err)
	}
	if _, err := u.complete(q1); err != nil {
		t.Fatal(err)
	}
	// The provider's error answer is refused; so is a state renamed to another provider.
	q = begin()
	q["state"] = "idp_aaaaaaaaaaaaaaaaaaaaaaaaaa" + q["state"][strings.Index(q["state"], "."):]
	_, err = u.complete(q)
	u.refusedFor(t, err, "unknown, reused or expired state")
}

func TestUpstreamIssParameter(t *testing.T) {
	u := newUpWorld(t, upOpts{fake: fakes.OIDCOptions{IssParameter: true}})
	u.mustLink(u.owner, "alice")
	q := u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: "alice"})
	if q["iss"] != u.op.Issuer {
		t.Fatalf("no iss parameter: %v", q)
	}
	// Mix-up: the response names another issuer, or none though the provider advertises it.
	q["iss"] = u.op.OtherHost
	_, err := u.complete(q)
	u.refusedFor(t, err, "iss parameter")
	q = u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: "alice"})
	delete(q, "iss")
	_, err = u.complete(q)
	u.refusedFor(t, err, "iss parameter")
}

func TestUpstreamAuthorizationRequest(t *testing.T) {
	u := newUpWorld(t, upOpts{promptLogin: true, offline: true})
	red, err := u.up.BeginFor(u.ctx, upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Workspace: u.wsp,
		Purpose: core.UpstreamSignIn}, ReturnTo: "/"})
	if err != nil {
		t.Fatal(err)
	}
	pu, _ := url.Parse(red.URL)
	q := pu.Query()
	for k, want := range map[string]string{"response_type": "code", "response_mode": "query", "code_challenge_method": "S256",
		"prompt": "login", "client_id": upClientID, "redirect_uri": origin + upstream.CallbackPath} {
		if q.Get(k) != want {
			t.Fatalf("%s = %q, want %q (%s)", k, q.Get(k), want, red.URL)
		}
	}
	if !strings.HasPrefix(q.Get("state"), string(u.idp)+".") || q.Get("nonce") == "" || len(q.Get("code_challenge")) != 43 ||
		!strings.Contains(q.Get("scope"), "offline_access") || red.SetBinder == "" {
		t.Fatalf("authorization request %s", red.URL)
	}
	// The binder is set only when the browser has none.
	again, err := u.up.BeginFor(u.ctx, upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Workspace: u.wsp,
		Purpose: core.UpstreamSignIn, Binder: red.SetBinder}, ReturnTo: "/"})
	if err != nil || again.SetBinder != "" {
		t.Fatalf("binder set again: %v %v", again.SetBinder, err)
	}
	// A form_post answer never reaches the gateway as a query response: the fake answers a page, not a redirect.
	u.op.Inject(fakes.FaultFormPost)
	u.op.SignIn(fakes.OIDCLogin{Subject: "alice"})
	if _, err := u.authorize(again); err == nil {
		t.Fatal("form_post answered a redirect")
	}
	// With signin_prompt_login, a sign-in whose auth_time predates the request is refused.
	u.mustLink(u.owner, "alice")
	q2 := u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: "alice", AuthTime: u.clock.Now().Add(-time.Hour)})
	_, err = u.complete(q2)
	u.refusedFor(t, err, "no fresh authentication")
}

func TestUpstreamDiscoveryAndHosts(t *testing.T) {
	t.Run("private network refused unless allowed", func(t *testing.T) {
		newUpWorld(t, upOpts{noPrivate: true})
	})
	t.Run("discovery issuer differs", func(t *testing.T) {
		u := newUpWorld(t, upOpts{})
		u.op.Inject(fakes.FaultDiscoveryIssuer)
		_, _, err := u.up.Test(u.ctx, u.idp)
		code(t, err, problem.UpstreamAuthFailed)
	})
	t.Run("jwks cross-host redirect", func(t *testing.T) {
		u := newUpWorld(t, upOpts{})
		u.op.Inject(fakes.FaultJWKSRedirect)
		_, _, err := u.up.Test(u.ctx, u.idp)
		code(t, err, problem.UpstreamUnavailable)
	})
	t.Run("endpoints on a second host work once pinned", func(t *testing.T) {
		u := newUpWorld(t, upOpts{fake: fakes.OIDCOptions{EndpointsOnOtherHost: true}})
		p, err := u.up.Provider(u.ctx, u.idp)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Hosts) != 2 {
			t.Fatalf("hosts %v", p.Hosts)
		}
		u.mustLink(u.owner, "alice")
		if _, err := u.signIn("alice"); err != nil {
			t.Fatal(err)
		}
	})
}

func TestUpstreamHostsChangeNeedsAcceptance(t *testing.T) {
	u := newUpWorld(t, upOpts{fake: fakes.OIDCOptions{EndpointsOnOtherHost: true}})
	u.mustLink(u.owner, "alice")
	p, err := u.up.Provider(u.ctx, u.idp)
	if err != nil {
		t.Fatal(err)
	}
	// As if the provider was pinned when its endpoints were on the issuer's host, and has moved them since: a fresh
	// discovery document naming the second host is refused, and logged.
	u.admin(`UPDATE identity_providers SET allowed_hosts = $1 WHERE id = $2`,
		hostsOf(t, u.op.Issuer), string(u.idp))
	u.restartRP()
	_, _, err = u.up.Test(u.ctx, u.idp)
	code(t, err, problem.UpstreamHostsChanged)
	refused := u.events(audit.EventUpstreamHostsChanged)
	if len(refused) == 0 || refused[0].Fields["result"] != "refused" {
		t.Fatalf("upstream.hosts_changed %s", dump(refused))
	}
	// Sign-in is refused until an admin accepts the new list.
	_, err = u.up.BeginFor(u.ctx, upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Workspace: u.wsp,
		Purpose: core.UpstreamSignIn}, ReturnTo: "/"})
	code(t, err, problem.UpstreamHostsChanged)
	// A wrong list is refused; the document's list needs a step-up, then is accepted.
	in := upstream.ProviderInput{Issuer: p.Issuer, ClientID: p.ClientID, ClientAuth: p.ClientAuth,
		AcceptHosts: []string{"evil.example"}}
	_, err = u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{By: u.owner, StepUp: true})
	code(t, err, problem.UpstreamHostsChanged)
	in.AcceptHosts = p.Hosts
	_, err = u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{By: u.owner})
	code(t, err, problem.StepUpRequired)
	// Accepting hosts weakens what the provider must prove: through the API it waits for a second owner or admin,
	// and this workspace has one (host_only); the host accepts them.
	_, err = u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{By: u.owner, StepUp: true})
	code(t, err, problem.HostOnly)
	if _, err := u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{By: u.owner, Host: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := u.signIn("alice"); err != nil {
		t.Fatal(err)
	}
}

// restartRP rebuilds the relying party (a restarted gateway: nothing cached).
func (u *upWorld) restartRP() { u.restartRPWith(u.op.CA.Pool) }

// restartRPWith restarts the relying party trusting roots.
func (u *upWorld) restartRPWith(roots *x509.CertPool) {
	u.t.Helper()
	dir, err := authn.NewDirectory(u.store, u.idn, "", nil)
	if err != nil {
		u.t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(u.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if u.up, err = upstream.New(upstream.Config{Workspace: u.wsp, Store: u.store, Keys: u.keys, Audit: u.audit,
		PublicOrigin: origin, Confirmer: u.conf, Passkeys: dir, RootCAs: roots, Clock: u.clock, Log: log}); err != nil {
		u.t.Fatal(err)
	}
	cfg := u.config(true)
	cfg.Upstream, cfg.Confirmer = u.up, u.conf
	if u.svc, err = authn.New(cfg); err != nil {
		u.t.Fatal(err)
	}
}

// grants describes a session's grants: their number, and whether one is method idp naming the provider here.
func (u *upWorld) grants(session string) string {
	u.t.Helper()
	f := team.New(u.t, u.db)
	all := f.Count(`SELECT count(*) FROM `+u.ident("session_grants")+` WHERE session_id = $1`, session)
	idp := f.Count(`SELECT count(*) FROM `+u.ident("session_grants")+` WHERE session_id = $1 AND method = 'idp'
		AND idp_id = $2 AND workspace_id = $3`, session, string(u.idp), string(u.wsp))
	return fmt.Sprintf("%d %d", all, idp)
}

func hostsOf(t *testing.T, urls ...string) []string {
	t.Helper()
	var out []string
	for _, s := range urls {
		pu, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pu.Host)
	}
	return out
}

func TestUpstreamSecondProviderConflicts(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	_, err := u.up.Create(u.ctx, upstream.ProviderInput{Issuer: u.op.Issuer, ClientID: "other",
		ClientAuth: upstream.ClientSecretBasic, ClientSecret: ptr("x"), AllowPrivateNetwork: ptr(true)},
		upstream.ChangeOptions{By: u.owner, StepUp: true})
	code(t, err, problem.Conflict)
	_, err = u.up.Create(u.ctx, upstream.ProviderInput{Issuer: u.op.Issuer, ClientID: "other",
		ClientAuth: upstream.ClientSecretBasic, ClientSecret: ptr("x")}, upstream.ChangeOptions{By: u.owner})
	code(t, err, problem.StepUpRequired)
}

func TestUpstreamPasskeyFromIdPSessionHasIdPProvenance(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.mustEnrol() // the owner's account passkey gives the step-up
	u.mustLink(u.owner, "alice")
	si, err := u.signIn("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, err := u.auth(si.Cookie)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := u.svc.AddPasskeyOptions(u.ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	phone := webauthntest.New(origin, rpID, webauthntest.Ed25519)
	resp, err := phone.Register(opts.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	add := core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "phone", Credential: resp}
	if _, err := u.svc.AddPasskey(u.ctx, p, add, u.ownStepUp(p, addReq(add))); err != nil {
		t.Fatal(err)
	}
	reg := u.events(authn.EventPasskeyRegistered)
	if last := reg[len(reg)-1]; last.Fields["provenance"] != string(core.ProvenanceIdP) {
		t.Fatalf("passkey.registered %s", dump(last))
	}
	if n := team.New(t, u.db).Count(`SELECT count(*) FROM `+u.ident("account_passkeys")+` WHERE name = 'phone'
		AND provenance = 'idp' AND idp_workspace = $1`, string(u.wsp)); n != 1 {
		t.Fatalf("%d idp passkeys", n)
	}
}

func TestUpstreamLinkBySignedInUserNeedsTheConfirmation(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	si := u.mustEnrol()
	p, err := u.auth(si.Cookie)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := u.conf.Create(u.ctx, p, core.ConfirmLink, string(u.idp), upstream.LinkBound(u.wsp, u.idp, u.owner), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	begin := func() map[string]string {
		return u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamLink, Challenge: ch.ID},
			User: u.owner, Session: p.WebSession}, fakes.OIDCLogin{Subject: "alice"})
	}
	// Unconfirmed: refused, and no link.
	_, err = u.complete(begin())
	code(t, err, problem.Unauthenticated)
	u.conf.Confirm(ch.ID, core.ConfirmEvidence{Kind: evidence.KindWebAuthn})
	got, err := u.complete(begin())
	if err != nil || got != nil {
		t.Fatalf("link: %v %v", got, err)
	}
	links, err := u.up.Links(u.ctx, u.owner)
	if err != nil || len(links) != 1 || links[0].Subject != "alice" {
		t.Fatalf("links %v %v", links, err)
	}
	if _, err := u.signIn("alice"); err != nil {
		t.Fatal(err)
	}
}

func TestUpstreamUnlinkNeverTheLastWayIn(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	bob, _ := u.member("bob")
	u.mustLink(bob, "bob")
	links, err := u.up.Links(u.ctx, bob)
	if err != nil || len(links) != 1 {
		t.Fatal(links, err)
	}
	err = u.up.Unlink(u.ctx, bob, links[0].ID)
	code(t, err, problem.Conflict)
	// With a passkey too, the link may go.
	u.mustLink(u.owner, "alice")
	u.mustEnrol()
	own, _ := u.up.Links(u.ctx, u.owner)
	if err := u.up.Unlink(u.ctx, u.owner, own[0].ID); err != nil {
		t.Fatal(err)
	}
	if ev := u.events(audit.EventUpstreamUnlinked); len(ev) != 1 || ev[0].Fields["sub"] != "alice" {
		t.Fatalf("upstream.unlinked %s", dump(ev))
	}
	_, err = u.signIn("alice")
	code(t, err, problem.Unauthenticated)
	// Removing the provider is refused while it is bob's only way in.
	err = u.up.Delete(u.ctx, u.idp, upstream.ChangeOptions{By: u.owner, StepUp: true})
	code(t, err, problem.Conflict)
}

func TestUpstreamRecheck(t *testing.T) {
	t.Run("within the interval nobody asks the provider", func(t *testing.T) {
		u := newUpWorld(t, upOpts{offline: true})
		bob, _ := u.member("bob")
		si := u.mustLink(bob, "bob")
		if _, err := u.auth(si.Cookie); err != nil {
			t.Fatal(err)
		}
		u.op.Inject(fakes.FaultInvalidGrant)
		u.clock.Advance(30 * time.Minute)
		if _, err := u.auth(si.Cookie); err != nil {
			t.Fatal(err)
		}
		u.clock.Advance(31 * time.Minute)
		_, err := u.auth(si.Cookie)
		code(t, err, problem.Unauthenticated)
	})
	for _, f := range []fakes.OIDCFault{fakes.FaultServerError, fakes.FaultUnavailable} {
		t.Run(string(f)+" disables nobody", func(t *testing.T) {
			u := newUpWorld(t, upOpts{offline: true})
			bob, _ := u.member("bob")
			si := u.mustLink(bob, "bob")
			u.clock.Advance(61 * time.Minute)
			u.op.Inject(f)
			_, err := u.up.Recheck(u.ctx, u.wsp, bob)
			code(t, err, problem.UpstreamUnavailable)
			if len(u.events("upstream.reauth_required")) != 0 {
				t.Fatal("a fresh sign-in required on an unavailable provider")
			}
			// The session's requests answer upstream_unavailable (retry later) until the provider answers again.
			_, err = u.auth(si.Cookie)
			code(t, err, problem.UpstreamUnavailable)
			u.clock.Advance(time.Minute)
			if _, err := u.auth(si.Cookie); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("without a refresh token, a fresh sign-in every 7 days", func(t *testing.T) {
		u := newUpWorld(t, upOpts{})
		bob, _ := u.member("bob")
		u.mustLink(bob, "bob")
		u.clock.Advance(6 * 24 * time.Hour)
		if _, err := u.up.Recheck(u.ctx, u.wsp, bob); err != nil {
			t.Fatal(err)
		}
		u.clock.Advance(24*time.Hour + time.Minute)
		_, err := u.up.Recheck(u.ctx, u.wsp, bob)
		code(t, err, problem.UpstreamAuthFailed)
		// A fresh sign-in at the provider restarts the 7 days.
		if _, err := u.signIn("bob"); err != nil {
			t.Fatal(err)
		}
		if _, err := u.up.Recheck(u.ctx, u.wsp, bob); err != nil {
			t.Fatal(err)
		}
	})
}

// A gateway holds the providers of its own workspace only. In another one a user without a link refreshes as at home; a
// linked user's refresh fails as an unavailable provider does, neither passing unasked nor ending the sign-in.
func TestUpstreamRecheckInAnotherWorkspace(t *testing.T) {
	u := newUpWorld(t, upOpts{offline: true})
	bob, _ := u.member("bob")
	u.mustLink(bob, "bob")
	dir, err := authn.NewDirectory(u.store, u.idn, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, err := upstream.New(upstream.Config{Workspace: core.WorkspaceID(ids.New(ids.PrefixWorkspace)), Store: u.store,
		Keys: u.keys, Audit: u.audit, PublicOrigin: origin, Confirmer: u.conf, Passkeys: dir, RootCAs: u.op.CA.Pool, Clock: u.clock})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := elsewhere.Recheck(u.ctx, u.wsp, u.owner); err != nil || r.Unavailable {
		t.Fatalf("a user without a link: %+v %v", r, err)
	}
	r, err := elsewhere.Recheck(u.ctx, u.wsp, bob)
	code(t, err, problem.UpstreamUnavailable)
	if !r.Unavailable || len(u.events("upstream.reauth_required")) != 0 {
		t.Fatalf("a linked user: %+v", r)
	}
}

func TestUpstreamSignOutEndsTheProviderSession(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	u.mustLink(u.owner, "alice")
	si, err := u.signIn("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, err := u.auth(si.Cookie)
	if err != nil {
		t.Fatal(err)
	}
	// While the provider remembers alice, a silent authorization signs her in.
	u.op.Inject(fakes.FaultSilentSignIn)
	if _, err := u.complete(u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{})); err != nil {
		t.Fatal(err)
	}
	if err := u.svc.SignOut(u.ctx, p, false); err != nil {
		t.Fatal(err)
	}
	end, err := u.up.EndSessionURL(u.ctx, p.WebSession)
	if err != nil || !strings.Contains(end, "id_token_hint=") {
		t.Fatalf("end session %q %v", end, err)
	}
	resp, err := u.op.Client().Get(end)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != origin+"/" {
		t.Fatalf("post-logout redirect %q", loc)
	}
	// The next sign-in needs a fresh authentication at the provider: a silent one is refused.
	u.op.Inject(fakes.FaultSilentSignIn)
	_, err = u.complete(u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{}))
	u.refusedFor(t, err, "provider error login_required")
	// The ID token is kept once.
	if again, _ := u.up.EndSessionURL(u.ctx, p.WebSession); again != "" {
		t.Fatal("end session URL twice")
	}
}

func TestUpstreamSecretsStayOutOfLogsAndAudit(t *testing.T) {
	u := newUpWorld(t, upOpts{offline: true})
	u.mustLink(u.owner, "alice")
	var idTokens []string
	for range 2 {
		q := u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
			fakes.OIDCLogin{Subject: "alice"})
		res, err := u.up.CompleteRequest(u.ctx, q, u.binder)
		if err != nil {
			t.Fatal(err)
		}
		idTokens = append(idTokens, res.IDToken)
		if _, err := u.svc.CompleteUpstream(u.ctx, res, u.client); err != nil {
			t.Fatal(err)
		}
	}
	// A refused one too.
	q := u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
		fakes.OIDCLogin{Subject: "alice"})
	u.op.Inject(fakes.FaultWrongNonce)
	_, _ = u.complete(q)
	all := dump(u.audit.Entries()) + u.log.String()
	for _, canary := range append(idTokens, upSecret, base64.StdEncoding.EncodeToString([]byte(upClientID+":"+upSecret))) {
		sig := canary
		if i := strings.LastIndex(canary, "."); i > 0 {
			sig = canary[i+1:] // a token's signature alone is enough to tell
		}
		if strings.Contains(all, sig) {
			t.Fatalf("a secret reached the logs or the audit log: %.20s…", sig)
		}
	}
}

// acr_any and amr_any hold confirmations only (the confirm package's tests): how strongly people sign in, or link, is
// the provider's policy. A sign-in or a link with any acr and amr, or none (a provider sends no amr for a federated
// sign-in), is accepted.
func TestUpstreamACRAndAMRDoNotHoldSignIns(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	p, err := u.up.Provider(u.ctx, u.idp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.up.Update(u.ctx, u.idp, upstream.ProviderInput{Issuer: p.Issuer, ClientID: p.ClientID,
		ClientAuth: p.ClientAuth, ACRAny: &[]string{"gold"}, AMRAny: &[]string{"hwk"}},
		upstream.ChangeOptions{By: u.owner, StepUp: true}); err != nil {
		t.Fatal(err)
	}
	u.mustLink(u.owner, "alice")
	signIn := func(acr string, amr ...string) error {
		_, err := u.complete(u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}},
			fakes.OIDCLogin{Subject: "alice", ACR: acr, AMR: amr}))
		return err
	}
	for _, c := range []struct {
		acr string
		amr []string
	}{{"silver", []string{"hwk"}}, {"gold", []string{"pwd"}}, {"", nil}} {
		if err := signIn(c.acr, c.amr...); err != nil {
			t.Fatalf("a sign-in with acr %q and amr %v: %v", c.acr, c.amr, err)
		}
	}
}

// The private_key_jwt key kelso makes is of a type the provider takes (token_endpoint_auth_signing_alg_values_supported,
// kelso's preference first), and RS256 for a provider that lists none: a provider that takes only RS256 assertions
// works without an import.
func TestUpstreamClientKeyFollowsTheProvider(t *testing.T) {
	for _, c := range []struct {
		listed []string
		alg    string
	}{
		{nil, "EdDSA"}, // the fake's default list: ES256, EdDSA
		{[]string{"RS256"}, "RS256"},
		{[]string{"PS256", "RS256"}, "PS256"},
		{[]string{"ES256", "RS256"}, "ES256"},
		{[]string{}, "RS256"},
	} {
		t.Run(c.alg+strings.Join(c.listed, ","), func(t *testing.T) {
			u := newUpWorld(t, upOpts{auth: upstream.PrivateKeyJWT, fake: fakes.OIDCOptions{ClientAssertionAlgs: c.listed}})
			p, err := u.up.Provider(u.ctx, u.idp)
			if err != nil {
				t.Fatal(err)
			}
			var jwk struct{ Alg, Kid string }
			if err := json.Unmarshal(p.Settings.ClientJWK, &jwk); err != nil || jwk.Alg != c.alg || jwk.Kid != string(u.idp) {
				t.Fatalf("client jwk %s", p.Settings.ClientJWK)
			}
			u.mustLink(u.owner, "alice")
			if _, err := u.signIn("alice"); err != nil {
				t.Fatal(err)
			}
		})
	}
	// A provider that takes none of kelso's algorithms can't be added with private_key_jwt.
	w := newWorld(t)
	op := fakes.StartOIDC(t, fakes.OIDCOptions{ClientAssertionAlgs: []string{"HS256"}})
	up, err := upstream.New(upstream.Config{Workspace: w.wsp, Store: w.store, Keys: w.keys, Audit: w.audit,
		PublicOrigin: origin, Confirmer: &corefakes.Confirmer{Clock: w.clock}, RootCAs: op.CA.Pool, Clock: w.clock})
	if err != nil {
		t.Fatal(err)
	}
	_, err = up.Create(w.ctx, upstream.ProviderInput{Issuer: op.Issuer, ClientID: upClientID, ClientAuth: upstream.PrivateKeyJWT,
		AllowPrivateNetwork: ptr(true)}, upstream.ChangeOptions{By: w.owner, Host: true})
	code(t, err, problem.InvalidInput)
}

// An admin imports a private_key_jwt key the provider made (some providers take no other), with the kid the provider
// named: assertions are signed with it under that kid. The key is never shown back, and a key of a type the provider
// doesn't list, or not a private key, is refused.
func TestUpstreamClientKeyImport(t *testing.T) {
	u := newUpWorld(t, upOpts{auth: upstream.PrivateKeyJWT, fake: fakes.OIDCOptions{ClientAssertionAlgs: []string{"RS256"}}})
	u.mustLink(u.owner, "alice")
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rk)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	p, err := u.up.Provider(u.ctx, u.idp)
	if err != nil {
		t.Fatal(err)
	}
	set := func(key, kid string) (upstream.Provider, error) {
		in := upstream.ProviderInput{Issuer: p.Issuer, ClientID: p.ClientID, ClientAuth: p.ClientAuth, ClientKey: &key}
		if kid != "" {
			in.ClientKeyID = &kid
		}
		return u.up.Update(u.ctx, u.idp, in, upstream.ChangeOptions{By: u.owner, StepUp: true})
	}
	// Without a step-up the import is refused: it changes who kelso is at the provider.
	key := pemKey
	_, err = u.up.Update(u.ctx, u.idp, upstream.ProviderInput{Issuer: p.Issuer, ClientID: p.ClientID, ClientAuth: p.ClientAuth,
		ClientKey: &key}, upstream.ChangeOptions{By: u.owner})
	code(t, err, problem.StepUpRequired)
	got, err := set(pemKey, "provider-made-1")
	if err != nil {
		t.Fatal(err)
	}
	var jwk struct{ Alg, Kid, Kty string }
	if err := json.Unmarshal(got.Settings.ClientJWK, &jwk); err != nil || jwk.Alg != "RS256" || jwk.Kid != "provider-made-1" || jwk.Kty != "RSA" {
		t.Fatalf("client jwk %s", got.Settings.ClientJWK)
	}
	if strings.Contains(string(got.Settings.ClientJWK), `"d"`) {
		t.Fatal("the private key is shown back")
	}
	// The provider knows the imported key under its own kid.
	u.op.Register(fakes.OIDCClient{ID: upClientID, PublicKey: &rk.PublicKey, KeyID: "provider-made-1",
		RedirectURIs: []string{u.up.RedirectURI()}})
	if _, err := u.signIn("alice"); err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err = x509.MarshalPKCS8PrivateKey(ek)
	if err != nil {
		t.Fatal(err)
	}
	_, err = set(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "")
	code(t, err, problem.InvalidInput) // ES256 isn't listed
	_, err = set("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", "")
	code(t, err, problem.InvalidInput)
}

// extra_scopes are asked for at the provider beside openid; changing them is a widening (a step-up through the API),
// and a scope kelso asks for itself is refused.
func TestUpstreamExtraScopes(t *testing.T) {
	u := newUpWorld(t, upOpts{offline: true})
	p, err := u.up.Provider(u.ctx, u.idp)
	if err != nil {
		t.Fatal(err)
	}
	in := func(scopes ...string) upstream.ProviderInput {
		return upstream.ProviderInput{Issuer: p.Issuer, ClientID: p.ClientID, ClientAuth: p.ClientAuth, ExtraScopes: &scopes}
	}
	_, err = u.up.Update(u.ctx, u.idp, in("urn:example:org:id:42"), upstream.ChangeOptions{By: u.owner})
	code(t, err, problem.StepUpRequired)
	_, err = u.up.Update(u.ctx, u.idp, in("offline_access"), upstream.ChangeOptions{By: u.owner, Host: true})
	code(t, err, problem.InvalidInput)
	got, err := u.up.Update(u.ctx, u.idp, in("urn:example:org:id:42"), upstream.ChangeOptions{By: u.owner, Host: true})
	if err != nil || strings.Join(got.Settings.ExtraScopes, " ") != "urn:example:org:id:42" {
		t.Fatalf("%v %v", got.Settings.ExtraScopes, err)
	}
	red, err := u.up.BeginFor(u.ctx, upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Workspace: u.wsp,
		Purpose: core.UpstreamSignIn}, ReturnTo: "/"})
	if err != nil {
		t.Fatal(err)
	}
	loc, err := url.Parse(red.URL)
	if err != nil || loc.Query().Get("scope") != "openid offline_access urn:example:org:id:42" {
		t.Fatalf("authorization URL %s", red.URL)
	}
	u.mustLink(u.owner, "alice")
	if _, err := u.signIn("alice"); err != nil {
		t.Fatal(err)
	}
}
