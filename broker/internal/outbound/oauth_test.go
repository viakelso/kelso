package outbound_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func refusal(err error) string { return grant.RefusalCode(err) }

// The acceptance test: OAuth with PKCE through the fake authorization server, then a call with the new token.
func TestOAuthWithPKCE(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(b.AuthorizeURL)
	q := u.Query()
	parts := strings.Split(b.State, ".")
	switch {
	case u.Host != fakes.HostOAuth || q.Get("response_type") != "code" || q.Get("client_id") != fakes.GitHubClient.ID:
		t.Fatalf("authorize url %s", b.AuthorizeURL)
	case q.Get("redirect_uri") != redirectURI || q.Get("state") != b.State || q.Get("scope") != "read:org repo":
		t.Fatalf("authorize url %s", b.AuthorizeURL)
	case q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43:
		t.Fatal("no PKCE S256 challenge")
	case len(parts) != 3 || parts[0] != w.brokerID || parts[1] != con || len(parts[2]) < 22:
		t.Fatalf("state %q is not <broker>.<connection>.<random>", b.State)
	case strings.Contains(b.AuthorizeURL, fakes.GitHubClient.Secret):
		t.Fatal("the client secret is in the authorize url")
	}
	code, st := w.consent(b.AuthorizeURL)
	c, err := w.oauth.Complete(w.ctx, con, "", st, code, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Account.ID != strconv.Itoa(fakes.GitHubUserID) || c.ClientID != fakes.GitHubClient.ID || c.Expires.IsZero() {
		t.Fatalf("committed %+v", c)
	}
	cred, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil || cred.Kind != store.KindOAuth2 {
		t.Fatalf("stored %v %v", cred, err)
	}
	tokens, err := oauth.DecodeTokens(cred.SecretUnsent())
	if err != nil || len(tokens.Refresh) == 0 {
		t.Fatal("tokens not stored with a refresh token")
	}
	if !tokens.IssuedHere {
		t.Fatal("the code exchange did not record its issuance provenance")
	}
	tr := w.env.Requests(fakes.HostOAuth)
	form, _ := url.ParseQuery(string(tr[len(tr)-1].Body))
	if form.Get("code_verifier") == "" || form.Get("redirect_uri") != redirectURI || form.Get("client_id") != fakes.GitHubClient.ID {
		t.Fatalf("token request form keys %v", slices.Collect(func(yield func(string) bool) {
			for k := range form {
				if !yield(k) {
					return
				}
			}
		}))
	}
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
	reqs := w.env.Requests(fakes.HostGitHubAPI)
	if reqs[len(reqs)-1].Header.Get("Authorization") != "Bearer "+string(tokens.Access) {
		t.Fatal("the OAuth access token was not injected")
	}
	// The state is consumed.
	if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusal(err) != grant.RefusalOAuthStateUnknown {
		t.Fatalf("reused state: %v", err)
	}
}

func TestOAuthStateRules(t *testing.T) {
	w := newWorld(t)
	a := w.connection("github", false)
	b := w.connection("github", true)
	w.app(a, fakes.GitHubClient)
	w.app(b, fakes.GitHubClient)
	begun, err := w.oauth.Begin(w.ctx, a, "", nil, "", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	// A state for another connection is unknown there, and consumed.
	if _, err := w.oauth.Complete(w.ctx, b, "", begun.State, "code_x", ""); refusal(err) != grant.RefusalOAuthStateUnknown {
		t.Fatalf("other connection: %v", err)
	}
	if _, err := w.oauth.Complete(w.ctx, a, "", begun.State, "code_x", ""); refusal(err) != grant.RefusalOAuthStateUnknown {
		t.Fatalf("consumed: %v", err)
	}
	if _, err := w.oauth.Complete(w.ctx, a, "", "brk_x.con_y.zzz", "code_x", ""); refusal(err) != grant.RefusalOAuthStateUnknown {
		t.Fatalf("unknown: %v", err)
	}
	// Expired.
	now := time.Now()
	m, _ := oauth.New(oauth.Config{State: w.state, BrokerID: w.brokerID, RedirectURI: redirectURI,
		HTTP: http.DefaultClient, Now: func() time.Time { return now }})
	begun, err = m.Begin(w.ctx, a, "", nil, "", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(oauth.StateTTL)
	if _, err := m.Complete(w.ctx, a, "", begun.State, "code_x", ""); refusal(err) != grant.RefusalOAuthStateUnknown {
		t.Fatalf("expired: %v", err)
	}
	if n := len(w.env.Requests(fakes.HostOAuth)); n != 0 {
		t.Fatalf("%d token requests for refused states", n)
	}
	// Begin refusals.
	c := w.connection("github", true)
	if _, err := w.oauth.Begin(w.ctx, c, "", nil, "", state.SourceTunnel); refusal(err) != grant.RefusalChangeRequired {
		t.Fatalf("no app: %v", err)
	}
	if _, err := w.oauth.Begin(w.ctx, a, "", []string{"admin:org"}, "", state.SourceTunnel); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("scope: %v", err)
	}
	for _, slot := range []string{brokerlocal.SlotApp, brokerlocal.SlotOAuth, "nope"} {
		if _, err := w.oauth.Begin(w.ctx, a, slot, nil, "", state.SourceTunnel); refusal(err) != grant.RefusalRequestMismatch {
			t.Fatalf("slot %s: %v", slot, err)
		}
	}
	for i := 0; ; i++ {
		if _, err := w.oauth.Begin(w.ctx, a, "", nil, "", state.SourceTunnel); err != nil {
			if refusal(err) != grant.RefusalRateLimited || i < oauth.MaxPendingPerConnection-2 {
				t.Fatalf("pending bound after %d: %v", i, err)
			}
			break
		}
	}
}

// Google issues a refresh token only with access_type=offline (and again only with prompt=consent): the broker adds
// the manifest's allowed authorize parameters and never lets one replace its own.
func TestOAuthAuthorizeParams(t *testing.T) {
	w := newWorld(t)
	con := w.connection("google", false)
	w.app(con, fakes.GoogleClient)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.ParseQuery(strings.SplitN(b.AuthorizeURL, "?", 2)[1])
	if q.Get("access_type") != "offline" || q.Get("prompt") != "consent" {
		t.Fatalf("authorize params missing: %s", b.AuthorizeURL)
	}
	if q.Get("redirect_uri") != redirectURI || q.Has("include_granted_scopes") || len(q["redirect_uri"]) != 1 {
		t.Fatalf("manifest parameters replaced or widened: %s", b.AuthorizeURL)
	}
	code, st := w.consent(b.AuthorizeURL)
	c, err := w.oauth.Complete(w.ctx, con, "", st, code, "")
	if err != nil || c.Account.ID != strings.ToLower(fakes.GmailAddress) {
		t.Fatalf("%+v %v", c, err)
	}
}

// A refused exchange is refused by its cause, from the token endpoint's error code only (06 OAuth apps: Errors the
// setup wizard explains): GitHub answers HTTP 200 with an error field, Slack ok:false, RFC 6749 servers 400 or 401.
// The client (a wrong secret, a bare 401), the redirect URI and the code each have their code; anything else is
// upstream_error. Nothing is stored.
func TestOAuthRefusedExchange(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   string
	}{
		{http.StatusOK, `{"error":"bad_verification_code","error_description":"x"}`, grant.RefusalOAuthCodeRejected},
		{http.StatusOK, `{"ok":false,"error":"invalid_code"}`, grant.RefusalOAuthCodeRejected},
		{http.StatusBadRequest, `{"error":"invalid_grant"}`, grant.RefusalOAuthCodeRejected},
		{http.StatusOK, `{"error":"incorrect_client_credentials"}`, grant.RefusalOAuthClientRejected},
		{http.StatusOK, `{"ok":false,"error":"bad_client_secret"}`, grant.RefusalOAuthClientRejected},
		{http.StatusUnauthorized, `{"error":"invalid_client"}`, grant.RefusalOAuthClientRejected},
		{http.StatusUnauthorized, `{}`, grant.RefusalOAuthClientRejected},
		{http.StatusOK, `{"error":"redirect_uri_mismatch","error_description":"<script>"}`, grant.RefusalOAuthRedirectMismatch},
		{http.StatusOK, `{"ok":false,"error":"bad_redirect_uri"}`, grant.RefusalOAuthRedirectMismatch},
		{http.StatusOK, `{"token_type":"bearer"}`, grant.RefusalUpstreamError},
		{http.StatusOK, `{"error":"temporarily_unavailable"}`, grant.RefusalUpstreamError},
		{http.StatusBadRequest, `{}`, grant.RefusalUpstreamError},
		{http.StatusBadGateway, `bad gateway`, grant.RefusalUpstreamError},
	} {
		w := newWorld(t)
		con := w.connection("github", false)
		w.app(con, fakes.GitHubClient)
		b, _ := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
		code, st := w.consent(b.AuthorizeURL)
		w.env.Inject(fakes.HostOAuth, fakes.Fault{Status: tc.status, Body: tc.body})
		if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusal(err) != tc.want {
			t.Fatalf("%d %s: %v, want %s", tc.status, tc.body, err, tc.want)
		}
		if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault); err == nil {
			t.Fatalf("%s: a credential was stored", tc.body)
		}
	}
}

// The fake provider itself: a wrong client secret is oauth_client_rejected, as the setup wizard explains it.
func TestOAuthWrongClientSecret(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	wrong := fakes.GitHubClient
	wrong.Secret = "not-the-secret-0123456789"
	w.app(con, wrong)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusal(err) != grant.RefusalOAuthClientRejected {
		t.Fatalf("wrong secret: %v", err)
	}
}

// A code for an account another connection holds is refused (06 Account pin and the account index), so a gateway
// can't get a second connection to an account through a silent re-consent.
func TestOAuthAccountPinnedElsewhere(t *testing.T) {
	w := newWorld(t)
	first := w.connection("github", false)
	if _, err := w.token(first, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	second := w.connection("github", false)
	w.app(second, fakes.GitHubClient)
	b, _ := w.oauth.Begin(w.ctx, second, "", nil, "", state.SourceTunnel)
	code, st := w.consent(b.AuthorizeURL)
	if _, err := w.oauth.Complete(w.ctx, second, "", st, code, ""); refusal(err) != grant.RefusalAccountPinnedElsewhere {
		t.Fatalf("err = %v", err)
	}
	if _, err := w.st.Credential(w.ctx, second, brokerlocal.SlotDefault); err == nil {
		t.Fatal("stored")
	}
}

// Over the tunnel: oauth.begin and oauth.complete as credential grants through the executor.
func TestOAuthOverGrants(t *testing.T) {
	w := newWorld(t)
	// A connection within the creation cap: one the local operator made wider gets its first account locally.
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "github", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	con := rec.ID
	wideCon := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.app(wideCon, fakes.GitHubClient)
	execOn := func(con string, a *brokerv1.CredentialAction, sh []byte) *brokerv1.ExecResult {
		return w.credential(t, con, usrA, a, sh)
	}
	exec := func(a *brokerv1.CredentialAction, sh []byte) *brokerv1.ExecResult { return execOn(con, a, sh) }
	if r := execOn(wideCon, &brokerv1.CredentialAction{Op: state.OpOAuthBegin, Slot: "default"}, nil); r.GetRefusal() != brokerlocal.CodeWideningRequiresLocal {
		t.Fatalf("begin on an unpinned connection wider than the cap: %s %s", r.GetStatus(), r.GetRefusal())
	}
	r := exec(&brokerv1.CredentialAction{Op: state.OpOAuthBegin, Slot: "default"}, nil)
	if r.GetStatus() != brokerv1.ExecResult_OK || r.GetCredential().GetAuthorizeUrl() == "" || r.GetCredential().GetClientId() != fakes.GitHubClient.ID {
		t.Fatalf("begin: %s %s", r.GetStatus(), r.GetRefusal())
	}
	// Within the cap is about what the ceiling allows: allow_shared_account, outside the ceiling, doesn't widen it.
	shared, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "github", Major: 1, AllowSharedAccount: true})
	if err != nil {
		t.Fatal(err)
	}
	w.app(shared.ID, fakes.GitHubClient)
	if r := execOn(shared.ID, &brokerv1.CredentialAction{Op: state.OpOAuthBegin, Slot: "default"}, nil); r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("begin on a connection within the cap that allows a shared account: %s %s", r.GetStatus(), r.GetRefusal())
	}
	code, st := w.consent(r.GetCredential().GetAuthorizeUrl())
	sh := sha256.Sum256([]byte(st))
	// A grant for another state hash is refused at step 7, without touching the pending state.
	wrong := sha256.Sum256([]byte(st + "x"))
	if r := exec(&brokerv1.CredentialAction{Op: state.OpOAuthComplete, Slot: "default", OauthState: st, OauthCode: code}, wrong[:]); r.GetRefusal() != grant.RefusalStateMismatch {
		t.Fatalf("wrong sh: %s", r.GetRefusal())
	}
	r = exec(&brokerv1.CredentialAction{Op: state.OpOAuthComplete, Slot: "default", OauthState: st, OauthCode: code}, sh[:])
	if r.GetStatus() != brokerv1.ExecResult_OK || r.GetCredential().GetAccountId() != strconv.Itoa(fakes.GitHubUserID) {
		t.Fatalf("complete: %s %s", r.GetStatus(), r.GetRefusal())
	}
	canary.AssertAbsent(t, "credential result", []byte(r.String()))
}

// credential runs a credential action through the executor under a grant whose chain is rooted at root.
func (w *world) credential(t *testing.T, con, root string, a *brokerv1.CredentialAction, sh []byte) *brokerv1.ExecResult {
	t.Helper()
	return w.credentialFor(t, con, root, a, sh, "")
}

// credentialFor is credential with the consumer that the gateway signs.
func (w *world) credentialFor(t *testing.T, con, root string, a *brokerv1.CredentialAction, sh []byte, consumer string) *brokerv1.ExecResult {
	t.Helper()
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	ch, _ := grant.ChainHash(root)
	now := uint64(time.Now().Unix())
	g := grant.Grant{V: 1, Kid: w.gk.Kid, Iss: "https://kelso.example.org", Aud: w.brokerID, Wsp: workspace, Gid: gid,
		Iat: now, Exp: now + 60, Call: "call_c", Con: con,
		Act:   grant.Action{K: grant.ActionCredential, Op: a.GetOp(), Slot: cmp.Or(a.GetSlot(), "default"), Change: a.GetChangeId(), SH: sh, Consumer: consumer, Gen: a.GetGeneration()},
		Cls:   grant.Class{Kind: "write", Eff: []grant.Effect{}},
		Chain: grant.Chain{Root: root, Leaf: root, H: ch},
		Dec:   grant.Decision{Out: "allow", PV: bytes.Repeat([]byte{7}, 32), Rules: []string{}}}
	signed, err := grant.Sign(w.ctx, w.gk, g)
	if err != nil {
		t.Fatal(err)
	}
	return w.exec.Exec(w.ctx, &brokerv1.ExecRequest{ExecId: "c", Grant: signed,
		Action: &brokerv1.ExecRequest_Credential{Credential: a}}, nil).Frame
}

// A personal connection runs credential actions only under its owner's chains (14 Shared and personal
// connections). A gateway that signs a chain rooted at the broker itself gets nothing: the one exception is the
// oauth.complete of a flow the broker's local operator began, which the broker knows from the state it holds.
func TestOAuthPersonalBinding(t *testing.T) {
	w := newWorld(t)
	const usrB = "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "github", Major: 1,
		Scope: brokerlocal.ScopePersonal, Owner: usrB})
	if err != nil {
		t.Fatal(err)
	}
	con := rec.ID
	w.app(con, fakes.GitHubClient)
	for _, a := range []*brokerv1.CredentialAction{
		{Op: state.OpOAuthBegin, Slot: "default"},
		{Op: state.OpPut, Slot: "default", ChangeId: "chg_forged"},
	} {
		for _, root := range []string{w.brokerID, usrA} {
			if r := w.credential(t, con, root, a, nil); r.GetRefusal() != grant.RefusalCeilingDenied {
				t.Fatalf("%s rooted at %s on usrB's connection: %s %s", a.GetOp(), root, r.GetStatus(), r.GetRefusal())
			}
		}
	}

	// The owner begins a flow over the tunnel: the record (root_principals: [owner]) is within the creation cap.
	if r := w.credential(t, con, usrB, &brokerv1.CredentialAction{Op: state.OpOAuthBegin, Slot: "default"}, nil); r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("the owner's begin: %s %s", r.GetStatus(), r.GetRefusal())
	}
	// A flow begun over the tunnel can't be completed under the broker's root.
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	sh := sha256.Sum256([]byte(st))
	complete := &brokerv1.CredentialAction{Op: state.OpOAuthComplete, Slot: "default", OauthState: st, OauthCode: code}
	if r := w.credential(t, con, w.brokerID, complete, sh[:]); r.GetRefusal() != grant.RefusalCeilingDenied {
		t.Fatalf("a tunnel flow completed under the broker's root: %s %s", r.GetStatus(), r.GetRefusal())
	}

	// The local operator's flow completes, whatever chain the gateway's callback signs.
	b, err = w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st = w.consent(b.AuthorizeURL)
	sh = sha256.Sum256([]byte(st))
	complete = &brokerv1.CredentialAction{Op: state.OpOAuthComplete, Slot: "default", OauthState: st, OauthCode: code}
	if r := w.credential(t, con, w.brokerID, complete, sh[:]); r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("the local flow: %s %s", r.GetStatus(), r.GetRefusal())
	}
}

// refreshWorld connects a GitHub connection by OAuth whose first access token expires within the refresh skew.
func refreshWorld(t *testing.T) (*world, string) { return refreshWorldClock(t, nil) }

// refreshWorldClock is refreshWorld with the OAuth manager's clock now (nil: the real one).
func refreshWorldClock(t *testing.T, now func() time.Time) (*world, string) {
	w := newWorldClock(t, manifests(t), now)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.env.OAuth.AccessTTL = 30 * time.Second
	w.connectOAuth(con)
	w.env.OAuth.AccessTTL = time.Hour
	return w, con
}

func stored(t *testing.T, w *world, con string) (store.Credential, oauth.Tokens) {
	t.Helper()
	c, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil {
		t.Fatal(err)
	}
	tk, err := oauth.DecodeTokens(c.SecretUnsent())
	if err != nil {
		t.Fatal(err)
	}
	return c, tk
}

// GitHub OAuth apps offer two token modes, and the broker handles both without a setting: with "Expire user access
// tokens" off the token never expires and comes alone; with it on, it lasts eight hours and comes with a refresh token
// (and refresh_token_expires_in, which the broker ignores) that the broker uses before the token lapses.
func TestGitHubTokenModes(t *testing.T) {
	t.Run("non-expiring", func(t *testing.T) {
		w := newWorld(t)
		con := w.connection("github", false)
		c := fakes.GitHubClient
		c.ID, c.NoExpiry = "kelso-test-github-noexpiry", true
		w.env.OAuth.Register(c)
		w.app(con, c)
		w.connectOAuth(con)
		cred, tk := stored(t, w, con)
		if len(tk.Refresh) != 0 || !cred.ExpiresAt.IsZero() || cred.Kind != store.KindOAuth2 {
			t.Fatalf("stored refresh=%d expires=%v", len(tk.Refresh), cred.ExpiresAt)
		}
		issued := w.env.OAuth.Issued()
		expect(t, w.get(con), brokerv1.ExecResult_OK, "")
		if w.env.OAuth.Issued() != issued {
			t.Fatal("a non-expiring token was renewed")
		}
	})
	t.Run("expiring", func(t *testing.T) {
		w, con := refreshWorld(t)
		cred, before := stored(t, w, con)
		if len(before.Refresh) == 0 || cred.ExpiresAt.IsZero() {
			t.Fatal("an expiring token was stored without its refresh token or expiry")
		}
		expect(t, w.get(con), brokerv1.ExecResult_OK, "")
		if _, after := stored(t, w, con); bytes.Equal(after.Access, before.Access) {
			t.Fatal("the expiring token was not renewed")
		}
	})
}

// The scopes a service names are the ones stored and reported, also when it names none: a consent with every box
// unticked must not pass for one that granted what was asked, and a renewal that comes back with fewer scopes must reach
// the gateway, which would go on offering the writes.
func TestGrantedScopesAreReported(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	var last int64 // the revision reported last
	reported := func() []string {
		t.Helper()
		for _, c := range w.state.CredentialStates() {
			if c.GetConnectionId() == con && c.GetSlot() == brokerlocal.SlotDefault {
				if c.GetRevision() <= last {
					t.Fatalf("revision %d after %d: the gateway would keep the old scopes", c.GetRevision(), last)
				}
				last = c.GetRevision()
				return brokerlocal.ScopesOf(c.GetScopes(), c.GetNoScopes())
			}
		}
		t.Fatal("the slot is not reported")
		return nil
	}
	same := func(step string, got, want []string) {
		t.Helper()
		if (got == nil) != (want == nil) || !slices.Equal(got, want) {
			t.Fatalf("%s: %#v, want %#v", step, got, want)
		}
	}
	w.env.OAuth.AccessTTL = 30 * time.Second // each use renews
	c := w.connectOAuth(con)
	same("consent", c.Scopes, []string{"read:org", "repo"})
	same("consent, reported", reported(), []string{"read:org", "repo"})
	w.env.OAuth.GrantOnly(fakes.GitHubClient.ID, "read:org")
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
	same("a renewal with fewer", reported(), []string{"read:org"})
	w.env.OAuth.GrantOnly(fakes.GitHubClient.ID)
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
	same("a renewal with none", reported(), []string{})

	none := w.connectOAuth(con)
	same("consent to none", none.Scopes, []string{})
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	sh := sha256.Sum256([]byte(st))
	r := w.credential(t, con, usrA, &brokerv1.CredentialAction{Op: state.OpOAuthComplete, Slot: "default", OauthState: st, OauthCode: code}, sh[:])
	if r.GetStatus() != brokerv1.ExecResult_OK || !r.GetCredential().GetNoScopes() {
		t.Fatalf("complete: %s %s no_scopes=%v", r.GetStatus(), r.GetRefusal(), r.GetCredential().GetNoScopes())
	}
	same("complete, reported", reported(), []string{})
	if got := r.GetCredential().GetRevision(); got != last {
		t.Fatalf("complete answers revision %d, the report says %d", got, last)
	}
	r = w.credential(t, con, usrA, &brokerv1.CredentialAction{Op: state.OpCheck, Slot: "default"}, nil)
	if r.GetStatus() != brokerv1.ExecResult_OK || !r.GetCredential().GetNoScopes() {
		t.Fatalf("check: %s %s no_scopes=%v", r.GetStatus(), r.GetRefusal(), r.GetCredential().GetNoScopes())
	}
	if got := r.GetCredential().GetRevision(); got <= last { // the check renewed
		t.Fatalf("check answers revision %d after %d", got, last)
	}
	// A pasted token's are not known.
	pasted := w.connection("github", true)
	if _, err := w.token(pasted, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	con = pasted
	same("a pasted token", reported(), nil)
}

// Renewal: an expiring token is renewed before the call and committed before it is
// used; concurrent calls renew once; the leak scan knows the renewed token.
func TestRefreshBeforeUse(t *testing.T) {
	w, con := refreshWorld(t)
	before, oldTokens := stored(t, w, con)
	issued := w.env.OAuth.Issued()
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if r := w.get(con); r.Frame.GetStatus() != brokerv1.ExecResult_OK {
				t.Errorf("%s %s", r.Frame.GetStatus(), r.Frame.GetRefusal())
			}
		})
	}
	wg.Wait()
	if n := w.env.OAuth.Issued() - issued; n != 1 {
		t.Fatalf("renewed %d times", n)
	}
	after, newTokens := stored(t, w, con)
	if after.Version != before.Version+1 || bytes.Equal(newTokens.Access, oldTokens.Access) ||
		bytes.Equal(newTokens.Refresh, oldTokens.Refresh) {
		t.Fatal("the renewed tokens were not stored")
	}
	for _, r := range w.env.Requests(fakes.HostGitHubAPI) {
		if r.Header.Get("Authorization") == "Bearer "+string(oldTokens.Access) && r.Path != "/user" {
			t.Fatal("a call used the expiring token")
		}
	}
	// The leak scan list carries the token actually injected.
	rec, _, _ := w.state.Record(con)
	m, _ := w.state.Manifests().Get("github", 1)
	resp, err := w.out.Do(w.ctx, callFor(rec, m, issueGet()))
	if err != nil || len(resp.Injected) == 0 || !bytes.Equal(resp.Injected[0], newTokens.Access) {
		t.Fatal("injected list does not carry the renewed token")
	}
}

// A 401 renews once and repeats the request, also for a write (the service did not run it).
func TestRefreshAfter401(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	_, tk := stored(t, w, con)
	w.env.Tokens.Revoke(string(tk.Access))
	r := w.comment(con)
	expect(t, r, brokerv1.ExecResult_OK, "")
	if n := len(w.env.GitHub.Comments(fakes.GitHubOrg, fakes.GitHubRepo, 1)); n != 3 {
		t.Fatalf("comments = %d", n)
	}
	// Without a refresh token a 401 is the answer.
	w2 := newWorld(t)
	con2 := w2.connection("github", false)
	secret, _ := oauth.EncodeTokens(oauth.Tokens{Access: []byte(fakes.GitHubToken)})
	if _, err := w2.state.LocalSetCredential(w2.ctx, state.Commit{Connection: con2, Slot: "default", Kind: store.KindOAuth2,
		Secret: secret}); err != nil {
		t.Fatal(err)
	}
	w2.env.Tokens.Revoke(fakes.GitHubToken)
	r = w2.get(con2)
	if r.Frame.GetStatus() != brokerv1.ExecResult_OK || r.Frame.GetHttp().GetStatus() != http.StatusUnauthorized {
		t.Fatalf("%s %d", r.Frame.GetStatus(), r.Frame.GetHttp().GetStatus())
	}
	if n := len(w2.env.Requests(fakes.HostOAuth)); n != 0 {
		t.Fatalf("%d token requests", n)
	}
}

// Only the answer to a call's second request says so: whoever counts requests has one more there.
func TestTheRepeatedRequestIsTold(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	_, tk := stored(t, w, con)
	w.env.Tokens.Revoke(string(tk.Access))
	rec, _, _ := w.state.Record(con)
	m, _ := w.state.Manifests().Get("github", 1)
	for i, want := range []bool{true, false} {
		resp, err := w.out.Do(w.ctx, callFor(rec, m, issueGet()))
		if err != nil || resp.Status != http.StatusOK || resp.Repeated != want {
			t.Fatalf("call %d: %+v, %v", i+1, resp, err)
		}
	}
}

// ownSignIn renews into an MCP server's own sign-in, which a plain request must not carry.
type ownSignIn struct{ outbound.Refresher }

func (r ownSignIn) Refresh(ctx context.Context, con, slot string, seen uint32) (store.Credential, error) {
	c, err := r.Refresher.Refresh(ctx, con, slot, seen)
	if err != nil {
		return c, err
	}
	b, err := oauth.EncodeTokens(oauth.Tokens{Access: []byte(fakes.GitHubToken), Client: &oauth.Client{ID: "x"}})
	c.Secret = store.NewSecret(b)
	return c, err
}

// The request after a 401 and a renewal is a call's second one: when it is refused before it goes out, the error has no
// refusal's code, which would say that the call sent nothing. A write hasn't run, so it doesn't count as sent either.
func TestARefusedSecondRequestIsNoRefusal(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	_, tk := stored(t, w, con)
	w.env.Tokens.Revoke(string(tk.Access))
	w.out.SetRefresher(ownSignIn{w.oauth})
	before := len(w.env.Requests(fakes.HostGitHubAPI))
	rec, _, _ := w.state.Record(con)
	m, _ := w.state.Manifests().Get("github", 1)
	_, err := w.out.Do(w.ctx, callFor(rec, m, issueGet()))
	var oe *verify.OutboundError
	if !errors.As(err, &oe) || oe.Code != grant.RefusalUpstreamError || oe.Sent || !oe.Repeated {
		t.Fatalf("%#v", err)
	}
	if n := len(w.env.Requests(fakes.HostGitHubAPI)) - before; n != 1 {
		t.Fatalf("%d requests", n)
	}
}

// invalid_grant is final: the refused refresh token is posted once, not on every call, and every call is refused
// oauth_refresh_rejected without reaching the service (Google ends a Testing app's sign-ins after 7 days this way);
// a lost answer leaves the stored tokens untouched.
func TestRefreshRefusedAndLost(t *testing.T) {
	w, con := refreshWorld(t)
	before, _ := stored(t, w, con)
	n0 := len(w.env.Requests(fakes.HostOAuth))
	api0 := len(w.env.Requests(fakes.HostGitHubAPI))
	w.env.Inject(fakes.HostOAuth, fakes.Fault{Status: http.StatusBadRequest, Body: `{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`})
	for range 3 {
		expect(t, w.get(con), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthRefreshRejected)
	}
	if n := len(w.env.Requests(fakes.HostGitHubAPI)) - api0; n != 0 {
		t.Fatalf("%d calls reached the service with a credential that couldn't be renewed", n)
	}
	if n := len(w.env.Requests(fakes.HostOAuth)) - n0; n != 1 {
		t.Fatalf("refused refresh token posted %d times", n)
	}
	if after, _ := stored(t, w, con); after.Version != before.Version {
		t.Fatal("stored credential changed")
	}

	w, con = refreshWorld(t)
	before, _ = stored(t, w, con)
	w.env.Inject(fakes.HostOAuth, fakes.Fault{Drop: true})
	expect(t, w.get(con), brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError)
	if after, _ := stored(t, w, con); after.Version != before.Version {
		t.Fatal("stored credential changed after a lost answer")
	}
	// The next call tries again (the answer was lost, not refused) and succeeds.
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
}

// The answer to a renewal is lost after the service spent the refresh token. Whether it did can't be known, so the next
// call tries the same token again; the service refuses it, and from then on the connection asks for a new sign-in
// (oauth_refresh_rejected, which its health shows as sign_in_expired) without posting it a third time.
func TestRefreshAnswerLostAfterRotation(t *testing.T) {
	w, con := refreshWorld(t)
	before, _ := stored(t, w, con)
	n0, issued := len(w.env.Requests(fakes.HostOAuth)), w.env.OAuth.Issued()
	w.env.Inject(fakes.HostOAuth, fakes.Fault{LoseAnswer: true})
	expect(t, w.get(con), brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError)
	if w.env.OAuth.Issued() != issued+1 {
		t.Fatal("the fake did not rotate the token")
	}
	for range 3 {
		expect(t, w.get(con), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthRefreshRejected)
	}
	if _, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault); state.Code(err) != grant.RefusalOAuthRefreshRejected {
		t.Fatalf("check: %v", err)
	}
	if n := len(w.env.Requests(fakes.HostOAuth)) - n0; n != 2 {
		t.Fatalf("%d renewals, want the lost one and one retry", n)
	}
	if after, _ := stored(t, w, con); after.Version != before.Version {
		t.Fatal("the stored credential changed")
	}
	w.connectOAuth(con)
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
}

// A slot that was emptied and signed in again starts at version 1 again: the refusal of the old sign-in, remembered for
// version 1, must not be held against the new one.
func TestRefreshRefusalEndsWithItsCredential(t *testing.T) {
	w, con := refreshWorld(t)
	before, _ := stored(t, w, con)
	w.env.Inject(fakes.HostOAuth, fakes.Fault{Status: http.StatusBadRequest, Body: `{"error":"invalid_grant"}`})
	expect(t, w.get(con), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthRefreshRejected)
	if err := w.state.LocalDeleteCredential(w.ctx, con, brokerlocal.SlotDefault); err != nil {
		t.Fatal(err)
	}
	w.env.OAuth.AccessTTL = 30 * time.Second // the new sign-in needs a renewal at once too
	w.connectOAuth(con)
	if after, _ := stored(t, w, con); after.Version != before.Version {
		t.Fatalf("the new sign-in has version %d, want %d again", after.Version, before.Version)
	}
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
}

// While a renewal is under way the slot is emptied and given another credential, which starts at version 1 again. The
// renewed tokens of the old sign-in must not replace it, though the version is the one the renewal read.
func TestRenewalKeepsANewCredential(t *testing.T) {
	w, con := refreshWorld(t)
	w.env.OAuth.OnIssue = func() {
		w.env.OAuth.OnIssue = nil
		if err := w.state.LocalDeleteCredential(w.ctx, con, brokerlocal.SlotDefault); err != nil {
			t.Error(err)
		}
		if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotDefault,
			Kind: store.KindToken, Secret: []byte(fakes.GitHubToken)}); err != nil {
			t.Error(err)
		}
	}
	w.get(con)
	c, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != 1 || c.Kind != store.KindToken || string(c.SecretUnsent()) != fakes.GitHubToken {
		t.Fatalf("the slot holds a %s credential of version %d, want the new token", c.Kind, c.Version)
	}
}

// While the token endpoint can't be reached, calls don't each post the refresh token: the first retry is at once, later
// ones wait longer each time, never in parallel, and the renewal works once the endpoint answers and the wait is over.
func TestRefreshRetriesAreLimited(t *testing.T) {
	now := time.Now()
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); defer mu.Unlock(); now = now.Add(d) }
	w, con := refreshWorldClock(t, clock)
	n0 := len(w.env.Requests(fakes.HostOAuth))
	posts := func() int { return len(w.env.Requests(fakes.HostOAuth)) - n0 }
	for range 20 {
		w.env.Inject(fakes.HostOAuth, fakes.Fault{Drop: true})
	}
	burst := func() {
		var wg sync.WaitGroup
		for range 5 {
			wg.Go(func() {
				if r := w.get(con); r.Frame.GetRefusal() != grant.RefusalUpstreamError {
					t.Errorf("%s %s", r.Frame.GetStatus(), r.Frame.GetRefusal())
				}
			})
		}
		wg.Wait()
	}
	burst()
	if n := posts(); n != 2 {
		t.Fatalf("5 calls at once posted the refresh token %d times, want the first try and one retry", n)
	}
	advance(oauth.RetryMin)
	burst()
	if n := posts(); n != 3 {
		t.Fatalf("after the first wait: %d posts, want 3", n)
	}
	advance(oauth.RetryMin) // the second wait is twice as long
	burst()
	if n := posts(); n != 3 {
		t.Fatalf("inside the second wait: %d posts, want 3", n)
	}
	w.env.ClearFaults(fakes.HostOAuth)
	advance(oauth.RetryMax)
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
}

// A refresh refused for the client (the app's secret was reset) says so: oauth_client_rejected, not the refresh
// token; a transport failure stays upstream_error.
func TestRefreshRefusedForTheClient(t *testing.T) {
	w, con := refreshWorld(t)
	w.env.Inject(fakes.HostOAuth, fakes.Fault{Status: http.StatusUnauthorized, Body: `{"error":"invalid_client"}`})
	expect(t, w.get(con), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthClientRejected)
	// Remembered: the same refresh token isn't posted again, and the answer stays the same.
	n0 := len(w.env.Requests(fakes.HostOAuth))
	expect(t, w.get(con), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthClientRejected)
	if n := len(w.env.Requests(fakes.HostOAuth)) - n0; n != 0 {
		t.Fatalf("refused refresh token posted again (%d)", n)
	}
	// The health's fix: the app's current secret. Setting it lifts the refusal without a new sign-in, since the
	// refresh token itself was never refused.
	w.app(con, fakes.GitHubClient)
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
}

// A refresh refused for the refresh token stays refused when only the app slot changes: a new sign-in fixes it.
func TestRefreshRefusedTokenOutlivesTheApp(t *testing.T) {
	w, con := refreshWorld(t)
	w.env.Inject(fakes.HostOAuth, fakes.Fault{Status: http.StatusBadRequest, Body: `{"error":"invalid_grant"}`})
	expect(t, w.get(con), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthRefreshRejected)
	w.app(con, fakes.GitHubClient)
	n0 := len(w.env.Requests(fakes.HostOAuth))
	expect(t, w.get(con), brokerv1.ExecResult_REFUSED, grant.RefusalOAuthRefreshRejected)
	if n := len(w.env.Requests(fakes.HostOAuth)) - n0; n != 0 {
		t.Fatalf("refused refresh token posted again (%d)", n)
	}
}

// A refresh that lost the race to another writer uses the winner's credential without renewing again.
func TestRefreshLoserUsesTheWinner(t *testing.T) {
	w, con := refreshWorld(t)
	before, _ := stored(t, w, con)
	issued := w.env.OAuth.Issued()
	ctx := context.Background()
	first, err := w.oauth.Refresh(ctx, con, "default", before.Version)
	if err != nil || first.Version != before.Version+1 {
		t.Fatalf("refresh: %v", err)
	}
	second, err := w.oauth.Refresh(ctx, con, "default", before.Version)
	if err != nil || second.Version != first.Version || w.env.OAuth.Issued() != issued+1 {
		t.Fatal("the loser renewed again")
	}
}

// Code injection: the code of authorization B completing the state of authorization A fails (PKCE binds each code
// to its own verifier), stores nothing and consumes A's state; B still completes with its own code.
func TestOAuthSwappedCodes(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	a, _ := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceTunnel)
	b, _ := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceTunnel)
	codeA, stA := w.consent(a.AuthorizeURL)
	codeB, stB := w.consent(b.AuthorizeURL)
	if _, err := w.oauth.Complete(w.ctx, con, "", stA, codeB, ""); refusal(err) != grant.RefusalOAuthCodeRejected {
		t.Fatalf("A's state with B's code: %v", err)
	}
	if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault); err == nil {
		t.Fatal("a credential was stored from a swapped code")
	}
	if _, err := w.oauth.Complete(w.ctx, con, "", stA, codeA, ""); refusal(err) != grant.RefusalOAuthStateUnknown {
		t.Fatalf("A's state reused: %v", err)
	}
	if _, err := w.oauth.Complete(w.ctx, con, "", stB, codeB, ""); err != nil {
		t.Fatalf("B: %v", err)
	}
}

// Code injection without PKCE: where the provider doesn't require PKCE, a party that builds its own authorize URL
// (no challenge, another account) gets a code the broker can exchange. The account pin stops it: the probe names
// another account, the change is refused and the pinned credential stays.
func TestOAuthInjectedCodeWithoutChallenge(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	first := w.connectOAuth(con)
	lax := fakes.GitHubClient
	lax.RequirePKCE = false
	w.env.OAuth.Register(lax)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(fakes.AuthorizeURL(lax.ID, redirectURI, b.State, "", "repo"))
	q := u.Query()
	q.Set("login_hint", fakes.GitHubOtherLogin)
	u.RawQuery = q.Encode()
	code, st := w.consent(u.String())
	if st != b.State {
		t.Fatal("state not echoed")
	}
	if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusal(err) != grant.RefusalAccountMismatch {
		t.Fatalf("injected code: %v", err)
	}
	c, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil || c.Version != first.Version {
		t.Fatalf("the pinned credential changed: %v", err)
	}
}

// googleWorld connects a Google connection whose access token expires within the refresh skew, as an hour after a
// sign-in, through the fake's Google client.
func googleWorld(t *testing.T) (*world, string) {
	w := newWorld(t)
	con := w.connection("google", false)
	w.app(con, fakes.GoogleClient)
	w.env.OAuth.AccessTTL = 30 * time.Second
	w.connectOAuth(con)
	w.env.OAuth.AccessTTL = time.Hour
	return w, con
}

// Check now probes the renewed credential, as a call would: an hour after a Google sign-in the access token has
// lapsed, and the check must not report the credential refused while its refresh token still works.
func TestCheckRenewsOAuth(t *testing.T) {
	w, con := googleWorld(t)
	before, old := stored(t, w, con)
	w.env.Tokens.Revoke(string(old.Access)) // lapsed: the probe would get 401 with it
	issued := w.env.OAuth.Issued()
	c, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil || c.Account.ID != strings.ToLower(fakes.GmailAddress) {
		t.Fatalf("check: %+v %v", c, err)
	}
	if after, _ := stored(t, w, con); after.Version != before.Version+1 || w.env.OAuth.Issued() != issued+1 {
		t.Fatal("the check did not renew the expiring credential first")
	}
}

// Google ends a Testing app's sign-ins after 7 days: the refresh answers invalid_grant. A check then says
// oauth_refresh_rejected (only a new sign-in helps), not account_probe_failed, and so does every call, without
// posting the refused refresh token again.
func TestCheckReportsRefusedRenewal(t *testing.T) {
	w, con := googleWorld(t)
	w.env.Inject(fakes.HostOAuth, fakes.Fault{Status: http.StatusBadRequest,
		Body: `{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`})
	if _, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault); state.Code(err) != grant.RefusalOAuthRefreshRejected {
		t.Fatalf("check: %v", err)
	}
	n0 := len(w.env.Requests(fakes.HostOAuth))
	if _, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault); state.Code(err) != grant.RefusalOAuthRefreshRejected {
		t.Fatalf("second check: %v", err)
	}
	if n := len(w.env.Requests(fakes.HostOAuth)) - n0; n != 0 {
		t.Fatalf("refused refresh token posted again (%d)", n)
	}
	// A new sign-in replaces the credential, and calls and checks work again.
	w.connectOAuth(con)
	if _, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault); err != nil {
		t.Fatalf("check after a new sign-in: %v", err)
	}
}

// The redirect URI is the gateway's callback as its Welcome names it (oauth.SetRedirectURI), which differs from the
// tunnel origin's when the tunnel has its own listener: a Google client that registers only the public callback, at
// a custom origin with a port, refuses the tunnel origin's (Google's redirect_uri_mismatch page, no way back) and
// completes with the gateway's. An authorization keeps the redirect URI it began with through the code exchange.
func TestOAuthRedirectFromTheGateway(t *testing.T) {
	const public = "https://kelso.example.org:8443/oauth/callback"
	w := newWorld(t)
	con := w.connection("google", false)
	client := fakes.GoogleClient
	client.RedirectURIs = []string{public}
	w.env.OAuth.Register(client)
	w.app(con, client)

	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(w.ctx, http.MethodGet, b.AuthorizeURL, nil)
	resp, err := w.env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if _, err := resp.Location(); err == nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("an unregistered redirect URI answered %d", resp.StatusCode)
	}

	for _, bad := range []string{"http://kelso.example.org:8443/oauth/callback", "https://kelso.example.org:8443/oauth/callback/",
		"https://Kelso.example.org:8443/oauth/callback", "https://kelso.example.org:443/oauth/callback",
		"https://kelso.example.org:8443/x/oauth/callback", "https://kelso.example.org:8443/oauth/callback?x=1", ""} {
		if w.oauth.SetRedirectURI(bad) {
			t.Errorf("SetRedirectURI(%q) took it", bad)
		}
	}
	if !w.oauth.SetRedirectURI(public) || w.oauth.RedirectURI() != public {
		t.Fatal("the gateway's callback was not taken")
	}
	b, err = w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	if q, _ := url.ParseQuery(strings.SplitN(b.AuthorizeURL, "?", 2)[1]); q.Get("redirect_uri") != public {
		t.Fatalf("authorize url %s", b.AuthorizeURL)
	}
	code, st := w.consent(b.AuthorizeURL)
	// A later Welcome names another callback: this authorization still exchanges its code with its own.
	if !w.oauth.SetRedirectURI("https://other.example.org/oauth/callback") {
		t.Fatal("second callback")
	}
	if c, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); err != nil || c.Account.ID != strings.ToLower(fakes.GmailAddress) {
		t.Fatalf("complete: %+v %v", c, err)
	}
	tr := w.env.Requests(fakes.HostOAuth)
	if form, _ := url.ParseQuery(string(tr[len(tr)-1].Body)); form.Get("redirect_uri") != public {
		t.Fatalf("the code exchange named %q", form.Get("redirect_uri"))
	}
}

// A connection the local operator added with the default ceiling (no files field: read, the manifest's max_bytes)
// is within the join cap (files: read, 25 MiB) when the manifest's max_bytes is within the cap's: the comparison is
// about what the ceiling allows, so a gateway sign-in isn't refused as a widening.
func TestOAuthOverGrantsJoinCap(t *testing.T) {
	w := newWorld(t)
	w.state.SetGatewayFileProtocol(grant.FileProtocol)
	if _, err := w.state.LocalEditSettings(w.ctx, func(st *brokerlocal.BrokerSettings) bool {
		jc := ceiling.JoinCreationCap()
		st.CreationCap.Files, st.CreationCap.MaxFileBytes = jc.Files, jc.MaxFileBytes
		return true
	}); err != nil {
		t.Fatal(err)
	}
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "github", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	w.app(rec.ID, fakes.GitHubClient)
	r := w.credential(t, rec.ID, usrA, &brokerv1.CredentialAction{Op: state.OpOAuthBegin, Slot: "default"}, nil)
	if r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("begin on a default-ceiling connection under the join cap: %s %s", r.GetStatus(), r.GetRefusal())
	}
	// Above the cap's 25 MiB, a local max_file_bytes is wider, so the first account is set locally.
	big := uint64(50 << 20)
	if _, err := w.state.LocalEditConnection(w.ctx, rec.ID, state.LocalEdit{Ceiling: func() *brokerlocal.Ceiling {
		c := rec.Ceiling
		c.Files, c.MaxFileBytes = brokerlocal.TierRead, &big
		return &c
	}()}); err != nil {
		t.Fatal(err)
	}
	r = w.credential(t, rec.ID, usrA, &brokerv1.CredentialAction{Op: state.OpOAuthBegin, Slot: "default"}, nil)
	if r.GetRefusal() != brokerlocal.CodeWideningRequiresLocal {
		t.Fatalf("begin on a connection with a file cap above the join cap: %s %s", r.GetStatus(), r.GetRefusal())
	}
}
