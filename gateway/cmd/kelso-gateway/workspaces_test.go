package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/apitest"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

const gwOrigin = "https://gw.test"

// side is one workspace with a gateway configured for it. Both sides of a test share the database, the keyring and the
// origin, so each issues real credentials and only the workspace tells them apart.
type side struct {
	*gateway
	t       *testing.T
	owner   string // the owner's handle
	ownerID core.UserID
	account string
	db      *testkit.DB
	missing string // a member the identity side doesn't know
	logged  *logged
}

// logged is what both sides of a test wrote to the gateway's own log.
type logged struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logged) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(b)
}

func (l *logged) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// newSides returns the instance's own workspace and a second one.
func newSides(t *testing.T, mod ...func(*serveFlags)) (home, other *side, op *fakes.OIDC) {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	op = fakes.StartOIDC(t, fakes.OIDCOptions{})
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, op.CA.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KELSO_UPSTREAM_CA_FILE", ca)
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	cli(t, "init", "--origin", gwOrigin, "--owner-handle", "alice")
	out := &logged{}
	ctx, log := t.Context(), slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f := serveFlags{dir: dir, listen: "127.0.0.1:0", unboundSessions: true, auditRetentionDays: 400}
	for _, m := range mod {
		m(&f)
	}
	g, err := assemble(ctx, f, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	fix := team.New(t, db)
	home = &side{gateway: g, t: t, owner: "alice", ownerID: g.cfg.Owner, db: db, logged: out}
	home.account = fix.Scalar(`SELECT account_id FROM users WHERE id = $1`, string(home.ownerID)).(string)

	w := storetest.NewWorkspace(t, db, g.st, "bob", func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
		if err := g.keys.Backend(ctx, wsp); err != nil {
			return err
		}
		return g.keys.Provision(ctx, q, wsp)
	})
	sd := state{dir: dir}
	kr, err := sd.keyring(context.Background(), false, "")
	if err != nil {
		t.Fatal(err)
	}
	g2 := &gateway{cfg: config{Workspace: w.ID, Owner: w.Owner, Origin: g.cfg.Origin}, st: g.st, idn: g.idn,
		log: log, identity: g.identity, bound: g.bound}
	if err := g2.wire(ctx, sd, keys.Envelope(kr, g.st), f, core.SystemClock{}); err != nil {
		t.Fatal(err)
	}
	return home, &side{gateway: g2, t: t, owner: w.Handle, ownerID: w.Owner, account: w.Account, db: db, logged: out}, op
}

// cookie is a web session of the owner's account, with a grant for the side's workspace only.
func (s *side) cookie() string {
	s.t.Helper()
	secret := make([]byte, 32) // the form of a real one, or it is refused for that
	_, _ = rand.Read(secret)
	v, id := b64.EncodeToString(secret), ids.New(ids.PrefixWebSession)
	sum := sha256.Sum256([]byte(v))
	fix := team.New(s.t, s.db)
	fix.Exec(`INSERT INTO `+fix.Ident("account_sessions")+` (id, id_hash, account_id, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, now() + interval '1 hour', now() + interval '1 hour')`, id, sum[:], s.account)
	fix.Exec(`INSERT INTO `+fix.Ident("session_grants")+` (session_id, workspace_id, method, expires_at)
		VALUES ($1, $2, 'passkey', now() + interval '1 hour')`, id, string(s.cfg.Workspace))
	return core.WebSessionCookie + "=" + v
}

type answer struct {
	code   int
	header http.Header
	body   []byte
}

func (a answer) problem() string {
	var p struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	_ = json.Unmarshal(a.body, &p)
	return p.Code + p.Error
}

func (s *side) serve(r *http.Request) answer {
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, r)
	return answer{rec.Code, rec.Header(), rec.Body.Bytes()}
}

// post sends JSON as a browser page of the origin without a session does.
func (s *side) post(path string, body any) answer {
	s.t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		s.t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, gwOrigin+path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	browser(r)
	return s.serve(r)
}

func browser(r *http.Request) {
	r.Header.Set("Origin", gwOrigin)
	r.Header.Set("Kelso-Client", "web-admin")
	r.Header.Set("Kelso-Request", "1")
}

// form posts an OAuth request with a proof of pk under the side's own nonce.
func (s *side) form(pk proofKey, path string, v url.Values) answer {
	s.t.Helper()
	nonce, err := s.tokens.DPoPNonce(s.t.Context(), s.cfg.Workspace)
	if err != nil {
		s.t.Fatal(err)
	}
	return s.formWith(pk, path, v, nonce)
}

func (s *side) formWith(pk proofKey, path string, v url.Values, nonce string) answer {
	s.t.Helper()
	r := httptest.NewRequest(http.MethodPost, gwOrigin+path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("DPoP", pk.proof(s.t, http.MethodPost, gwOrigin+path, nonce))
	return s.serve(r)
}

// A valid token of another workspace in the same database reaches the operations of class any, where it gets what its own
// gateway answers, and no other; it can't name a workspace not its own. A web session reaches no operation, and /mcp is
// closed to both.
func TestCredentialsOfAnotherWorkspaceReachOnlyAny(t *testing.T) {
	home, other, _ := newSides(t)
	ctx, pk := t.Context(), newProofKey(t)
	token := func(resource string) string {
		t.Helper()
		tr, err := redeemCode(t, other.gateway, pk, cliCode(t, other.gateway, pk, other.owner, resource))
		if err != nil {
			t.Fatal(err)
		}
		return tr.AccessToken
	}
	// Each gateway hands out nonces of its own: with the wrong one a request is refused before its workspace matters.
	withToken := func(at *side, r *http.Request, tok string) *http.Request {
		t.Helper()
		nonce, err := at.tokens.DPoPNonce(ctx, other.cfg.Workspace)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "DPoP "+tok)
		r.Header.Set("DPoP", pk.proof(t, r.Method, gwOrigin+r.URL.EscapedPath(), nonce, tok))
		return r
	}
	api, cookie := token("/v1"), other.cookie()
	withCookie := func(r *http.Request) *http.Request {
		browser(r)
		if r.Header.Get("Content-Type") != "" { // a page sends nothing else, and the session check refuses it first
			r.Header.Set("Content-Type", "application/json")
		}
		r.Header.Set("Cookie", cookie)
		return r
	}
	me := func() *http.Request { return httptest.NewRequest(http.MethodGet, gwOrigin+"/v1/me", nil) }
	valid := func(when string) {
		t.Helper()
		for how, r := range map[string]*http.Request{"token": withToken(other, me(), api), "cookie": withCookie(me())} {
			if a := other.serve(r); a.code != http.StatusOK {
				t.Fatalf("%s the refusals, the %s at its own gateway: %d %s", when, how, a.code, a.body)
			}
		}
	}
	valid("before")
	served := 0
	for _, op := range apitest.Operations(t) {
		if !op.NeedsCaller() {
			continue
		}
		own := other.serve(withToken(other, op.Request(t, gwOrigin), api))
		for _, name := range []string{"", string(other.cfg.Workspace), string(home.cfg.Workspace), store.DefaultSlug} {
			for how, r := range map[string]*http.Request{"token": withToken(home, op.Request(t, gwOrigin), api),
				"cookie": withCookie(op.Request(t, gwOrigin))} {
				if name != "" {
					r.Header.Set("Kelso-Workspace", name)
				}
				code, problem := http.StatusUnauthorized, "unauthenticated"
				if op.Workspace == openapi.WorkspaceAny && how == "token" {
					served++
					code, problem = own.code, own.problem()
					if name != "" && name != string(other.cfg.Workspace) {
						code, problem = http.StatusForbidden, "workspace_mismatch"
					}
				}
				if a := home.serve(r); a.code != code || a.problem() != problem {
					t.Fatalf("%s, %s, Kelso-Workspace %q: %d %s, want %d %s", op.ID, how, name, a.code, a.body, code, problem)
				}
			}
		}
	}
	if served == 0 {
		t.Fatal("no operation of class any was tried")
	}
	mcp := token(mcpserver.Path)
	discover := func(at *side) *http.Request {
		r := httptest.NewRequest(http.MethodPost, gwOrigin+mcpserver.Path,
			strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"server/discover","params":{`+mcpMeta+`}}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("MCP-Protocol-Version", mcpserver.Revision)
		r.Header.Set("Mcp-Method", "server/discover")
		return withToken(at, r, mcp)
	}
	if a := home.serve(discover(home)); a.code != http.StatusUnauthorized {
		t.Errorf("/mcp: %d %s", a.code, a.body)
	}
	if a := other.serve(discover(other)); a.code != http.StatusOK {
		t.Errorf("/mcp at its own gateway: %d %s", a.code, a.body)
	}
	valid("after")
}

// use presents one credential of the second workspace at a side and reports whether it was accepted.
type use func(s *side) (accepted bool, a answer)

// Every operation that finds its workspace from a credential either serves another workspace's there (elsewhere, below) or
// refuses it, and refusing spends nothing: the same credential then works at its own gateway (a passkey ceremony excepted,
// which every try spends).
func TestCredentialOperationsOfAnotherWorkspace(t *testing.T) {
	home, other, op := newSides(t)
	ctx, pk := t.Context(), newProofKey(t)
	fix := team.New(t, other.db)
	ok := func(a answer) (bool, answer) { return a.code == http.StatusOK, a }

	// elsewhere are the operations that act in the credential's workspace wherever it is presented.
	elsewhere := map[string]bool{"oauthRevoke": true}

	refresh := func() string {
		t.Helper()
		tr, err := redeemCode(t, other.gateway, pk, cliCode(t, other.gateway, pk, other.owner, "/v1"))
		if err != nil {
			t.Fatal(err)
		}
		return tr.RefreshToken
	}
	bob := core.Principal{Workspace: other.cfg.Workspace, ID: core.PrincipalID(other.ownerID), Kind: ids.KindUser,
		Level: core.LevelStandard, Roles: []string{store.RoleOwner}, Scopes: []string{core.ScopeAdminUsers},
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(other.ownerID)}}}
	invite := func() string {
		t.Helper()
		in, err := other.team.Invite(ctx, bob, store.RoleMember, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return in.Token
	}
	type options struct {
		ChallengeID string          `json:"challenge_id"`
		PublicKey   json.RawMessage `json:"public_key"`
	}
	start := func(s *side, path string, body any) options {
		t.Helper()
		var o options
		if a := s.post(path, body); a.code != http.StatusOK || json.Unmarshal(a.body, &o) != nil {
			t.Fatalf("%s: %d %s", path, a.code, a.body)
		}
		return o
	}
	register := func(k *webauthntest.Key, o options, more map[string]any) map[string]any {
		t.Helper()
		cred, err := k.Register(o.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"challenge_id": o.ChallengeID, "credential": json.RawMessage(cred)}
		for n, v := range more {
			body[n] = v
		}
		return body
	}
	enrolCode := func(s *side) string {
		t.Helper()
		c, _, err := s.authn.NewEnrolCode(ctx, s.ownerID)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// alice has an account with a passkey, at home: she accepts an invite of the other workspace below.
	aliceKey := webauthntest.New(gwOrigin, "gw.test", webauthntest.ES256)
	if a := home.post("/v1/auth/enrol", register(aliceKey, start(home, "/v1/auth/enrol/options",
		map[string]any{"enrol_code": enrolCode(home)}), nil)); a.code != http.StatusOK {
		t.Fatalf("alice's passkey: %d %s", a.code, a.body)
	}

	if _, err := other.upstream.Create(ctx, upstream.ProviderInput{Issuer: op.Issuer, ClientID: "kelso",
		ClientAuth: upstream.ClientSecretBasic, ClientSecret: new("s"), AllowPrivateNetwork: new(true)},
		upstream.ChangeOptions{By: other.ownerID, Host: true}); err != nil {
		t.Fatal(err)
	}
	op.Register(fakes.OIDCClient{ID: "kelso", Secret: "s", RedirectURIs: []string{other.upstream.RedirectURI()}})

	cases := map[string]func() use{
		"oauthToken": func() use {
			// A code is home's until the pages that hand it out serve several workspaces; a refresh token is not
			// (TestTokenOfAnotherWorkspaceAtHome).
			code := cliCode(t, other.gateway, pk, other.owner, "/v1")
			return func(s *side) (bool, answer) {
				return ok(s.form(pk, "/oauth2/token", url.Values{"grant_type": {"authorization_code"},
					"client_id": {"kelso-cli"}, "code": {code}, "code_verifier": {cliVerifier}, "redirect_uri": {cliRedirect}}))
			}
		},
		"oauthRevoke": func() use {
			tok := refresh()
			return func(s *side) (bool, answer) {
				// Revocation answers 200 for a token it doesn't know (RFC 7009), so the family's row tells.
				a := s.form(pk, "/oauth2/revoke", url.Values{"token": {tok}, "client_id": {"kelso-cli"}})
				id, _, err := tokens.ParseSecret(tokens.KindRefresh, tok)
				if err != nil {
					t.Fatal(err)
				}
				return fix.Count(`SELECT count(*) FROM token_families f JOIN refresh_tokens r ON r.family_id = f.id
					WHERE r.id = $1 AND f.revoked_at IS NOT NULL`, id) > 0, a
			}
		},
		"oauthCallback": func() use {
			state := strings.Join([]string{ids.New(ids.PrefixBroker), ids.New(ids.PrefixConnection), "s3"}, ".")
			sum := sha256.Sum256([]byte(state))
			if err := other.st.WithWorkspace(ctx, other.cfg.Workspace, func(q *store.Queries) error {
				return q.OAuthFlowBegin(ctx, store.OAuthFlowBeginParams{WorkspaceID: string(other.cfg.Workspace),
					FlowID: "oaf_" + strings.Repeat("a", 22), PrincipalID: string(other.ownerID), ConnectionID: strings.Split(state, ".")[1],
					StateHash: sum[:], Scopes: []string{}, ExpiresAt: time.Now().Add(time.Minute), Now: time.Now()})
			}); err != nil {
				t.Fatal(err)
			}
			return func(s *side) (bool, answer) {
				// The service refused consent: only the flow's own workspace records it.
				r := httptest.NewRequest(http.MethodGet, gwOrigin+"/oauth/callback?"+
					url.Values{"state": {state}, "error": {"access_denied"}}.Encode(), nil)
				a := s.serve(r)
				return fix.Count(`SELECT count(*) FROM oauth_flows WHERE state_hash = $1 AND result = $2`, sum[:],
					httpapi.OAuthDenied) > 0, a
			}
		},
		"upstreamCallback": func() use {
			red, err := other.upstream.BeginFor(ctx, upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{
				Workspace: other.cfg.Workspace, Purpose: core.UpstreamSignIn}})
			if err != nil {
				t.Fatal(err)
			}
			op.SignIn(fakes.OIDCLogin{Subject: "nobody"})
			res, err := op.Client().Get(red.URL)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			loc, err := url.Parse(res.Header.Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			return func(s *side) (bool, answer) {
				r := httptest.NewRequest(http.MethodGet, gwOrigin+loc.RequestURI(), nil)
				r.Header.Set("Cookie", upstream.BinderCookie+"="+red.SetBinder)
				a := s.serve(r)
				return fix.Count(`SELECT count(*) FROM upstream_requests WHERE used_at IS NOT NULL AND workspace_id = $1`,
					string(other.cfg.Workspace)) > 0, a
			}
		},
		"enrolOptions": func() use {
			code := enrolCode(other)
			return func(s *side) (bool, answer) {
				return ok(s.post("/v1/auth/enrol/options", map[string]any{"enrol_code": code}))
			}
		},
		"enrolComplete": func() use {
			// Starting a ceremony spends the code, and every try spends the ceremony: each side gets a fresh one.
			return func(s *side) (bool, answer) {
				return ok(s.post("/v1/auth/enrol", register(webauthntest.New(gwOrigin, "gw.test", webauthntest.ES256),
					start(other, "/v1/auth/enrol/options", map[string]any{"enrol_code": enrolCode(other)}), nil)))
			}
		},
		"lookupInvite": func() use {
			tok := invite()
			return func(s *side) (bool, answer) {
				return ok(s.post("/v1/invites/lookup", map[string]any{"token": tok}))
			}
		},
		"acceptInvite": func() use {
			tok := invite()
			return func(s *side) (bool, answer) {
				o := start(s, "/v1/auth/sign-in/options", nil)
				cred, err := aliceKey.Assert(o.PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				return ok(s.post("/v1/invites/accept", map[string]any{"token": tok, "challenge_id": o.ChallengeID,
					"credential": json.RawMessage(cred)}))
			}
		},
		"inviteRegisterOptions": func() use {
			tok := invite()
			return func(s *side) (bool, answer) {
				return ok(s.post("/v1/invites/register/options", map[string]any{"token": tok, "display_name": "Carol"}))
			}
		},
		"inviteRegister": func() use {
			tok := invite()
			return func(s *side) (bool, answer) {
				// Every try spends its ceremony; the invite is what must survive.
				return ok(s.post("/v1/invites/register", register(webauthntest.New(gwOrigin, "gw.test", webauthntest.ES256),
					start(other, "/v1/invites/register/options", map[string]any{"token": tok, "display_name": "Carol"}),
					map[string]any{"token": tok})))
			}
		},
	}
	for _, o := range apitest.Operations(t) {
		if o.Workspace != openapi.WorkspaceCredential {
			continue
		}
		t.Run(o.ID, func(t *testing.T) {
			c, found := cases[o.ID]
			if !found {
				t.Fatal("takes its workspace from a credential, but no case here presents another workspace's")
			}
			present := c()
			if elsewhere[o.ID] {
				if accepted, a := present(home); !accepted {
					t.Fatalf("refused at home: %d %s", a.code, a.body)
				}
				return
			}
			if accepted, a := present(home); accepted {
				t.Fatalf("accepted at home: %d %s", a.code, a.body)
			}
			if accepted, a := present(other); !accepted {
				t.Fatalf("refused at its own gateway: %d %q %s", a.code, a.header.Get("Location"), a.body)
			}
		})
	}
}

// A client of another workspace works at the home gateway: its refresh, the nonce it is told, what it creates and what it
// is refused are all its own workspace's, and nothing of it shows up at home or mixes with home's, not even under the same
// Idempotency-Key.
func TestTokenOfAnotherWorkspaceAtHome(t *testing.T) {
	home, other, _ := newSides(t)
	ctx, fix := t.Context(), team.New(t, home.db)
	type client struct {
		of  *side
		pk  proofKey
		tok string
	}
	signIn := func(of *side) *client {
		t.Helper()
		c := &client{of: of, pk: newProofKey(t)}
		tr, err := redeemCode(t, of.gateway, c.pk, cliCode(t, of.gateway, c.pk, of.owner, "/v1"))
		if err != nil {
			t.Fatal(err)
		}
		// As a client does it: the first answer names the nonce to use.
		form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"kelso-cli"}, "refresh_token": {tr.RefreshToken}}
		a := home.formWith(c.pk, "/oauth2/token", form, "")
		if a.problem() != "use_dpop_nonce" {
			t.Fatalf("a refresh without a nonce: %d %s", a.code, a.body)
		}
		a = home.formWith(c.pk, "/oauth2/token", form, a.header.Get("DPoP-Nonce"))
		var body struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.Unmarshal(a.body, &body); err != nil || a.code != http.StatusOK {
			t.Fatalf("refresh at home for %s: %d %s", of.owner, a.code, a.body)
		}
		c.tok = body.AccessToken
		return c
	}
	// send is a request at home with the nonce the gateway last told the client, as a client does it.
	send := func(c *client, method, path, key string, body any) answer {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		try := func(nonce string) answer {
			r := httptest.NewRequestWithContext(ctx, method, gwOrigin+path, bytes.NewReader(b))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Kelso-Client", "test")
			if key != "" {
				r.Header.Set("Idempotency-Key", key)
			}
			r.Header.Set("Authorization", "DPoP "+c.tok)
			r.Header.Set("DPoP", c.pk.proof(t, method, gwOrigin+path, nonce, c.tok))
			return home.serve(r)
		}
		a := try("")
		if a.code != http.StatusUnauthorized || a.header.Get("DPoP-Nonce") == "" {
			t.Fatalf("without a nonce: %d %q %s", a.code, a.header.Get("DPoP-Nonce"), a.body)
		}
		return try(a.header.Get("DPoP-Nonce"))
	}
	alice, bob := signIn(home), signIn(other)

	created := map[*client]string{}
	for _, c := range []*client{alice, bob} {
		a := send(c, http.MethodPost, "/v1/subscriptions", "the-same-key", map[string]any{"name": "s"})
		var sub struct{ ID string }
		if err := json.Unmarshal(a.body, &sub); err != nil || a.code != http.StatusCreated || a.header.Get(httpapi.ReplayedHeader) != "" {
			t.Fatalf("%s's subscription: %d %s", c.of.owner, a.code, a.body)
		}
		if n := fix.Count(`SELECT count(*) FROM subscriptions WHERE id = $1 AND workspace_id = $2`, sub.ID,
			string(c.of.cfg.Workspace)); n != 1 {
			t.Fatalf("%s's subscription isn't in their workspace", c.of.owner)
		}
		created[c] = sub.ID
		again := send(c, http.MethodPost, "/v1/subscriptions", "the-same-key", map[string]any{"name": "s"})
		if !bytes.Contains(again.body, []byte(sub.ID)) || again.header.Get(httpapi.ReplayedHeader) != "true" {
			t.Fatalf("%s's retry: %d %s", c.of.owner, again.code, again.body)
		}
		if a := send(c, http.MethodPost, "/v1/agents", "", map[string]any{"name": "helper", "jkt": newProofKey(t).jkt()}); a.code != http.StatusCreated {
			t.Fatalf("%s's agent: %d %s", c.of.owner, a.code, a.body)
		}
	}
	for c, theirs := range map[*client]string{alice: created[bob], bob: created[alice]} {
		if a := send(c, http.MethodGet, "/v1/subscriptions/"+theirs, "", nil); a.code != http.StatusNotFound {
			t.Errorf("%s reads the other's subscription: %d %s", c.of.owner, a.code, a.body)
		}
		if a := send(c, http.MethodGet, "/v1/subscriptions", "", nil); a.code != http.StatusOK ||
			!bytes.Contains(a.body, []byte(created[c])) || bytes.Contains(a.body, []byte(theirs)) {
			t.Errorf("%s's list: %d %s", c.of.owner, a.code, a.body)
		}
		if n := fix.Count(`SELECT count(*) FROM agents WHERE workspace_id = $1`, string(c.of.cfg.Workspace)); n != 1 {
			t.Errorf("%d agents in %s's workspace, want 1", n, c.of.owner)
		}
	}

	// A refusal is on the record of the caller's workspace, not of the one the gateway is configured with.
	refused := func(s *side) int {
		return fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = $2
			AND entry->'refusal'->>'code' = 'unauthenticated' AND convert_from(content, 'UTF8')::jsonb->>'principal' IS NOT NULL`,
			string(s.cfg.Workspace), httpapi.EventRequestRefused)
	}
	if a := send(bob, http.MethodGet, "/v1/me/passkeys", "", nil); a.code != http.StatusUnauthorized {
		t.Fatalf("/v1/me/passkeys: %d %s", a.code, a.body)
	}
	if h, o := refused(home), refused(other); h != 0 || o != 1 {
		t.Errorf("bob's refusal: %d entries at home, %d in bob's workspace, want 0 and 1", h, o)
	}

	// Each reads who they are in their own workspace, and how to confirm only where the gateway's settings hold.
	for _, c := range []*client{alice, bob} {
		a := send(c, http.MethodGet, "/v1/me", "", nil)
		var me map[string]any
		if err := json.Unmarshal(a.body, &me); err != nil || a.code != http.StatusOK {
			t.Fatalf("%s's /v1/me: %d %s", c.of.owner, a.code, a.body)
		}
		if me["workspace"] != string(c.of.cfg.Workspace) || me["principal"] == nil || me["handle"] != c.of.owner {
			t.Errorf("%s is %s", c.of.owner, a.body)
		}
		if (me["confirmation_method"] != nil) != (c == alice) || c == bob && (me["confirmation_method_changed_at"] != nil || me["passkey_needed"] != nil) {
			t.Errorf("%s reads the confirmation settings: %s", c.of.owner, a.body)
		}
	}
}

// The gateway's background work covers another workspace, one made while it runs, and what another gateway wrote.
func TestBackgroundWorkOfEveryWorkspace(t *testing.T) {
	home, other, _ := newSides(t)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); home.jobs.Run(ctx) }()
	defer func() { stop(); <-done }()
	numbered := func(by *side, wsp core.WorkspaceID, ready func(core.WorkspaceID) error) {
		t.Helper()
		if err := by.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			return by.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditSystem, Event: "test.entry", Time: time.Now()})
		}); err != nil {
			t.Fatal(err)
		}
		left := int64(1)
		for deadline := time.Now().Add(30 * time.Second); left > 0 || ready(wsp) != nil; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d entries without a number, %v, failing: %+v", wsp, left, ready(wsp), home.jobs.Failing())
			}
			if err := home.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
				left, err = q.CountUnsequencedAuditEntries(ctx, string(wsp))
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	spread := func(core.WorkspaceID) error { return nil } // its first rounds are spread over a minute
	numbered(home, home.cfg.Workspace, home.jobs.Ready)
	numbered(home, other.cfg.Workspace, spread)
	numbered(other, other.cfg.Workspace, spread) // its own runner doesn't run
	made := storetest.NewWorkspace(t, home.db, home.st, "carol", func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
		return errors.Join(home.keys.Backend(ctx, wsp), home.keys.Provision(ctx, q, wsp))
	})
	home.jobs.Created()
	numbered(home, made.ID, home.jobs.Ready)
	if f := home.jobs.Failing(); len(f) != 0 {
		t.Errorf("failing: %+v", f)
	}
}
