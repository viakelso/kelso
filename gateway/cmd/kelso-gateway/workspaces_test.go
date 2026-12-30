package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

const gwOrigin = "https://gw.test"

// A route mounted outside the OpenAPI document without a class stops the start.
func TestUnclassifiedRouteStopsTheStart(t *testing.T) {
	m := newClassedMux()
	m.handle(mcpserver.Path, http.NotFoundHandler())
	if _, err := m.handler(); err != nil {
		t.Fatal(err)
	}
	m.handle("/new", http.NotFoundHandler())
	m.handle("/", http.NotFoundHandler())
	if h, err := m.handler(); err == nil || h != nil || !strings.Contains(err.Error(), `"/new"`) {
		t.Fatalf("handler %v, err %v", h, err)
	}
}

// side is one workspace with a gateway configured for it. Both sides of a test share the database, the keyring and the
// origin, so each issues real credentials and only the workspace tells them apart.
type side struct {
	*gateway
	t       *testing.T
	owner   string // the owner's handle
	ownerID core.UserID
	account string
	db      *testkit.DB
}

// newSides returns the instance's own workspace and a second one.
func newSides(t *testing.T) (home, other *side, op *fakes.OIDC) {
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
	ctx, log := t.Context(), slog.New(slog.DiscardHandler)
	f := serveFlags{dir: dir, listen: "127.0.0.1:0", unboundSessions: true}
	g, err := assemble(ctx, f, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	fix := team.New(t, db)
	home = &side{gateway: g, t: t, owner: "alice", ownerID: g.cfg.Owner, db: db}
	home.account = fix.Scalar(`SELECT account_id FROM users WHERE id = $1`, string(home.ownerID)).(string)

	acc := fix.Account("bob")
	boot, err := g.st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Other", OwnerHandle: "bob", OwnerAccount: acc,
		Provision: func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
			if err := g.keys.Backend(ctx, wsp); err != nil {
				return err
			}
			return g.keys.Provision(ctx, q, wsp)
		}})
	if err != nil {
		t.Fatal(err)
	}
	fix.IndexOnly(string(boot.WorkspaceID), acc, string(boot.OwnerID))
	sd := state{dir: dir}
	kr, err := sd.keyring(false)
	if err != nil {
		t.Fatal(err)
	}
	g2 := &gateway{cfg: config{Workspace: boot.WorkspaceID, Owner: boot.OwnerID, Origin: g.cfg.Origin}, st: g.st, idn: g.idn,
		log: log, identity: g.identity, bound: g.bound}
	if err := g2.wire(ctx, sd, keys.Envelope(kr, g.st), f, core.SystemClock{}); err != nil {
		t.Fatal(err)
	}
	return home, &side{gateway: g2, t: t, owner: "bob", ownerID: boot.OwnerID, account: acc, db: db}, op
}

// cookie is a web session of the owner's account, with a grant for the side's workspace only.
func (s *side) cookie() string {
	s.t.Helper()
	v, id := b64.EncodeToString([]byte(rand.Text())), ids.New(ids.PrefixWebSession)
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
	r := httptest.NewRequest(http.MethodPost, gwOrigin+path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("DPoP", pk.proof(s.t, http.MethodPost, gwOrigin+path, nonce))
	return s.serve(r)
}

// A valid token or web session of another workspace in the same database reaches no operation of the API, and not
// /mcp, whatever Kelso-Workspace says.
func TestCredentialsOfAnotherWorkspaceReachNothing(t *testing.T) {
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
	for _, op := range apitest.Operations(t) {
		if !op.NeedsCaller() {
			continue
		}
		for _, name := range []string{"", string(other.cfg.Workspace), string(home.cfg.Workspace), store.DefaultSlug} {
			for how, r := range map[string]*http.Request{"token": withToken(home, op.Request(t, gwOrigin), api),
				"cookie": withCookie(op.Request(t, gwOrigin))} {
				if name != "" {
					r.Header.Set("Kelso-Workspace", name)
				}
				if a := home.serve(r); a.code != http.StatusUnauthorized || a.problem() != "unauthenticated" {
					t.Fatalf("%s, %s, Kelso-Workspace %q: %d %s", op.ID, how, name, a.code, a.body)
				}
			}
		}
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

// Every operation that finds its workspace from a credential refuses another workspace's, and refusing spends nothing:
// the same credential then works at its own gateway (a passkey ceremony excepted, which every try spends).
func TestCredentialOperationsRefuseAnotherWorkspaces(t *testing.T) {
	home, other, op := newSides(t)
	ctx, pk := t.Context(), newProofKey(t)
	fix := team.New(t, other.db)
	ok := func(a answer) (bool, answer) { return a.code == http.StatusOK, a }

	refresh := func() string {
		t.Helper()
		tr, err := redeemCode(t, other.gateway, pk, cliCode(t, other.gateway, pk, other.owner, "/v1"))
		if err != nil {
			t.Fatal(err)
		}
		return tr.RefreshToken
	}
	useRefresh := func(s *side, tok string) (bool, answer) {
		return ok(s.form(pk, "/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {"kelso-cli"},
			"refresh_token": {tok}}))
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
			code, tok := cliCode(t, other.gateway, pk, other.owner, "/v1"), refresh()
			return func(s *side) (bool, answer) {
				byCode, a := ok(s.form(pk, "/oauth2/token", url.Values{"grant_type": {"authorization_code"},
					"client_id": {"kelso-cli"}, "code": {code}, "code_verifier": {cliVerifier}, "redirect_uri": {cliRedirect}}))
				byRefresh, b := useRefresh(s, tok)
				if byCode != byRefresh {
					t.Errorf("code: %d %s; refresh token: %d %s", a.code, a.body, b.code, b.body)
				}
				return byCode, a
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
			if accepted, a := present(home); accepted {
				t.Fatalf("accepted at home: %d %s", a.code, a.body)
			}
			if accepted, a := present(other); !accepted {
				t.Fatalf("refused at its own gateway: %d %q %s", a.code, a.header.Get("Location"), a.body)
			}
		})
	}
}
