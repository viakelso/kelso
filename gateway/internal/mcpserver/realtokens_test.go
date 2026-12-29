package mcpserver_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

const loopback = "http://127.0.0.1:53682/callback"

// tokenEnv is the real token service on a throwaway Postgres, with nonces on (05 DPoP), an MCP client with DPoP
// and one allowed to fall back to bearer.
type tokenEnv struct {
	t     *testing.T
	svc   *tokens.Service
	wsp   ids.WorkspaceID
	owner ids.UserID
	clock *testkit.Clock
}

func newTokenEnv(t *testing.T) *tokenEnv {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	ctx := context.Background()
	st, err := store.Open(ctx, db.AppDSN, store.Options{MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	clock := testkit.NewClock(time.Now().UTC().Truncate(time.Second))
	km := keys.New(st, fakes.NewKeyWrapper(), keys.WithClock(clock.Now))
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Home", OwnerHandle: "alice", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	clients := append(tokens.DefaultClients(), tokens.Client{ID: "plain-mcp-client", Name: "An MCP client without DPoP",
		RedirectURIs: []string{loopback}, Grants: []string{tokens.GrantAuthorizationCode, tokens.GrantRefreshToken},
		AllowBearer: true}, tokens.Client{ID: "mcp-client", Name: "An MCP client with DPoP",
		RedirectURIs: []string{loopback}, Grants: []string{tokens.GrantAuthorizationCode, tokens.GrantRefreshToken}})
	svc, err := tokens.New(tokens.Config{Issuer: origin, Clients: clients},
		tokens.Deps{Store: st, Keys: km, Clock: clock, Audit: &fakes.AuditLog{}, StepUp: &fakes.Authenticator{}})
	if err != nil {
		t.Fatal(err)
	}
	return &tokenEnv{t: t, svc: svc, wsp: res.WorkspaceID, owner: res.OwnerID, clock: clock}
}

// token runs authorization code + PKCE for the owner, for a resource, with a DPoP key or (k nil) as bearer.
func (e *tokenEnv) token(client string, k *tokenstest.Key, resource string) core.TokenResult {
	e.t.Helper()
	ctx := context.Background()
	v, c := tokenstest.PKCE()
	web := core.Principal{Workspace: e.wsp, ID: core.PrincipalID(e.owner), Kind: ids.KindUser, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(e.owner)}}, WebSession: "wss_test", AuthTime: e.clock.Now()}
	ar, err := e.svc.DecideAuthorization(ctx, web, core.AuthorizeRequest{ResponseType: "code", ClientID: client,
		RedirectURI: loopback, CodeChallenge: c, CodeChallengeMethod: "S256", State: "s",
		Scope: "ops:read ops:write catalog:read approvals:wait", Resource: origin + resource},
		core.AuthorizationDecision{Allow: true, PasskeyAt: web.AuthTime})
	if err != nil || ar.RedirectURI == "" {
		e.t.Fatalf("authorize: %v %+v", err, ar)
	}
	u, err := url.Parse(ar.RedirectURI)
	if err != nil {
		e.t.Fatal(err)
	}
	req := core.TokenRequest{GrantType: tokens.GrantAuthorizationCode, ClientID: client, Code: u.Query().Get("code"),
		CodeVerifier: v, RedirectURI: loopback, Method: "POST", URL: origin + "/oauth2/token"}
	for range 2 {
		if k != nil {
			req.DPoP = k.Proof("POST", req.URL, tokenstest.ProofOpts{IAT: e.clock.Now(), Nonce: nonceOf(err)})
		}
		var r core.TokenResult
		if r, err = e.svc.Token(ctx, e.wsp, req); err == nil {
			return r
		}
	}
	e.t.Fatalf("token: %v", err)
	return core.TokenResult{}
}

func nonceOf(err error) string {
	var oe *core.OAuthError
	if errors.As(err, &oe) {
		return oe.DPoPNonce
	}
	return ""
}

// dpopTransport signs a DPoP proof for every request, over the gateway's public URL of /mcp, and answers one
// use_dpop_nonce challenge per request with the nonce the endpoint sent.
type dpopTransport struct {
	tok   string
	key   *tokenstest.Key
	clock *testkit.Clock
	next  http.RoundTripper

	mu    sync.Mutex
	nonce string
	sent  int
}

func (d *dpopTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}
	for attempt := 0; ; attempt++ {
		rr := r.Clone(r.Context())
		rr.Body = io.NopCloser(bytes.NewReader(body))
		d.mu.Lock()
		nonce := d.nonce
		d.sent++
		d.mu.Unlock()
		rr.Header.Set("Authorization", "DPoP "+d.tok)
		rr.Header.Set("DPoP", d.key.Proof(r.Method, origin+mcpserver.Path,
			tokenstest.ProofOpts{AccessToken: d.tok, Nonce: nonce, IAT: d.clock.Now()}))
		res, err := d.next.RoundTrip(rr)
		if err != nil || res.StatusCode != http.StatusUnauthorized || res.Header.Get("DPoP-Nonce") == "" || attempt > 0 {
			return res, err
		}
		_ = res.Body.Close()
		d.mu.Lock()
		d.nonce = res.Header.Get("DPoP-Nonce")
		d.mu.Unlock()
	}
}

// TestRealTokensAtTheEndpoint runs the endpoint with the real token service: a DPoP-bound token for /mcp works for
// the official client (with the nonce dance), a proof is single-use, a bound token can't be downgraded to Bearer, a
// /v1 token is refused at /mcp, and a client configured for bearer gets a standard token of at most 15 minutes that
// the endpoint accepts.
func TestRealTokensAtTheEndpoint(t *testing.T) {
	e := newTokenEnv(t)
	w := newWorld(t, func(c *mcpserver.Config) { c.Workspace, c.Tokens, c.Nonces = e.wsp, e.svc, e.svc })
	w.router.Func = okRepo
	ctx := t.Context()

	key := tokenstest.NewES256()
	tr := e.token("mcp-client", key, "/mcp")
	if tr.TokenType != "DPoP" {
		t.Fatalf("token type %s", tr.TokenType)
	}
	dt := &dpopTransport{tok: tr.AccessToken, key: key, clock: e.clock, next: http.DefaultTransport}
	c := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1"}, nil)
	cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: w.srv.URL + mcpserver.Path,
		HTTPClient: &http.Client{Transport: dt}}, &mcp.ClientSessionOptions{ProtocolVersion: mcpserver.Revision})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer cs.Close()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "github_repo_get", Arguments: map[string]any{"owner": "acme", "name": "api"}})
	if err != nil || res.IsError {
		t.Fatalf("call: %v %+v", err, res)
	}
	if dt.nonce == "" {
		t.Fatal("the endpoint never asked for a nonce")
	}

	// A proof is spent once.
	proof := key.Proof("POST", origin+mcpserver.Path, tokenstest.ProofOpts{AccessToken: tr.AccessToken, Nonce: dt.nonce, IAT: e.clock.Now()})
	hdr := []string{"Authorization", "DPoP " + tr.AccessToken, "DPoP", proof}
	if r := w.list(hdr...); r.code != 200 {
		t.Fatalf("first use: %d %s", r.code, r.body)
	}
	if r := w.list(hdr...); r.code != http.StatusUnauthorized || r.json()["code"] != "invalid_dpop" {
		t.Fatalf("replay: %d %s", r.code, r.body)
	}
	// No downgrade to Bearer.
	if r := w.list("Authorization", "Bearer "+tr.AccessToken); r.code != http.StatusUnauthorized || r.json()["code"] != "invalid_dpop" {
		t.Fatalf("downgrade: %d %s", r.code, r.body)
	}
	// A proof for another URL doesn't pass.
	other := key.Proof("POST", origin+"/v1/catalog", tokenstest.ProofOpts{AccessToken: tr.AccessToken, Nonce: dt.nonce, IAT: e.clock.Now()})
	if r := w.list("Authorization", "DPoP "+tr.AccessToken, "DPoP", other); r.code != http.StatusUnauthorized {
		t.Fatalf("htu: %d %s", r.code, r.body)
	}

	// A token for the REST API isn't one for /mcp.
	v1 := e.token("mcp-client", key, "/v1")
	if r := w.list("Authorization", "DPoP "+v1.AccessToken, "DPoP", key.Proof("POST", origin+mcpserver.Path,
		tokenstest.ProofOpts{AccessToken: v1.AccessToken, Nonce: dt.nonce, IAT: e.clock.Now()})); r.code != http.StatusUnauthorized ||
		r.json()["code"] != "unauthenticated" || !strings.Contains(r.h.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("audience: %d %s", r.code, r.body)
	}

	// The bearer fallback: standard, at most 15 minutes, accepted.
	bt := e.token("plain-mcp-client", nil, "/mcp")
	if bt.TokenType != "Bearer" || bt.ExpiresIn <= 0 || bt.ExpiresIn > 15*60 {
		t.Fatalf("bearer token %+v", bt)
	}
	if r := w.list("Authorization", "Bearer "+bt.AccessToken); r.code != 200 {
		t.Fatalf("bearer: %d %s", r.code, r.body)
	}
	body, h := call(1, "github_repo_get", map[string]any{"owner": "acme", "name": "api"})
	if res := result(t, w.post(body, append([]string{"Authorization", "Bearer " + bt.AccessToken}, h...)...)); res["isError"] == true {
		t.Fatalf("bearer call: %v", res)
	}
}
