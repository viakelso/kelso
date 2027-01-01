package mcpserver_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/view"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	sdkview "viakelso.com/kelso/sdk/go/view"
)

const origin = "https://gw.test"

type testSigner struct{ priv ed25519.PrivateKey }

func (s testSigner) KeyID() string { return "key_test" }
func (s testSigner) Sign(_ context.Context, m []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, m), nil
}

type signerSource struct{ s testSigner }

func (s signerSource) GrantSigner(context.Context, core.WorkspaceID, core.Principal) (grant.Signer, error) {
	return s.s, nil
}

// conns is a mutable connection list, so tests can change the catalog under an open listen stream.
type conns struct {
	mu   sync.Mutex
	list []catalog.Connection
}

func (c *conns) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]catalog.Connection(nil), c.list...), nil
}

func (c *conns) Get(_ context.Context, _ core.WorkspaceID, x string) (catalog.Connection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, conn := range c.list {
		if string(conn.Ref.ID) == x || conn.Ref.Label == x {
			return conn, nil
		}
	}
	return catalog.Connection{}, kelso.New(problem.NotFound, "connection")
}

func (c *conns) add(conn catalog.Connection) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.list = append(c.list, conn)
}

type cursorKey struct{}

func (cursorKey) CursorKey(context.Context, core.WorkspaceID) ([]byte, uint32, error) {
	return make([]byte, 32), 1, nil
}
func (cursorKey) CursorKeyVersion(_ context.Context, _ core.WorkspaceID, v uint32) ([]byte, error) {
	if v != 1 {
		return nil, errors.New("unknown cursor key version")
	}
	return make([]byte, 32), nil
}

// approvals adds to the fake what the real service does at execution: Claim re-decides (allow).
type approvals struct{ *fakes.ApprovalService }

func (a approvals) Claim(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (core.Claimed, error) {
	c, err := a.ApprovalService.Claim(ctx, wsp, id)
	if err == nil {
		c.Decision = core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"fake-writes-ask"}}
	}
	return c, err
}

// world is a gateway with the real catalog, op runtime and pipeline over the GitHub connector, fake ports, and the
// MCP endpoint under test on an httptest server.
type world struct {
	t         testing.TB
	wsp       core.WorkspaceID
	user      core.PrincipalID
	family    core.FamilyID
	filter    *fakes.ContentFilter
	conns     *conns
	router    *fakes.BrokerRouter
	repos     *repoLookups // the op runtime's broker: answers repo_id lookups, the rest goes to router
	policy    *fakes.PolicyEngine
	approvals approvals
	audit     *fakes.AuditLog
	refusals  *fakes.AuditLog
	tokens    *fakes.TokenService
	sessions  *fakes.TokenAdmin
	pipe      *pipeline.Pipeline
	results   *pipeline.Results
	mcp       *mcpserver.Server
	srv       *httptest.Server
	ids       map[core.ConnectionID]string // the accounts at the services, by connection
}

// identities are the accounts at the services, as the broker's identity probe reports them.
func (w *world) identities(context.Context, core.WorkspaceID) (map[core.ConnectionID]string, error) {
	return w.ids, nil
}

// withView decodes the Kelso-View header into the request context, as the gateway's middleware does in front of
// /mcp (httpapi.Server.WithView).
func withView(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		v, ok, err := view.Parse(r.Header.Values(view.Header))
		if err != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
			return
		}
		if ok {
			r = r.WithContext(view.NewContext(r.Context(), v))
		}
		next.ServeHTTP(rw, r)
	})
}

func registry(t testing.TB) *catalog.Registry {
	t.Helper()
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: github.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func connection(label string) catalog.Connection { return connectionOf("github", label) }

// connectionOf is an active connection of a connector's major 1.
func connectionOf(connector, label string) catalog.Connection {
	return catalog.Connection{Ref: core.ConnectionRef{ID: core.ConnectionID(ids.New(ids.PrefixConnection)),
		Label: label, Connector: connector, Scope: "shared",
		Broker: core.BrokerRef{Group: core.BrokerGroupID(ids.New(ids.PrefixBrokerGroup)), Assurance: "none"}},
		Major: 1, Status: catalog.StatusActive, Config: map[string]string{}}
}

func newWorld(t testing.TB, opts ...func(*mcpserver.Config)) *world {
	t.Helper()
	return newWorldOn(t, registry(t), connection("work-github"), opts...)
}

// newWorldOn is newWorld over a registry, with one first connection.
func newWorldOn(t testing.TB, reg *catalog.Registry, first catalog.Connection, opts ...func(*mcpserver.Config)) *world {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, wsp: core.WorkspaceID(ids.New(ids.PrefixWorkspace)), user: core.PrincipalID(ids.New(ids.PrefixUser)),
		family: core.FamilyID(ids.New(ids.PrefixFamily)), filter: &fakes.ContentFilter{},
		conns: &conns{list: []catalog.Connection{first}}, policy: &fakes.PolicyEngine{},
		router: &fakes.BrokerRouter{Broker: core.BrokerID(ids.New(ids.PrefixBroker))}, audit: &fakes.AuditLog{},
		refusals: &fakes.AuditLog{}, tokens: &fakes.TokenService{}, sessions: &fakes.TokenAdmin{}}
	w.approvals = approvals{&fakes.ApprovalService{}}
	cat := catalog.New(reg, w.conns, nil)
	// Declared reads on, as serve.go wires them: GitHub writes resolve repo_id with one, which w.repos answers.
	w.repos = &repoLookups{BrokerRouter: w.router}
	rt, err := opruntime.New(opruntime.Config{Registry: reg, Connections: w.conns, Router: w.repos,
		Signer: signerSource{testSigner{priv}}, Approvals: w.approvals, Cursors: cursorKey{}, Issuer: origin,
		Audit: func(ctx context.Context, e core.AuditEntry) error { return w.audit.Append(ctx, nil, e) },
		Screen: opruntime.ReadScreenFunc(func(ctx context.Context, pr core.Principal, con core.ConnectionID, op string,
			v int, out json.RawMessage) (json.RawMessage, error) {
			return w.pipe.ScreenRead(ctx, pr, con, op, v, out)
		}),
		Authorize: opruntime.ReadAuthorizerFunc(func(ctx context.Context, pr core.Principal, con core.ConnectionID, op string,
			v int, in json.RawMessage) error {
			return w.pipe.AuthorizeRead(ctx, pr, con, op, v, in)
		})})
	if err != nil {
		t.Fatal(err)
	}
	w.results = pipeline.NewResults(nil, 0, 0)
	w.approvals.Recording = w.results.Recording
	w.pipe, err = pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: cat, Runtime: rt, Planner: rt, Policy: w.policy,
		Approvals: w.approvals, Filter: w.filter, FieldMaps: cat, Audit: w.audit, Results: w.results,
		RawConnections: cat, RawClassifier: rt,
		Tx: func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) }})
	if err != nil {
		t.Fatal(err)
	}
	cfg := mcpserver.Config{Workspace: w.wsp, PublicOrigin: origin + "/", Tokens: w.tokens,
		Nonces: &fakes.AuthorizationServer{Issuer: origin}, Catalog: cat, Pipeline: w.pipe, Approvals: w.approvals,
		Access: &fakes.AccessWatcher{Current: func(ctx context.Context, p core.Principal) (core.Principal, error) {
			if p.Family == "" || !p.TokenExpiresAt.IsZero() && !time.Now().Before(p.TokenExpiresAt) {
				return core.Principal{}, kelso.New(problem.Unauthenticated, "")
			}
			return w.tokens.CheckLineage(ctx, p.Workspace, p.Family, core.Descriptor{Principal: p})
		}},
		Results: w.results, Sessions: w.sessions, Version: "test",
		// Accounts chosen as the REST API does; a budget and a tool cap that keep the whole GitHub catalog direct (its
		// 37 ops and the fixed tools pass the default cap of 40), unless a test's view or option sets them.
		Accounts: routing.NewAccounts(cat, w.identities), Identities: w.identities, Budget: sdkview.MaxBudget,
		ToolLimit: 2 * mcpserver.DefaultToolLimit,
		Refusals:  func(ctx context.Context, e core.AuditEntry) error { return w.refusals.Append(ctx, nil, e) },
		Log:       slog.New(slog.NewTextHandler(tlog{t}, nil))}
	for _, o := range opts {
		o(&cfg)
	}
	if w.mcp, err = mcpserver.New(cfg); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(mcpserver.Path, withView(w.mcp.Handler()))
	w.srv = httptest.NewServer(mux)
	t.Cleanup(w.srv.Close)
	return w
}

// principal is the user with the scopes an MCP client usually holds (all when scopes is nil).
func (w *world) principal(scopes ...string) core.Principal {
	if scopes == nil {
		scopes = []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeCatalogRead, core.ScopeApprovalsWait}
	}
	return core.Principal{Workspace: w.wsp, ID: w.user, Kind: ids.KindUser, Level: core.LevelStandard, Scopes: scopes,
		Chain: core.Chain{IDs: []core.PrincipalID{w.user}}, Family: w.family, DPoP: true}
}

// token registers an access token for p.
func (w *world) token(p core.Principal) string {
	tok := "tok-" + ids.New(ids.PrefixChallenge)
	w.tokens.Issue(tok, p)
	return tok
}

// auth adds a token to every request (DPoP scheme with a placeholder proof: the fake token service checks presence).
type auth struct {
	tok  string
	view string // the Kelso-View header, when set
	next http.RoundTripper
	mu   sync.Mutex
	reqs []*http.Request
}

func (a *auth) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "DPoP "+a.tok)
	r.Header.Set("DPoP", "proof")
	if a.view != "" {
		r.Header.Set(sdkview.Header, a.view)
	}
	a.mu.Lock()
	a.reqs = append(a.reqs, r)
	a.mu.Unlock()
	return a.next.RoundTrip(r)
}

// client connects the official MCP client to the endpoint as p, at the protocol version.
func (w *world) client(p core.Principal, version string, opts *mcp.ClientOptions) *mcp.ClientSession {
	w.t.Helper()
	return w.clientView(p, version, opts, nil)
}

// clientView is client sending a Kelso-View on every request, as `kelso mcp` does (nil: none).
func (w *world) clientView(p core.Principal, version string, opts *mcp.ClientOptions, v *sdkview.View) *mcp.ClientSession {
	w.t.Helper()
	a := &auth{tok: w.token(p), next: http.DefaultTransport}
	if v != nil {
		enc, err := v.Encode()
		if err != nil {
			w.t.Fatal(err)
		}
		a.view = enc
	}
	tr := &mcp.StreamableClientTransport{Endpoint: w.srv.URL + mcpserver.Path, HTTPClient: &http.Client{Transport: a}}
	c := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1"}, opts)
	ctx, cancel := context.WithTimeout(w.t.Context(), 20*time.Second)
	defer cancel()
	cs, err := c.Connect(ctx, tr, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		w.t.Fatalf("connect (%s): %v", version, err)
	}
	w.t.Cleanup(func() { _ = cs.Close() })
	return cs
}

type resp struct {
	code int
	h    http.Header
	body []byte
}

func (r resp) json() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(r.body, &m)
	return m
}

// post sends one raw JSON-RPC message to /mcp; headers are name, value pairs (an empty value removes the header).
func (w *world) post(body string, headers ...string) resp {
	w.t.Helper()
	return w.request(http.MethodPost, body, headers...)
}

func (w *world) request(method, body string, headers ...string) resp {
	w.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r, err := http.NewRequestWithContext(w.t.Context(), method, w.srv.URL+mcpserver.Path, rd)
	if err != nil {
		w.t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Mcp-Protocol-Version", mcpserver.Revision)
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i+1] == "" {
			r.Header.Del(headers[i])
			continue
		}
		r.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{code: res.StatusCode, h: res.Header, body: b}
}

// as returns the Authorization and DPoP headers for p.
func (w *world) as(p core.Principal) []string {
	return []string{"Authorization", "DPoP " + w.token(p), "DPoP", "proof"}
}

// meta is the per-request _meta of the pinned revision.
const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
	`"io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`

// call is a raw tools/call message of the pinned revision.
func call(id int, tool string, args any) (string, []string) {
	a, _ := json.Marshal(args)
	return `{"jsonrpc":"2.0","id":` + itoa(id) + `,"method":"tools/call","params":{` + meta + `,"name":"` + tool +
		`","arguments":` + string(a) + `}}`, []string{"Mcp-Method", "tools/call", "Mcp-Name", tool}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func okRepo(req core.ExecRequest) (core.ExecResult, error) {
	body := []byte(`{"full_name":"acme/api","name":"api","owner":{"login":"acme"},"private":false,"default_branch":"main"}`)
	return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
		Http: &brokerv1.HttpResponse{Status: 200, BodySize: uint64(len(body))}}, Body: body}, nil
}

func okComment(req core.ExecRequest) (core.ExecResult, error) {
	body := []byte(`{"id":1,"body":"LGTM","user":{"login":"acme"},"html_url":"https://github.com/acme/api/issues/7#c1","created_at":"2026-01-01T00:00:00Z"}`)
	return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
		Http: &brokerv1.HttpResponse{Status: 201}}, Body: body}, nil
}

// structured decodes a tool result's structuredContent.
func structured(t *testing.T, r *mcp.CallToolResult) map[string]any {
	t.Helper()
	b, err := json.Marshal(r.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("structuredContent %s", b)
	}
	return m
}

func texts(r *mcp.CallToolResult) []string {
	var out []string
	for _, c := range r.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			out = append(out, tc.Text)
		}
	}
	return out
}

// tlog writes the server's log to the test log.
type tlog struct{ t testing.TB }

func (l tlog) Write(b []byte) (int, error) { l.t.Log(string(bytes.TrimSpace(b))); return len(b), nil }
