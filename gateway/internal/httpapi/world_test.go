package httpapi_test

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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

type testSigner struct {
	priv   ed25519.PrivateKey
	broken *atomic.Bool // set: the key can't be read any more
}

func (s testSigner) KeyID() string { return "key_test" }
func (s testSigner) Sign(_ context.Context, m []byte) ([]byte, error) {
	if s.broken.Load() {
		return nil, errors.New("the grant key can't be read")
	}
	return ed25519.Sign(s.priv, m), nil
}

type signerSource struct{ s testSigner }

func (s signerSource) GrantSigner(context.Context, core.WorkspaceID, core.Principal) (grant.Signer, error) {
	return s.s, nil
}

// staticConns is the world's connections; tests add some with world.addConnection.
type staticConns struct{ list []catalog.Connection }

func (c *staticConns) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
	return append([]catalog.Connection(nil), c.list...), nil
}

func (c *staticConns) Get(_ context.Context, _ core.WorkspaceID, x string) (catalog.Connection, error) {
	for _, conn := range c.list {
		if string(conn.Ref.ID) == x || conn.Ref.Label == x {
			return conn, nil
		}
	}
	return catalog.Connection{}, kelso.New(problem.NotFound, "connection")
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

// approvals adds to the fake what the real service does: Hold audits, Claim re-decides (allow), and Statement
// returns a real dCBOR statement.
type approvals struct {
	*fakes.ApprovalService
	audit *fakes.AuditLog
}

func (a approvals) Hold(ctx context.Context, h core.HoldRequest) (core.Approval, error) {
	ap, err := a.ApprovalService.Hold(ctx, h)
	if err == nil {
		_ = a.audit.Append(ctx, nil, core.AuditEntry{Workspace: h.Descriptor.Workspace, Kind: core.AuditApproval,
			Event: "approval.requested", Fields: map[string]any{"approval": string(ap.ID)}})
	}
	return ap, err
}

func (a approvals) Claim(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (core.Claimed, error) {
	c, err := a.ApprovalService.Claim(ctx, wsp, id)
	if err == nil {
		c.Decision = core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"fake-writes-ask"}}
	}
	return c, err
}

func (a approvals) Statement(ctx context.Context, p core.Principal, list []core.ApprovalID) (core.StatementToSign, error) {
	if len(list) == 0 {
		return core.StatementToSign{}, kelso.New(problem.InvalidInput, "approvals")
	}
	st, err := a.ApprovalService.Statement(ctx, p, list)
	if err != nil {
		return st, err
	}
	s := evidence.Statement{V: evidence.Version, Wsp: string(p.Workspace), Aid: string(list[0]), Nonce: make([]byte, 16), Iat: 1, Exp: 2,
		Brk: "brk_fake", Con: "con_x", Op: "github.issue.comment.create@1", Eff: []string{"outward"}, Root: string(p.Chain.Root()),
		Ch: make([]byte, 32), DH: make([]byte, 32), Bind: map[string]string{}, N: 1, Dec: "approve"}
	if st.Statement, err = s.Encode(); err != nil {
		return st, err
	}
	copy(st.Challenge[:], evidence.Challenge(st.Statement))
	return st, nil
}

// recordingTokens records the access requests the server verified. Requests are verified concurrently (a long
// poll runs next to other calls), so the record is guarded.
type recordingTokens struct {
	*fakes.TokenService
	mu   sync.Mutex
	reqs []core.AccessRequest
}

func (t *recordingTokens) VerifyAccess(ctx context.Context, req core.AccessRequest) (core.Principal, error) {
	t.mu.Lock()
	t.reqs = append(t.reqs, req)
	t.mu.Unlock()
	return t.TokenService.VerifyAccess(ctx, req)
}

// last is the most recent access request verified.
func (t *recordingTokens) last() core.AccessRequest {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.reqs[len(t.reqs)-1]
}

type world struct {
	t         *testing.T
	wsp       core.WorkspaceID
	user      core.PrincipalID
	srv       *httpapi.Server
	h         http.Handler
	router    *fakes.BrokerRouter
	repos     *repoLookups // the op runtime's broker: answers repo_id lookups, the rest goes to router
	policy    *fakes.PolicyEngine
	approvals approvals
	audit     *fakes.AuditLog
	authn     *fakes.Authenticator
	tokens    *recordingTokens
	passkeys  *fakes.PasskeyService
	authz     *fakes.AuthorizationServer
	pstore    *fakes.PolicyStore
	clock     *fakes.Clock
	reqCtx    context.Context // when set, the context of the requests do sends (a client that goes away)
	conns     *staticConns
	// signBroken makes every further grant fail to sign.
	signBroken atomic.Bool
	// tx runs the pipeline's transactions; nil gives them no queries.
	tx func(context.Context, core.WorkspaceID, func(q *store.Queries) error) error
}

// githubRegistry is the GitHub registry with the connector's ops replaced by ops, by id.
func githubRegistry(t testing.TB, ops ...kit.AnyOp) *catalog.Registry {
	t.Helper()
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	c := github.Connector()
	for _, o := range ops {
		for i, co := range c.Ops {
			if co.Definition().ID == o.Definition().ID {
				c.Ops[i] = o
			}
		}
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: c, Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

type option func(*httpapi.Config)

func newWorld(t *testing.T, opts ...option) *world { t.Helper(); return newWorldOps(t, nil, opts...) }

// newWorldOps is newWorld with GitHub ops replaced by stand-ins (githubRegistry).
func newWorldOps(t *testing.T, ops []kit.AnyOp, opts ...option) *world {
	t.Helper()
	return newWorldPipeline(t, ops, func(*pipeline.Config) {}, opts...)
}

// newWorldPipeline is newWorldOps with the pipeline altered by alter.
func newWorldPipeline(t *testing.T, ops []kit.AnyOp, alter func(*pipeline.Config), opts ...option) *world {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, wsp: core.WorkspaceID(ids.New(ids.PrefixWorkspace)), user: core.PrincipalID(ids.New(ids.PrefixUser)),
		router: &fakes.BrokerRouter{Broker: core.BrokerID(ids.New(ids.PrefixBroker))}, policy: &fakes.PolicyEngine{},
		audit: &fakes.AuditLog{}, clock: fakes.NewClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))}
	w.approvals = approvals{ApprovalService: &fakes.ApprovalService{}, audit: w.audit}
	w.tokens = &recordingTokens{TokenService: &fakes.TokenService{}}
	w.authn = &fakes.Authenticator{Principal: w.principal()}
	w.passkeys = &fakes.PasskeyService{Principal: w.principal(), Code: "enrol-code"}
	w.authz = &fakes.AuthorizationServer{Issuer: "https://gw.test", Tokens: w.tokens.TokenService, Clock: w.clock}
	w.pstore = &fakes.PolicyStore{}
	conn := catalog.Connection{Ref: core.ConnectionRef{ID: core.ConnectionID(ids.New(ids.PrefixConnection)),
		Label: "work-github", Connector: "github", Scope: "shared",
		Broker: core.BrokerRef{Group: core.BrokerGroupID(ids.New(ids.PrefixBrokerGroup)), Assurance: "none"}},
		Major: 1, Status: catalog.StatusActive, Config: map[string]string{}}
	conns := &staticConns{list: []catalog.Connection{conn}}
	w.conns = conns
	reg := githubRegistry(t, ops...)
	cat := catalog.New(reg, conns, nil)
	// Declared reads on, as serve.go wires them: GitHub writes resolve repo_id with one, which w.repos answers.
	var p *pipeline.Pipeline
	w.repos = &repoLookups{BrokerRouter: w.router}
	rt, err := opruntime.New(opruntime.Config{Registry: reg, Connections: conns, Router: w.repos,
		Signer: signerSource{testSigner{priv, &w.signBroken}}, Approvals: w.approvals, Cursors: cursorKey{}, Issuer: "https://gw.test",
		Audit: func(ctx context.Context, e core.AuditEntry) error { return w.audit.Append(ctx, nil, e) },
		Screen: opruntime.ReadScreenFunc(func(ctx context.Context, pr core.Principal, con core.ConnectionID, op string,
			v int, out json.RawMessage) (json.RawMessage, error) {
			return p.ScreenRead(ctx, pr, con, op, v, out)
		}),
		Authorize: opruntime.ReadAuthorizerFunc(func(ctx context.Context, pr core.Principal, con core.ConnectionID, op string,
			v int, in json.RawMessage) error {
			return p.AuthorizeRead(ctx, pr, con, op, v, in)
		})})
	if err != nil {
		t.Fatal(err)
	}
	results := pipeline.NewResults(w.clock, 0, 0)
	w.approvals.Recording = results.Recording
	pcfg := pipeline.Config{Consents: fakes.NoConsents, Catalog: cat, Runtime: rt, Planner: rt, Policy: w.policy,
		Approvals: w.approvals, Filter: &fakes.ContentFilter{}, FieldMaps: cat, Audit: w.audit, Results: results,
		RawConnections: cat, RawClassifier: rt,
		Outbound: pipeline.SecretCheck{Issuer: "https://gw.example"},
		Tx: func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
			if w.tx != nil {
				return w.tx(ctx, wsp, fn)
			}
			return fn(nil)
		}}
	alter(&pcfg)
	p, err = pipeline.New(pcfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg := httpapi.Config{Workspace: w.wsp, PublicOrigin: "https://gw.test/", Authenticator: w.authn, Tokens: w.tokens,
		Passkeys: w.passkeys, AS: w.authz, TokenAdmin: &fakes.TokenAdmin{}, Policy: w.policy, PolicyStore: w.pstore,
		Approvals: w.approvals, Audit: w.audit, AuditMembers: &fakes.Membership{}, Catalog: cat, Describer: rt, Pipeline: p, Results: results,
		RP: webauthn.RelyingParty{ID: "gw.test", Origin: "https://gw.test"}, Executor: func(fn func()) { fn() },
		Clock: w.clock, Log: slog.New(slog.NewTextHandler(tlog{t}, nil)),
		Accounts: routing.NewAccounts(cat, nil),
		Consents: fakes.NoConsents}
	for _, o := range opts {
		o(&cfg)
	}
	if w.srv, err = httpapi.New(cfg); err != nil {
		t.Fatal(err)
	}
	w.h = w.srv.Handler()
	return w
}

func (w *world) principal(scopes ...string) core.Principal {
	if scopes == nil {
		scopes = []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeCatalogRead, core.ScopeApprovalsDecide,
			core.ScopeApprovalsWait, core.ScopeAuditRead, core.ScopeAdminAudit, core.ScopeAdminPolicy}
	}
	return core.Principal{Workspace: w.wsp, ID: w.user, Kind: ids.KindUser, Level: core.LevelStandard, Scopes: scopes,
		Chain: core.Chain{IDs: []core.PrincipalID{w.user}}}
}

// token registers a bearer token for a principal.
func (w *world) token(p core.Principal) string {
	tok := "tok-" + ids.New(ids.PrefixChallenge)
	w.tokens.Issue(tok, p)
	return tok
}

type resp struct {
	code int
	h    http.Header
	body []byte
}

func (r resp) problem() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(r.body, &m)
	return m
}

func (r resp) json(v any) {
	if err := json.Unmarshal(r.body, v); err != nil {
		panic(err)
	}
}

// do sends a request; headers are name, value pairs. A body that is a string is sent as is.
func (w *world) do(method, path string, body any, headers ...string) resp {
	w.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = bytes.NewBufferString(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			w.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	r := httptest.NewRequest(method, "https://gw.test"+path, rd)
	if w.reqCtx != nil {
		r = r.WithContext(w.reqCtx)
	}
	r.RemoteAddr = "192.0.2.10:5555"
	if body != nil && r.Header.Get("Content-Type") == "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, r)
	return resp{code: rec.Code, h: rec.Header(), body: rec.Body.Bytes()}
}

// send sends a request with a bearer token of p.
func (w *world) send(p core.Principal, method, path string, body any, headers ...string) resp {
	w.t.Helper()
	return w.do(method, path, body, append([]string{"Authorization", "Bearer " + w.token(p)}, headers...)...)
}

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

// tlog writes the server's log to the test log.
type tlog struct{ t *testing.T }

func (l tlog) Write(b []byte) (int, error) { l.t.Log(string(b)); return len(b), nil }
