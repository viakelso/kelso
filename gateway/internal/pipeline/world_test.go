package pipeline_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// testSigner is an in-memory Ed25519 grant signer.
type testSigner struct {
	kid    string
	priv   ed25519.PrivateKey
	broken *atomic.Bool                 // set: the key can't be read any more
	stop   *atomic.Pointer[kelso.Error] // set: what the gateway's signer refuses with before it asks the judge
}

func (s testSigner) KeyID() string { return s.kid }
func (s testSigner) Sign(ctx context.Context, m []byte) ([]byte, error) {
	if no := s.stop.Load(); no != nil {
		return nil, no
	}
	if j := core.JudgeFrom(ctx); j != nil { // as the gateway's signer
		if err := j.May(ctx); err != nil {
			return nil, err
		}
	}
	if s.broken.Load() {
		return nil, errors.New("the grant key can't be read")
	}
	return ed25519.Sign(s.priv, m), nil
}

type signerSource struct{ s testSigner }

func (s signerSource) GrantSigner(context.Context, core.WorkspaceID, core.Principal) (grant.Signer, error) {
	return s.s, nil
}

// staticConns is a fixed connection list.
type staticConns struct {
	list []catalog.Connection
	more *[]catalog.Connection // those a test adds beside the first (world.secondConnection)
}

func (c staticConns) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
	return c.all(), nil
}

func (c staticConns) all() []catalog.Connection {
	out := append([]catalog.Connection(nil), c.list...)
	if c.more != nil {
		out = append(out, *c.more...)
	}
	return out
}

func (c staticConns) Get(_ context.Context, _ core.WorkspaceID, x string) (catalog.Connection, error) {
	for _, conn := range c.all() {
		if string(conn.Ref.ID) == x || conn.Ref.Label == x {
			return conn, nil
		}
	}
	return catalog.Connection{}, kelso.New(problem.NotFound, "connection")
}

type cursorKey struct{ k []byte }

func (c cursorKey) CursorKey(context.Context, core.WorkspaceID) ([]byte, uint32, error) {
	return c.k, 1, nil
}
func (c cursorKey) CursorKeyVersion(_ context.Context, _ core.WorkspaceID, v uint32) ([]byte, error) {
	if v != 1 {
		return nil, errors.New("unknown cursor key version")
	}
	return c.k, nil
}

// approvalsLikeAP adds to the fake what the real service does and the fake doesn't: Hold appends
// approval.requested, and Claim returns the re-decision (allow, the approval counted).
type approvalsLikeAP struct {
	*fakes.ApprovalService
	audit *fakes.AuditLog
}

func (a approvalsLikeAP) Hold(ctx context.Context, h core.HoldRequest) (core.Approval, error) {
	ap, err := a.ApprovalService.Hold(ctx, h)
	if err == nil {
		_ = a.audit.Append(ctx, nil, core.AuditEntry{Workspace: h.Descriptor.Workspace, Kind: core.AuditApproval,
			Event: "approval.requested", Fields: map[string]any{"approval": string(ap.ID), "call": string(h.Call)}})
	}
	return ap, err
}

func (a approvalsLikeAP) Claim(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (core.Claimed, error) {
	c, err := a.ApprovalService.Claim(ctx, wsp, id)
	if err == nil {
		c.Decision = core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"fake-writes-ask"}}
		by := c.Descriptor.Principal
		c.Again = func(context.Context, core.ConnectionNow) (core.Principal, error) { return by, nil }
		if editClaim != nil {
			editClaim(&c)
		}
	}
	return c, err
}

// editClaim, when set, changes what Claim returns (a test's tampering).
var editClaim func(*core.Claimed)

// world is a gateway pipeline over the real catalog and op runtime with the github connector, and fakes for every
// other port.
type world struct {
	// binary is what the files rules say of a raw response's binary body (opruntime.FilePolicy.CheckBinary); nil
	// refuses it, as a world with no files rules.
	binary    func(body []byte) (string, bool, error)
	t         *testing.T
	wsp       core.WorkspaceID
	user      core.PrincipalID
	conn      catalog.Connection
	conns     staticConns // what the catalog reads: conns.list[0] is conn as it is now
	pub       ed25519.PublicKey
	signer    testSigner
	router    *fakes.BrokerRouter
	repos     *repoLookups // the op runtime's broker: answers repo_id lookups, the rest goes to router
	policy    *fakes.PolicyEngine
	activity  *activityLog // the connection activity the pipeline noted (activity_test.go)
	approvals approvalsLikeAP
	audit     *fakes.AuditLog
	filter    *fakes.ContentFilter
	cat       *catalog.Catalog
	rt        *opruntime.Runtime
	p         *pipeline.Pipeline
	results   *pipeline.Results
	patterns  *ownerPatterns           // The owner's request patterns (raw_test.go)
	pins      *toolPins                // 2r: the owner's pinned vendor tools (mcp_test.go)
	outbound  pipeline.OutboundChecker // step 4; nil checks nothing (outbound_test.go)
	app       string                   // for whom the principal calls, "" for the person
	consents  consents.Known           // what the brokers reported of them (consents_test.go)

	mu    sync.Mutex
	steps map[core.CallID][]pipeline.Step
}

// githubRegistryOps is the GitHub registry with the manifest altered by alter and the connector's ops replaced
// by ops (by id and version) first.
func githubRegistryOps(t testing.TB, ops []kit.AnyOp, alter ...func(*manifest.Manifest)) *catalog.Registry {
	t.Helper()
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range alter {
		f(&m)
	}
	c := github.Connector()
	for _, o := range ops {
		for i, co := range c.Ops {
			if co.Definition().ID == o.Definition().ID && co.Definition().Version == o.Definition().Version {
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

func newWorld(t *testing.T) *world { t.Helper(); return newWorldWith(t, nil) }

// newWorldWith is newWorld with the connection altered by conn first, and the GitHub manifest by alter.
func newWorldWith(t *testing.T, conn func(*catalog.Connection), alter ...func(*manifest.Manifest)) *world {
	t.Helper()
	return newWorldOps(t, conn, nil, alter...)
}

// newWorldOps is newWorldWith with GitHub ops replaced by stand-ins (githubRegistryOps).
func newWorldOps(t *testing.T, conn func(*catalog.Connection), ops []kit.AnyOp, alter ...func(*manifest.Manifest)) *world {
	t.Helper()
	return newWorldReg(t, "github", conn, githubRegistryOps(t, ops, alter...))
}

// newWorldReg is a world over the registry reg whose connection "work-github" is of connector (altered by conn).
func newWorldReg(t *testing.T, connector string, conn func(*catalog.Connection), reg *catalog.Registry) *world {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{
		t: t, wsp: core.WorkspaceID(ids.New(ids.PrefixWorkspace)), user: core.PrincipalID(ids.New(ids.PrefixUser)),
		pub: pub, signer: testSigner{kid: "key_test", priv: priv, broken: &atomic.Bool{}, stop: &atomic.Pointer[kelso.Error]{}},
		router:   &fakes.BrokerRouter{Broker: core.BrokerID(ids.New(ids.PrefixBroker))},
		policy:   &fakes.PolicyEngine{},
		audit:    &fakes.AuditLog{},
		filter:   &fakes.ContentFilter{},
		steps:    map[core.CallID][]pipeline.Step{},
		activity: &activityLog{},
		patterns: &ownerPatterns{},
		pins:     &toolPins{},
	}
	w.approvals = approvalsLikeAP{ApprovalService: &fakes.ApprovalService{}, audit: w.audit}
	w.repos = &repoLookups{BrokerRouter: w.router}
	w.conn = catalog.Connection{
		Ref: core.ConnectionRef{ID: core.ConnectionID(ids.New(ids.PrefixConnection)), Label: "work-github",
			Connector: connector, Scope: "shared",
			Broker: core.BrokerRef{Group: core.BrokerGroupID(ids.New(ids.PrefixBrokerGroup)), Assurance: "none"}},
		Major: 1, Status: catalog.StatusActive, Config: map[string]string{},
		// An unprobed account of a connector with account kinds counts as a person (catalog.PersonShared): the
		// world's shared connection is one the workspace allows.
		SharedPersonAllowed: true,
	}
	if conn != nil {
		conn(&w.conn)
	}
	conns := staticConns{list: []catalog.Connection{w.conn}, more: new([]catalog.Connection)}
	w.conns, w.cat = conns, catalog.New(reg, conns, nil)
	w.rt, err = opruntime.New(opruntime.Config{Registry: reg, Connections: conns, Router: w.repos,
		Signer: signerSource{w.signer}, Approvals: w.approvals, Cursors: cursorKey{make([]byte, 32)},
		Values: cursorKey{bytes.Repeat([]byte{1}, 32)},
		Issuer: "https://gw.test",
		Files:  &opruntime.Files{Policy: worldFiles{w}},
		Audit:  func(ctx context.Context, e core.AuditEntry) error { return w.audit.Append(ctx, nil, e) },
		Screen: opruntime.ReadScreenFunc(func(ctx context.Context, p core.Principal, con core.ConnectionID, op string,
			v int, out json.RawMessage) (json.RawMessage, error) {
			return w.p.ScreenRead(ctx, p, con, op, v, out)
		}),
		Authorize: opruntime.ReadAuthorizerFunc(func(ctx context.Context, p core.Principal, con core.ConnectionID, op string,
			v int, in json.RawMessage) error {
			return w.p.AuthorizeRead(ctx, p, con, op, v, in)
		}),
		WriteReads: opruntime.WriteReadAuthorizerFunc(func(ctx context.Context, p core.Principal, con core.ConnectionID,
			op string, v int, in json.RawMessage, write map[string][]string) (bool, error) {
			return w.p.AuthorizeWriteRead(ctx, p, con, op, v, in, write)
		})})
	if err != nil {
		t.Fatal(err)
	}
	w.results = pipeline.NewResults(nil, 0, 0)
	w.p, err = pipeline.New(pipeline.Config{
		Catalog: w.cat, Runtime: w.rt, Planner: w.rt, Policy: w.policy, Approvals: w.approvals, Filter: w.filter,
		FieldMaps: w.cat, Audit: w.audit, Results: w.results, Activity: w.activity,
		RawConnections: w.cat, RawClassifier: w.rt, Patterns: w.patterns, MCPServers: w.rt, Pins: w.pins, Outbound: worldOutbound{w},
		Consents: func(context.Context, core.WorkspaceID, ...core.ConnectionID) (consents.Known, error) {
			return w.consents, nil
		},
		Tx: func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error {
			if err := ctx.Err(); err != nil {
				return err // as the database: a transaction doesn't begin on a context that ended
			}
			return fn(nil)
		},
		Recorder: func(call core.CallID, s pipeline.Step) {
			w.mu.Lock()
			w.steps[call] = append(w.steps[call], s)
			w.mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) principal(scopes ...string) core.Principal {
	if scopes == nil {
		scopes = []string{core.ScopeOpsRead, core.ScopeOpsWrite}
	}
	return core.Principal{Workspace: w.wsp, ID: w.user, Kind: ids.KindUser, Level: core.LevelStandard, Scopes: scopes,
		App: w.app, Access: "fam_root", Chain: core.Chain{IDs: []core.PrincipalID{w.user}}}
}

func (w *world) call(op string, input any) (pipeline.CallResponse, error) {
	b, err := json.Marshal(input)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.p.Call(context.Background(), pipeline.CallRequest{Principal: w.principal(), Connection: "work-github",
		Op: op, Input: b})
}

func (w *world) stepsOf(call core.CallID) []pipeline.Step {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]pipeline.Step(nil), w.steps[call]...)
}

func (w *world) allSteps() [][]pipeline.Step {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out [][]pipeline.Step
	for _, s := range w.steps {
		out = append(out, append([]pipeline.Step(nil), s...))
	}
	return out
}

var _ = time.Second

// worldFiles is the world's files rules for raw responses (world.binary).
type worldFiles struct{ w *world }

func (worldFiles) MaxBytes(context.Context, core.WorkspaceID, core.ConnectionRef) (int64, error) {
	return 0, nil
}

func (worldFiles) CheckInline(context.Context, core.WorkspaceID, core.ConnectionRef, string, []byte) error {
	return kelso.New(problem.FileTypeRefused, "")
}

func (f worldFiles) CheckBinary(_ context.Context, _ core.WorkspaceID, _ core.ConnectionRef, _ string, body []byte) (string, bool, error) {
	if f.w.binary == nil {
		return "", false, kelso.New(problem.FileTypeRefused, "")
	}
	return f.w.binary(body)
}
