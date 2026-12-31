package files_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// The handle fetch end to end: a real op runtime over a stand-in download connector, real handles in Postgres, the
// core/fakes deliverer (taint committed before the first byte) and a broker that streams the file.

const fileBody = "CANARY-FILE-BYTES-0123456789"

type dlIn struct {
	Project string `json:"project" doc:"Project." kelso:"target"`
	ID      string `json:"id" doc:"File id." kelso:"target,summary,summary_safe"`
	kit.DeliverField
}

type infoIn struct {
	ID string `json:"id" doc:"File id." kelso:"summary,summary_safe"`
}

type fileInfo struct {
	Project string `json:"project"`
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Type    string `json:"type"`
	Version string `json:"version"`
}

func demoRegistry(t *testing.T) *catalog.Registry {
	t.Helper()
	info := &kit.Op[infoIn, fileInfo]{ID: "demo.file.info", Version: 1, Title: "File info", Summary: "File {id}",
		Run: func(ctx kit.Ctx, in infoIn) (fileInfo, error) {
			var out fileInfo
			err := ctx.Do(ctx.Request("GET", "/files/{id}", kit.Path(in.ID)), &out)
			return out, err
		}}
	dl := &kit.Op[dlIn, kit.FileResult]{ID: "demo.file.download", Version: 1, Title: "Download a file",
		Summary: "Download {id}",
		Run: func(ctx kit.Ctx, in dlIn) (kit.FileResult, error) {
			var fi fileInfo
			if err := kit.Read(ctx, "demo.file.info", ctx.Request("GET", "/files/{id}", kit.Path(in.ID)), &fi); err != nil {
				return kit.FileResult{}, err
			}
			if fi.Project != in.Project {
				return kit.FileResult{}, &kit.ErrNotInTarget{Field: "project"}
			}
			d, err := kit.Download(ctx, ctx.Request("GET", "/dl/{id}", kit.Path(in.ID)),
				kit.FileMeta{Name: fi.Name, Size: fi.Size, Type: fi.Type, Version: fi.Version})
			if err != nil {
				return kit.FileResult{}, err
			}
			return d.Result, nil
		}}
	one := 1
	m := manifest.Manifest{
		ID: "demo", Version: "1.0.0", Contract: manifest.ContractVersion,
		Fence: map[string][]string{"default": {"https://api.demo.example/"}},
		Files: &manifest.Files{MaxHops: &one, Hosts: []manifest.FileHost{
			{ID: "demo-files", Host: "files.demo.example", Cred: manifest.CredInject},
		}},
		Ops: []manifest.Op{
			{ID: "demo.file.info", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{},
				Routes: []manifest.Route{{Method: "GET", Path: "/files/{id}"}}},
			{ID: "demo.file.download", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{},
				Transfer: &manifest.Transfer{Download: manifest.TransferBody}, Reads: []string{"demo.file.info"},
				Bind: []string{"id"}, File: &manifest.FileMap{Binding: manifest.BindingMetadata},
				Routes: []manifest.Route{{Method: "GET", Path: "/dl/{id}", Host: "demo-files", File: true}}},
		},
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: kit.Connector{ID: "demo", Major: 1,
		Ops: []kit.AnyOp{info, dl}}, Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

type testSigner struct{ priv ed25519.PrivateKey }

func (s testSigner) KeyID() string            { return "key_g" }
func (s testSigner) Public() crypto.PublicKey { return s.priv.Public() }
func (s testSigner) GrantSigner(context.Context, core.WorkspaceID, core.Principal) (grant.Signer, error) {
	return s, nil
}
func (s testSigner) Sign(_ context.Context, m []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, m), nil
}

type cursorKey []byte

func (k cursorKey) CursorKey(context.Context, core.WorkspaceID) ([]byte, uint32, error) {
	return k, 1, nil
}
func (k cursorKey) CursorKeyVersion(_ context.Context, _ core.WorkspaceID, v uint32) ([]byte, error) {
	if v != 1 {
		return nil, errors.New("unknown cursor key version")
	}
	return k, nil
}

type connList struct {
	mu sync.Mutex
	c  catalog.Connection
}

func (l *connList) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return []catalog.Connection{l.c}, nil
}

func (l *connList) Get(_ context.Context, _ core.WorkspaceID, x string) (catalog.Connection, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if string(l.c.Ref.ID) == x || l.c.Ref.Label == x {
		return l.c, nil
	}
	return catalog.Connection{}, kelso.New(problem.NotFound, "connection")
}

// fileStream is a streamed file step over fixed bytes.
type fileStream struct {
	*fakes.FileSource
	res *brokerv1.ExecResult
	end *brokerv1.ExecTrailer
}

func (s *fileStream) Result() *brokerv1.ExecResult { return s.res }
func (s *fileStream) End() *brokerv1.ExecTrailer   { return s.end }
func (s *fileStream) Close()                       {}

type taints struct {
	core.TaintTracker
	mu  sync.Mutex
	cur core.Taint
}

func (t *taints) Current(context.Context, core.WorkspaceID, core.SessionID) (core.Taint, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cur, nil
}

// RaiseTo is missing on purpose: a fetch is a read, and which session it raises isn't the fetch's to say.
func (t *taints) RaiseRead(_ context.Context, _ core.Principal, _ core.SessionID, v core.Taint) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if rank(v) > rank(t.cur) {
		t.cur = v
	}
	return nil
}

func (t *taints) Record(context.Context, *store.Queries, core.WorkspaceID, core.OwnerKey, []core.Ref, core.Taint) error {
	return nil
}

func rank(t core.Taint) int {
	switch t {
	case core.TaintBase:
		return 1
	case core.TaintHigh:
		return 2
	}
	return 0
}

type approvalStore struct {
	mu   sync.Mutex
	a    opruntime.FileApproval
	n    int
	used int
}

func (f *approvalStore) FileApproval(context.Context, core.WorkspaceID, core.ApprovalID) (opruntime.FileApproval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.a
	a.Usable = a.Usable && f.used < f.n
	return a, nil
}

func (f *approvalStore) UseFileGrant(context.Context, core.WorkspaceID, core.ApprovalID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.used >= f.n || !f.a.Usable {
		return kelso.New(problem.ApprovalClosed, "")
	}
	f.used++
	return nil
}

// holds stands in for the approvals service's FileFetchHolds: the approval answered rules, and the approver rule
// still holds unless broken.
type holds struct {
	mu       sync.Mutex
	answered []string
	broken   bool
}

func (h *holds) FileFetchHolds(_ context.Context, _ core.Principal, _ core.ApprovalID, dec core.Decision) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.broken || dec.Outcome != core.OutcomeAsk {
		return kelso.New(problem.PolicyDenied, "")
	}
	for _, r := range dec.Rules {
		if !slices.Contains(h.answered, r) {
			return kelso.New(problem.PolicyDenied, r)
		}
	}
	return nil
}

type okGate struct{}

func (okGate) DownloadsReady(context.Context, core.WorkspaceID, core.BrokerID) error { return nil }

type fetchEnv struct {
	*env
	rt      *opruntime.Runtime
	cat     *catalog.Catalog
	conns   *connList
	policy  *fakes.PolicyEngine
	taints  *taints
	deliver *fakes.FileDeliverer
	appr    *approvalStore
	holds   *holds
	f       *files.Fetcher
	p       core.Principal

	mu      sync.Mutex
	info    fileInfo
	body    []byte
	entries []core.AuditEntry
}

func newFetchEnv(t *testing.T) *fetchEnv {
	t.Helper()
	e := &fetchEnv{env: setup(t), policy: &fakes.PolicyEngine{}, taints: &taints{cur: core.TaintNone},
		deliver: &fakes.FileDeliverer{}, appr: &approvalStore{n: 3}, holds: &holds{answered: []string{"downloads ask"}},
		info: fileInfo{Project: "P1", Name: "notes.txt", Size: int64(len(fileBody)), Type: "text/plain", Version: "v1"},
		body: []byte(fileBody)}
	e.deliver.Taints = e.taints
	e.p = core.Principal{Workspace: e.wsp, ID: "usr_a", Kind: "user", Scopes: []string{core.ScopeOpsRead},
		Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}, Session: "ses_1"}
	reg := demoRegistry(t)
	e.conns = &connList{c: catalog.Connection{Ref: core.ConnectionRef{ID: "con_demo", Label: "demo", Connector: "demo",
		Scope: "shared"}, Major: 1, Status: catalog.StatusActive}}
	router := &fakes.BrokerRouter{Broker: "brk_1", Func: func(req core.ExecRequest) (core.ExecResult, error) {
		e.mu.Lock()
		b, _ := json.Marshal(e.info)
		e.mu.Unlock()
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200, BodySize: uint64(len(b))}}, Body: b}, nil
	}}
	streams := opruntime.StreamRouterFunc(func(_ context.Context, req core.ExecRequest) (opruntime.FileStream, error) {
		e.mu.Lock()
		body := bytes.Clone(e.body)
		e.mu.Unlock()
		sum := sha256.Sum256(body)
		return &fileStream{FileSource: fakes.NewFileSource(body),
			res: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK, Stream: true,
				Http: &brokerv1.HttpResponse{Status: 200}},
			end: &brokerv1.ExecTrailer{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
				BodySize: uint64(len(body)), BodySha256: sum[:], Hosts: []string{"files.demo.example"}}}, nil
	})
	appendAudit := func(ctx context.Context, en core.AuditEntry) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Errorf("the write of %s has no time limit", en.Event)
		}
		e.mu.Lock()
		e.entries = append(e.entries, en)
		e.mu.Unlock()
		return nil
	}
	_, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	var err error
	e.rt, err = opruntime.New(opruntime.Config{Registry: reg, Connections: e.conns, Router: router,
		Signer: testSigner{gpriv}, Issuer: "https://gw.test", Cursors: cursorKey(make([]byte, 32)),
		Approvals: &fakes.ApprovalService{}, Clock: e.clock, Audit: appendAudit,
		Screen: opruntime.ReadScreenFunc(func(_ context.Context, _ core.Principal, _ core.ConnectionID, _ string, _ int,
			out json.RawMessage) (json.RawMessage, error) {
			return out, nil
		}),
		Authorize: opruntime.ReadAuthorizerFunc(func(context.Context, core.Principal, core.ConnectionID, string, int,
			json.RawMessage) error {
			return nil
		}),
		Files: &opruntime.Files{Gate: okGate{}, Handles: e.h, Approvals: e.appr, Streams: streams,
			Sniffer: fakes.FileSniffer{}, Budget: files.NewBudget(0)}})
	if err != nil {
		t.Fatal(err)
	}
	e.cat = catalog.New(reg, e.conns, nil)
	e.f, err = files.NewFetcher(files.FetchConfig{Handles: e.h, Catalog: e.cat, Runtime: e.rt, Policy: e.policy,
		Approvals: e.appr, Holds: e.holds, Taints: e.taints, Deliverer: e.deliver, Sniffer: fakes.FileSniffer{}, Audit: e.audit(t, appendAudit),
		Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// audit is the fetch's audit: end runs in a transaction of the env's store, and its entry goes to write.
func (e *fetchEnv) audit(t *testing.T, write func(context.Context, core.AuditEntry) error) func(context.Context, core.WorkspaceID,
	func(*store.Queries) (core.AuditEntry, error)) error {
	t.Helper()
	return func(ctx context.Context, wsp core.WorkspaceID, end func(*store.Queries) (core.AuditEntry, error)) error {
		return e.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			en, err := end(q)
			if err != nil {
				return err
			}
			return write(ctx, en)
		})
	}
}

const dlInput = `{"project":"P1","id":"F1","deliver":"handle"}`

func (e *fetchEnv) dh(t *testing.T) []byte {
	t.Helper()
	dh, err := grant.DescriptorHash(string(e.wsp), "con_demo", "demo.file.download@1", json.RawMessage(dlInput))
	if err != nil {
		t.Fatal(err)
	}
	return dh
}

// handle runs the call (approved under approval when set) and returns the handle it answered.
func (e *fetchEnv) handle(t *testing.T, approval core.ApprovalID) core.FileHandleID {
	t.Helper()
	ctx := core.WithCall(context.Background(), "call_dl")
	def, op, err := e.cat.Resolve(ctx, e.p, "demo", "demo.file.download", 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := e.rt.Describe(ctx, e.p, def, op, json.RawMessage(dlInput))
	if err != nil {
		t.Fatal(err)
	}
	dec := core.Decision{Outcome: core.OutcomeAllow}
	if approval != "" {
		dec = core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"r"}}
	}
	res, err := e.rt.Run(ctx, core.RunRequest{Call: "call_dl", Descriptor: d, Def: def, Op: op, Decision: dec,
		Approval: approval, Input: json.RawMessage(dlInput), DH: [32]byte(e.dh(t))})
	if err != nil {
		t.Fatal(err)
	}
	var out kit.FileResult
	if err := json.Unmarshal(res.Output, &out); err != nil || out.Content.Handle == "" {
		t.Fatalf("output %s: %v", res.Output, err)
	}
	return core.FileHandleID(out.Content.Handle)
}

func (e *fetchEnv) fetch(p core.Principal, id core.FileHandleID) (*httptest.ResponseRecorder, error) {
	w := httptest.NewRecorder()
	return w, e.f.Fetch(context.Background(), w, p, id)
}

func (e *fetchEnv) lastEvent() core.AuditEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.entries[len(e.entries)-1]
}

func TestFetchDelivers(t *testing.T) {
	e := newFetchEnv(t)
	id := e.handle(t, "")
	w, err := e.fetch(e.p, id)
	if err != nil {
		t.Fatal(err)
	}
	if w.Body.String() != fileBody || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("response %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	steps := e.deliver.Steps()
	if len(steps) < 2 || !strings.HasPrefix(steps[0], "commit ses_1 ") {
		t.Fatalf("deliverer steps %v", steps)
	}
	en := e.lastEvent()
	if en.Event != audit.EventFileFetched || en.Fields["outcome"] != string(core.FileDelivered) ||
		en.Fields["broker"] == nil || en.Fields["grant"] == nil {
		t.Fatalf("entry %+v", en)
	}
	// The op and connection its grant and v2+ receipt name, which reconcile compares.
	if en.Fields["op"] != "demo.file.download@1" || en.Fields["connection"] != "con_demo" {
		t.Fatalf("entry op %v connection %v", en.Fields["op"], en.Fields["connection"])
	}
	// One success: the handle is used up.
	if _, err := e.fetch(e.p, id); kelso.CodeOf(err) != problem.FileHandleGone {
		t.Fatalf("second fetch: %v", err)
	}
}

func TestFetchBinding(t *testing.T) {
	e := newFetchEnv(t)
	id := e.handle(t, "")
	other := e.p
	other.Chain = core.Chain{IDs: []core.PrincipalID{"usr_a", "agt_x"}}
	if _, err := e.fetch(other, id); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("another chain: %v", err)
	}
	e.clock.Advance(core.FileHandleTTL)
	if _, err := e.fetch(e.p, id); kelso.CodeOf(err) != problem.FileHandleGone {
		t.Fatalf("expired: %v", err)
	}
}

func TestFetchRedecides(t *testing.T) {
	cases := []struct {
		name string
		mut  func(e *fetchEnv)
		code problem.Code
	}{
		{"policy denies", func(e *fetchEnv) {
			e.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
				return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no"}}
			}
		}, problem.FilePolicyChanged},
		{"taint makes a rule ask", func(e *fetchEnv) {
			e.taints.cur = core.TaintHigh
			e.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
				if d.Session.Taint == core.TaintHigh {
					return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"tainted"}}
				}
				return core.Decision{Outcome: core.OutcomeAllow}
			}
		}, problem.FilePolicyChanged},
		{"connection disabled", func(e *fetchEnv) { e.conns.c.Status = catalog.StatusDisabled }, problem.FilePolicyChanged},
		{"target moved", func(e *fetchEnv) { e.info.Project = "P2" }, problem.FileNotInTarget},
		{"size changed", func(e *fetchEnv) {
			e.info.Size++
			e.body = append(e.body, '!')
		}, problem.FileChanged},
		{"version changed", func(e *fetchEnv) { e.info.Version = "v2" }, problem.FileChanged},
		{"type changed", func(e *fetchEnv) { e.info.Type = "text/csv" }, problem.FileChanged},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newFetchEnv(t)
			id := e.handle(t, "")
			c.mut(e)
			w, err := e.fetch(e.p, id)
			if kelso.CodeOf(err) != c.code {
				t.Fatalf("err %v, want %s", err, c.code)
			}
			if w.Body.Len() != 0 || len(e.deliver.Steps()) != 0 {
				t.Fatal("something was delivered")
			}
			if en := e.lastEvent(); en.Event != audit.EventFileRefused || en.Fields["connection"] != "con_demo" {
				t.Fatalf("entry %+v", en)
			}
		})
	}
}

// The link the op runtime makes belongs to the caller's access, and what policy a fetch meets is the one in the database,
// not one that this gateway still remembers.
func TestFetchChecksAccessAndPolicyNow(t *testing.T) {
	e := newFetchEnv(t)
	e.p.Access = "fam_a"
	id := e.handle(t, "")
	other := e.p
	other.Access = "fam_b"
	if _, err := e.fetch(other, id); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("another access of the same agent: %v", err)
	}
	e.policy.Func = func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
		if dc.Latest {
			return core.Decision{Outcome: core.OutcomeDeny}
		}
		return core.Decision{Outcome: core.OutcomeAllow}
	}
	if w, err := e.fetch(e.p, id); kelso.CodeOf(err) != problem.FilePolicyChanged || w.Body.Len() != 0 {
		t.Fatalf("denied since: %v, %d bytes", err, w.Body.Len())
	}
	e.policy.Func = nil
	if _, err := e.fetch(e.p, id); err != nil {
		t.Fatal(err)
	}
}

// A file step that returns one byte more or fewer than the metadata's exact size is cut after the headers: the
// response ends without a Repr-Digest trailer and the handler must abort it.
func TestFetchSizeAgainstBytesCuts(t *testing.T) {
	big := fileBody + strings.Repeat("x", 4096) // past the sniffed head, so the headers go out first
	for _, body := range []string{big[:len(big)-1], big + "!"} {
		e := newFetchEnv(t)
		e.info.Size, e.body = int64(len(big)), []byte(big)
		id := e.handle(t, "")
		e.body = []byte(body)
		w, err := e.fetch(e.p, id)
		if !errors.Is(err, files.ErrCut) {
			t.Fatalf("%d bytes: %v", len(body), err)
		}
		if w.Header().Get(files.HeaderReprDigest) != "" || w.Result().Trailer.Get(files.HeaderReprDigest) != "" {
			t.Fatalf("%d bytes: a Repr-Digest after a cut", len(body))
		}
		en := e.lastEvent()
		if en.Event != audit.EventFileFetched || en.Fields["outcome"] != string(core.FileFailed) {
			t.Fatalf("entry %+v", en)
		}
		// The taint stays committed.
		if rank(e.taints.cur) < rank(core.TaintBase) {
			t.Fatalf("taint %s", e.taints.cur)
		}
	}
	// A file that ends early inside the sniffed head is refused before any header.
	e := newFetchEnv(t)
	id := e.handle(t, "")
	e.body = []byte(fileBody[:len(fileBody)-1])
	w, err := e.fetch(e.p, id)
	if kelso.CodeOf(err) != problem.FileChanged || w.Body.Len() != 0 || len(w.Header()) != 0 {
		t.Fatalf("short head: %v, %d bytes, %v", err, w.Body.Len(), w.Header())
	}
}

// An approved download fetched at minute 9 of its handle succeeds with one file step grant under the approval; a
// fourth file step under the same approval is refused; a fetch after the statement's exp is file_handle_gone; a
// revoked approval is file_policy_changed.
func TestFetchUnderApproval(t *testing.T) {
	asks := func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
		if dc.Approved {
			return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"downloads ask"}}
		}
		return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"downloads ask"}}
	}
	e := newFetchEnv(t)
	e.policy.Func = asks
	e.appr.a = opruntime.FileApproval{Usable: true, DH: e.dh(t), Bind: map[string]string{"id": "F1"}, Broker: "brk_1",
		Exp: e.clock.Now().Add(core.FileHandleTTL - 30*time.Second)}
	id := e.handle(t, "apr_1")
	e.clock.Advance(9 * time.Minute)
	if _, err := e.fetch(e.p, id); err != nil {
		t.Fatalf("minute 9: %v", err)
	}
	if e.appr.used != 1 {
		t.Fatalf("%d grants under the approval", e.appr.used)
	}

	// Grants run out: of four handles under the approval, three fetch and the fourth file step is refused.
	e.appr.used = 0
	e.appr.a.Exp = e.clock.Now().Add(time.Hour)
	var hs []core.FileHandleID
	for range 4 {
		hs = append(hs, e.handle(t, "apr_1"))
	}
	for i, h := range hs {
		_, err := e.fetch(e.p, h)
		switch {
		case i < 3 && err != nil:
			t.Fatalf("fetch %d: %v", i+1, err)
		case i == 3 && kelso.CodeOf(err) != problem.FilePolicyChanged && kelso.CodeOf(err) != problem.ApprovalClosed:
			t.Fatalf("fourth file step: %v", err)
		}
	}
	if e.appr.used != 3 {
		t.Fatalf("%d grants", e.appr.used)
	}

	// After the statement's exp.
	e2 := newFetchEnv(t)
	e2.policy.Func = asks
	e2.appr.a = opruntime.FileApproval{Usable: true, DH: e2.dh(t), Bind: map[string]string{"id": "F1"}, Broker: "brk_1",
		Exp: e2.clock.Now().Add(5 * time.Minute)}
	h := e2.handle(t, "apr_1")
	e2.clock.Advance(5 * time.Minute)
	if _, err := e2.fetch(e2.p, h); kelso.CodeOf(err) != problem.FileHandleGone {
		t.Fatalf("after exp: %v", err)
	}

	// Revoked.
	e3 := newFetchEnv(t)
	e3.policy.Func = asks
	e3.appr.a = opruntime.FileApproval{Usable: true, DH: e3.dh(t), Bind: map[string]string{"id": "F1"}, Broker: "brk_1",
		Exp: e3.clock.Now().Add(time.Hour)}
	h = e3.handle(t, "apr_1")
	e3.appr.a.Usable = false
	if _, err := e3.fetch(e3.p, h); kelso.CodeOf(err) != problem.FilePolicyChanged {
		t.Fatalf("revoked: %v", err)
	}
	// An approval for another file can't satisfy the ask.
	e4 := newFetchEnv(t)
	e4.policy.Func = asks
	e4.appr.a = opruntime.FileApproval{Usable: true, DH: make([]byte, 32), Broker: "brk_1", Exp: e4.clock.Now().Add(time.Hour)}
	h = e4.handle(t, "apr_1")
	if _, err := e4.fetch(e4.p, h); kelso.CodeOf(err) != problem.FilePolicyChanged {
		t.Fatalf("another dh: %v", err)
	}

	// The approval answers only the ask it was given: a rule that asks only now because the session's taint rose, an
	// approver rule tightened since, or a rule that denies even when approved, each refuse.
	for name, mut := range map[string]func(e *fetchEnv){
		"taint-driven ask": func(e *fetchEnv) {
			e.taints.cur = core.TaintHigh
			e.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
				rules := []string{"downloads ask"}
				if d.Session.Taint == core.TaintHigh {
					rules = append(rules, "tainted sessions ask")
				}
				if dc.Approved {
					return core.Decision{Outcome: core.OutcomeAllow, Rules: rules}
				}
				return core.Decision{Outcome: core.OutcomeAsk, Rules: rules}
			}
		},
		"approver rule tightened": func(e *fetchEnv) { e.holds.broken = true },
		"denied even when approved": func(e *fetchEnv) {
			e.policy.Func = func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
				if dc.Approved {
					return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"never"}}
				}
				return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"downloads ask"}}
			}
		},
	} {
		e := newFetchEnv(t)
		e.policy.Func = asks
		e.appr.a = opruntime.FileApproval{Usable: true, DH: e.dh(t), Bind: map[string]string{"id": "F1"},
			Broker: "brk_1", Exp: e.clock.Now().Add(time.Hour)}
		h := e.handle(t, "apr_1")
		mut(e)
		if _, err := e.fetch(e.p, h); kelso.CodeOf(err) != problem.FilePolicyChanged {
			t.Fatalf("%s: %v", name, err)
		}
		if e.appr.used != 0 {
			t.Fatalf("%s: a file step grant was spent", name)
		}
	}
}

// A policy that can't be read because the database is busy refuses the fetch as something to try again, not as a changed
// policy, and the handle delivers once the policy is readable.
func TestFetchWithABusyPolicy(t *testing.T) {
	e := newFetchEnv(t)
	h := e.handle(t, "")
	was := e.policy.Func
	e.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"policy.unavailable"}, DenyCode: "transient"}
	}
	_, err := e.fetch(e.p, h)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.Transient || ke.RetryAfter != core.BusyRetryAfter {
		t.Fatalf("busy: %+v", err)
	}
	e.policy.Func = was
	if _, err := e.fetch(e.p, h); err != nil {
		t.Fatalf("the next attempt: %v", err)
	}
}

// No file bytes reach Postgres: after a delivered fetch, no row of any table holds the file's content.
func TestFetchStoresNoBytes(t *testing.T) {
	e := newFetchEnv(t)
	id := e.handle(t, "")
	if _, err := e.fetch(e.p, id); err != nil {
		t.Fatal(err)
	}
	if tables := storetest.TablesContaining(t, e.db, "CANARY-FILE"); len(tables) != 0 {
		t.Fatalf("tables %v hold the file's bytes", tables)
	}
	// The search finds what is stored: the handle's row.
	if tables := storetest.TablesContaining(t, e.db, string(id)); len(tables) != 1 || tables[0] != "file_handles" {
		t.Fatalf("control: %v", tables)
	}
	// Nor does any audit entry.
	b, _ := json.Marshal(e.entries)
	if strings.Contains(string(b), "CANARY-FILE") {
		t.Fatal("an audit entry holds the file's bytes")
	}
}

var _ http.ResponseWriter = httptest.NewRecorder()

// What the managing app's ceiling leaves out since the call is refused by its name, for the scope and for the decision, so that
// nobody looks for a policy to change.
func TestFetchOutsideTheCeiling(t *testing.T) {
	refused := func(t *testing.T, err error, detail string) {
		t.Helper()
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.CeilingDenied || ke.Detail != detail || ke.Layer != kelso.LayerOperator {
			t.Fatalf("%+v", err)
		}
	}
	e := newFetchEnv(t)
	p := e.p
	p.Scopes, p.Ceiling = nil, &core.AppCeiling{}
	_, err := e.fetch(p, e.handle(t, ""))
	refused(t, err, core.ScopeOpsRead)
	e.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, DenyCode: string(problem.CeilingDenied), Rules: []string{"hard.app_ceiling"}, CeilingOut: "slack"}
	}
	_, err = e.fetch(e.p, e.handle(t, ""))
	refused(t, err, "slack")
}

// A link that was made while the login reached the connection gives nothing once it doesn't: another connection is left in the
// bundle that it follows, or none.
func TestFetchAfterTheConnectionWasTakenAway(t *testing.T) {
	for name, left := range map[string]string{"another one is left": "con_other", "none is left": core.NoConnection} {
		t.Run(name, func(t *testing.T) {
			e := newFetchEnv(t)
			e.p.Constraints.Connections = []string{"con_demo"}
			id := e.handle(t, "")
			now := e.p
			now.Constraints.Connections = []string{left}
			if w, err := e.fetch(now, id); kelso.CodeOf(err) != problem.FilePolicyChanged || w.Body.Len() != 0 || len(e.deliver.Steps()) != 0 {
				t.Fatalf("%v, %d bytes", err, w.Body.Len())
			}
			if _, err := e.fetch(e.p, id); err != nil {
				t.Fatalf("with it back: %v", err)
			}
		})
	}
}
