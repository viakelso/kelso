package opruntime_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/tlog"
)

// File downloads over a stand-in connector: demo.file.info is the metadata read, demo.file.download the download op
// whose metadata step reads it, checks the binding (the file's project is the input's), and runs its file step on the
// demo file host.

type dlIn struct {
	Project string `json:"project" doc:"Project." kelso:"target"`
	ID      string `json:"id" doc:"File id." kelso:"target,summary,summary_safe"`
	kit.DeliverField
}

type infoIn struct {
	ID      string `json:"id" doc:"File id." kelso:"summary,summary_safe"`
	Project string `json:"project,omitempty" doc:"Project the file must be in (dlOpts.canon)."`
}

type fileInfo struct {
	Project string `json:"project"`
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	AtMost  int64  `json:"at_most,omitempty"` // a bound on an unknown size (kit.FileMeta.SizeAtMost)
	Type    string `json:"type"`
	Version string `json:"version"`
	URL     string `json:"url,omitempty"` // a signed file URL (dlOpts.signed)
}

func demoConnector(o dlOpts) kit.Connector {
	info := &kit.Op[infoIn, fileInfo]{ID: "demo.file.info", Version: 1, Title: "File info", Summary: "File {id}",
		Run: func(ctx kit.Ctx, in infoIn) (fileInfo, error) {
			var out fileInfo
			resp, err := ctx.DoRaw(ctx.Request("GET", "/files/{id}", kit.Path(in.ID)))
			if err != nil {
				return fileInfo{}, err
			}
			if resp.Status == 400 && string(resp.Body) == `{"error":"too big"}` { // the service's typed refusal
				return fileInfo{}, &kit.CallError{Code: problem.FileTooLarge, Reason: "the service serves files of at most 1 MB"}
			}
			err = kit.Decode(ctx, resp, &out)
			if err == nil && in.Project != "" && out.Project != in.Project { // the binding in the read op's code
				return fileInfo{}, &kit.ErrNotInTarget{Field: "project"}
			}
			return out, err
		}}
	dl := &kit.Op[dlIn, kit.FileResult]{ID: "demo.file.download", Version: 1, Title: "Download a file",
		Summary: "Download {id}",
		Run: func(ctx kit.Ctx, in dlIn) (kit.FileResult, error) {
			var fi fileInfo
			if o.fileItems != nil { // The metadata step as a declared op read
				if err := kit.ReadOp(ctx, "demo.file.info", infoIn{ID: in.ID}, &fi); err != nil {
					return kit.FileResult{}, err
				}
			} else if err := kit.Read(ctx, "demo.file.info", ctx.Request("GET", "/files/{id}", kit.Path(in.ID)), &fi); err != nil {
				return kit.FileResult{}, err
			}
			if fi.Project != in.Project {
				return kit.FileResult{}, &kit.ErrNotInTarget{Field: "project"}
			}
			req := ctx.Request("GET", "/dl/{id}", kit.Path(in.ID))
			if fi.URL != "" { // the metadata's signed URL, on the query: signed route
				u, err := url.Parse(fi.URL)
				if err != nil {
					return kit.FileResult{}, &kit.CallError{Code: problem.UpstreamError, Reason: "the file URL does not parse"}
				}
				req = ctx.Request("GET", "/s/{key+}", kit.SignedPath(u.EscapedPath()), kit.SignedQuery(u.RawQuery))
			}
			d, err := kit.Download(ctx, req,
				kit.FileMeta{Name: fi.Name, Size: fi.Size, SizeAtMost: fi.AtMost, Type: fi.Type, Version: fi.Version})
			if err != nil {
				return kit.FileResult{}, err
			}
			return d.Result, nil
		}}
	if o.canon { // Describe resolves the file id through the read op, which checks the binding itself
		dl.Targets = kit.Targets{"id": func(ctx kit.Ctx, v string) (string, error) {
			var fi fileInfo
			if err := kit.ReadOp(ctx, "demo.file.info", infoIn{ID: v, Project: "P1"}, &fi); err != nil {
				return "", err
			}
			return v, nil
		}}
	}
	return kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{info, dl}}
}

func demoManifest(xfer string) manifest.Manifest {
	one := 1
	tr := &manifest.Transfer{Download: manifest.TransferBody}
	if xfer == manifest.TransferJSONBase64 {
		tr = &manifest.Transfer{Download: manifest.TransferJSONBase64, Pointer: "/data"}
	}
	return manifest.Manifest{
		ID: "demo", Version: "1.0.0", Contract: manifest.ContractVersion,
		Auth:  manifest.Auth{Variants: []manifest.AuthVariant{{ID: "token", Kind: "bearer"}}},
		Fence: map[string][]string{"default": {"https://api.demo.example/"}},
		Files: &manifest.Files{MaxHops: &one, Hosts: []manifest.FileHost{
			{ID: "demo-files", Host: "files.demo.example", Cred: manifest.CredInject},
		}},
		Ops: []manifest.Op{
			{ID: "demo.file.info", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{},
				Routes: []manifest.Route{{Method: "GET", Path: "/files/{id}"}}},
			{ID: "demo.file.download", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{},
				Transfer: tr, Reads: []string{"demo.file.info"},
				Bind: []string{"id"}, File: &manifest.FileMap{Binding: manifest.BindingMetadata},
				Routes: []manifest.Route{{Method: "GET", Path: "/dl/{id}", Host: "demo-files", File: true}}},
		},
	}
}

// fakeStream is a FileStream over fixed bytes.
type fakeStream struct {
	*fakes.FileSource
	res *brokerv1.ExecResult
	end *brokerv1.ExecTrailer

	mu     sync.Mutex
	closed bool
}

func (s *fakeStream) Result() *brokerv1.ExecResult { return s.res }
func (s *fakeStream) End() *brokerv1.ExecTrailer   { return s.end }
func (s *fakeStream) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

// streams answers file steps with what the test sets.
type streams struct {
	mu   sync.Mutex
	reqs []core.ExecRequest
	// next builds the stream of a request; nil streams body with an OK trailer.
	next func(req core.ExecRequest) (opruntime.FileStream, error)
	body []byte
	last *fakeStream
}

func (s *streams) ExecuteStream(_ context.Context, req core.ExecRequest) (opruntime.FileStream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs = append(s.reqs, req)
	if s.next != nil {
		return s.next(req)
	}
	s.last = okStream(req, s.body, -1)
	return s.last, nil
}

func (s *streams) sent() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

// okStream streams body (cut after cut bytes when ≥ 0) with an OK head and, unless cut, a trailer for it.
func okStream(req core.ExecRequest, body []byte, cut int) *fakeStream {
	src := fakes.NewFileSource(body)
	src.Cut = cut
	sum := sha256.Sum256(body)
	st := &fakeStream{FileSource: src,
		res: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK, Stream: true,
			Http: &brokerv1.HttpResponse{Status: 200}}}
	if cut < 0 {
		st.end = &brokerv1.ExecTrailer{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			BodySize: uint64(len(body)), BodySha256: sum[:], Hosts: []string{"files.demo.example"},
			Receipt: []byte("receipt")}
	}
	return st
}

type handleStore struct {
	created func() // runs once a handle is stored
	mu      sync.Mutex
	specs   []core.FileHandleSpec
	plain   [][]byte
}

func (h *handleStore) Create(_ context.Context, _ *store.Queries, _ core.WorkspaceID, spec core.FileHandleSpec) (core.FileHandle, error) {
	if h.created != nil {
		defer h.created()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.specs = append(h.specs, spec)
	return core.FileHandle{ID: core.FileHandleID(fmt.Sprintf("fh_%d", len(h.specs))), ExpiresAt: spec.ExpiresAt}, nil
}

func (h *handleStore) Seal(_ context.Context, _ core.WorkspaceID, _ core.CallID, pt []byte) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.plain = append(h.plain, append([]byte(nil), pt...))
	return []byte("sealed"), nil
}

func (h *handleStore) JKT(context.Context, core.Principal) (string, error) { return "jkt-1", nil }

// fileApprovals is an approval whose statement allows n file step grants until exp.
type fileApprovals struct {
	mu   sync.Mutex
	a    opruntime.FileApproval
	n    int
	used int
}

func (f *fileApprovals) FileApproval(context.Context, core.WorkspaceID, core.ApprovalID) (opruntime.FileApproval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.a
	a.Usable = a.Usable && f.used < f.n
	return a, nil
}

func (f *fileApprovals) UseFileGrant(context.Context, core.WorkspaceID, core.ApprovalID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.used >= f.n {
		return kelso.New(problem.ApprovalClosed, "grants used up")
	}
	f.used++
	return nil
}

type gate struct{ err error }

func (g *gate) DownloadsReady(context.Context, core.WorkspaceID, core.BrokerID) error { return g.err }

type dlEnv struct {
	rt      *opruntime.Runtime
	cat     *catalog.Catalog
	router  *fakes.BrokerRouter
	streams *streams
	handles *handleStore
	appr    *fileApprovals
	gate    *gate
	budget  *files.Budget
	audit   *auditSink
	gpub    ed25519.PublicKey
	bpriv   ed25519.PrivateKey // keys: the broker's identity key
	info    fileInfo
	last    core.RunResult // the last call's run result
}

type dlOpts struct {
	xfer    string
	noFiles bool
	budget  int64
	canon   bool // Describe canonicalises id with kit.ReadOp of demo.file.info
	signed  bool // the file route is /s/{key+} with query: signed, and the metadata hands out a signed URL
	// keys gives the broker an identity key the runtime knows (Config.Brokers), so its receipts verify; the router's
	// broker is then that key's id, not brk_1.
	keys bool
	// fileItems is Config.FileItems; with it the metadata step is a declared op read (kit.ReadOp).
	fileItems opruntime.FileItemScreen
	// authorize is Config.Authorize; nil allows every declared read.
	authorize opruntime.ReadAuthorizer
	// downloadReads is Config.DownloadReads.
	downloadReads opruntime.DownloadReadAuthorizer
	// policy is Files.Policy.
	policy opruntime.FilePolicy
	// sniffer replaces fakes.FileSniffer.
	sniffer core.FileSniffer
}

func newDLEnv(t *testing.T, o dlOpts) *dlEnv {
	t.Helper()
	m := demoManifest(o.xfer)
	if o.signed {
		m.Ops[1].Routes = []manifest.Route{{Method: "GET", Path: "/s/{key+}", Host: "demo-files", File: true,
			Query: manifest.QuerySigned}}
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: demoConnector(o), Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	conn := catalog.Connection{Ref: core.ConnectionRef{ID: "con_demo", Label: "demo", Connector: "demo", Scope: "shared"},
		Major: 1, Status: catalog.StatusActive}
	cs := conns{conn}
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	e := &dlEnv{router: &fakes.BrokerRouter{Broker: "brk_1"}, streams: &streams{}, handles: &handleStore{},
		appr: &fileApprovals{n: 3}, gate: &gate{}, audit: &auditSink{}, gpub: gpub,
		info: fileInfo{Project: "P1", Name: "notes.txt", Size: 5, Type: "text/plain", Version: "v1"}}
	if o.signed {
		e.info.URL = conformance.SignedURLCanary("files.demo.example", "/s/F1/n%C3%B6tes%20%281%29.txt")
	}
	e.streams.body = []byte("hello")
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		b, _ := json.Marshal(e.info)
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200, BodySize: uint64(len(b))}}, Body: b}, nil
	}
	limit := o.budget
	if limit == 0 {
		limit = 1 << 20
	}
	e.budget = files.NewBudget(limit)
	cfg := opruntime.Config{Registry: reg, Connections: cs, Router: e.router, Signer: signer{"key_g", gpriv},
		Issuer: "https://gw.test", Cursors: keyOf(make([]byte, 32)), Approvals: &countingApprovals{},
		Audit: e.audit.append,
		Screen: opruntime.ReadScreenFunc(func(_ context.Context, _ core.Principal, _ core.ConnectionID, _ string, _ int,
			out json.RawMessage) (json.RawMessage, error) {
			return out, nil
		}),
		Authorize: opruntime.ReadAuthorizerFunc(func(context.Context, core.Principal, core.ConnectionID, string, int,
			json.RawMessage) error {
			return nil
		}),
		FileItems: o.fileItems}
	if o.authorize != nil {
		cfg.Authorize = o.authorize
	}
	if o.keys {
		bpub, bpriv, _ := ed25519.GenerateKey(rand.Reader)
		e.router.Broker, e.bpriv = core.BrokerID(grant.BrokerID(bpub)), bpriv
		cfg.Brokers = brokerKeys{e.router.Broker: bpub}
	}
	cfg.DownloadReads = o.downloadReads
	if !o.noFiles {
		cfg.Files = &opruntime.Files{Gate: e.gate, Handles: e.handles, Approvals: e.appr, Streams: e.streams,
			Sniffer: fakes.FileSniffer{}, Budget: e.budget, Policy: o.policy}
		if o.sniffer != nil {
			cfg.Files.Sniffer = o.sniffer
		}
	}
	e.rt, err = opruntime.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.cat = catalog.New(reg, cs, nil)
	return e
}

func dlInput(deliver string) json.RawMessage {
	if deliver == "" {
		return json.RawMessage(`{"project":"P1","id":"F1"}`)
	}
	return json.RawMessage(`{"project":"P1","id":"F1","deliver":"` + deliver + `"}`)
}

// call runs Describe and an allowed (or, with approval, an approved) Run of demo.file.download.
func (e *dlEnv) call(t *testing.T, ctx context.Context, in json.RawMessage, approval core.ApprovalID) (kit.FileResult, error) {
	t.Helper()
	ctx = core.WithCall(ctx, "call_dl")
	def, op, err := e.cat.Resolve(ctx, reader, "demo", "demo.file.download", 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := e.rt.Describe(ctx, reader, def, op, in)
	if err != nil {
		return kit.FileResult{}, err
	}
	dec := core.Decision{Outcome: core.OutcomeAllow}
	if approval != "" {
		dec = core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"r"}}
	}
	res, err := e.rt.Run(ctx, core.RunRequest{Call: "call_dl", Descriptor: d, Def: def, Op: op, Decision: dec,
		Approval: approval, Input: in, DH: [32]byte{7}})
	e.last = res
	if err != nil {
		return kit.FileResult{}, err
	}
	var out kit.FileResult
	if err := json.Unmarshal(res.Output, &out); err != nil {
		t.Fatal(err)
	}
	return out, nil
}

func (e *dlEnv) fileGrant(t *testing.T, i int) grant.Grant {
	t.Helper()
	e.streams.mu.Lock()
	req := e.streams.reqs[i]
	e.streams.mu.Unlock()
	g, err := grant.Verify(req.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
		Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.gpub}}})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (e *dlEnv) events() []string {
	var out []string
	for _, en := range e.audit.all() {
		out = append(out, en.Event)
	}
	return out
}

func TestDownloadMetadataSendsNoFileStep(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	out, err := e.call(t, context.Background(), dlInput(""), "")
	if err != nil {
		t.Fatal(err)
	}
	if out.Content.Deliver != kit.DeliverMetadata || out.File.Name != "notes.txt" || out.File.Size == nil || *out.File.Size != 5 {
		t.Fatalf("output %+v", out)
	}
	if e.streams.sent() != 0 || len(e.handles.specs) != 0 {
		t.Fatal("a metadata call fetched or stored something")
	}
}

func TestDownloadHandle(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	out, err := e.call(t, context.Background(), dlInput("handle"), "")
	if err != nil {
		t.Fatal(err)
	}
	if out.Content.Deliver != kit.DeliverHandle || out.Content.Handle != "fh_1" || out.Content.URL != "/v1/files/fh_1" ||
		out.Content.Class != kit.ClassText || out.Content.ExpiresAt == "" {
		t.Fatalf("content %+v", out.Content)
	}
	if e.streams.sent() != 0 {
		t.Fatal("a handle call fetched bytes")
	}
	sp := e.handles.specs[0]
	if sp.Fingerprint != (core.FileFingerprint{Size: 5, Type: "text/plain", Version: "v1"}) || sp.DPoPJKT != "jkt-1" ||
		sp.Call != "call_dl" || len(sp.Chain.IDs) != 1 || sp.Targets["project"] == nil {
		t.Fatalf("spec %+v", sp)
	}
	if d := time.Until(sp.ExpiresAt); d > core.FileHandleTTL || d < core.FileHandleTTL-time.Minute {
		t.Fatalf("handle lives %v", d)
	}
	var hin opruntime.HandleInput
	if err := json.Unmarshal(e.handles.plain[0], &hin); err != nil || hin.Bind["id"] != "F1" ||
		hin.Op != "demo.file.download" || hin.Version != 1 {
		t.Fatalf("sealed input %s: %v", e.handles.plain[0], err)
	}
	if ev := e.events(); len(ev) == 0 || ev[len(ev)-1] != audit.EventFileHandle {
		t.Fatalf("events %v", ev)
	}
}

// A stored handle has its entry also when the caller went away right after it was stored.
func TestDownloadHandleIsAuditedWhenTheCallerIsGone(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	e.handles.created = leave
	_, _ = e.call(t, ctx, dlInput("handle"), "")
	if ev := e.events(); ctx.Err() == nil || len(ev) == 0 || ev[len(ev)-1] != audit.EventFileHandle {
		t.Fatalf("events %v", ev)
	}
}

func TestDownloadHandleNeverOutlivesTheStatement(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	exp := time.Now().Add(4 * time.Minute).Truncate(time.Second)
	e.appr.a = opruntime.FileApproval{Usable: true, Exp: exp, Broker: "brk_1"}
	if _, err := e.call(t, context.Background(), dlInput("handle"), "apr_1"); err != nil {
		t.Fatal(err)
	}
	if got := e.handles.specs[0]; !got.ExpiresAt.Equal(exp) || got.Approval != "apr_1" {
		t.Fatalf("handle %v under %v, approval %q", got.ExpiresAt, exp, got.Approval)
	}
	e.appr.a.Exp = time.Now().Add(-time.Second)
	if _, err := e.call(t, context.Background(), dlInput("handle"), "apr_1"); kelso.CodeOf(err) != problem.ApprovalClosed {
		t.Fatalf("after exp: %v", err)
	}
}

func TestDownloadBindingBeforeAnyFileStep(t *testing.T) {
	for _, deliver := range []string{"metadata", "inline", "handle"} {
		e := newDLEnv(t, dlOpts{})
		e.info.Project = "P2"
		_, err := e.call(t, context.Background(), dlInput(deliver), "")
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.FileNotInTarget || !strings.Contains(ke.Error(), "project") {
			t.Fatalf("%s: %v", deliver, err)
		}
		if e.streams.sent() != 0 || len(e.handles.specs) != 0 {
			t.Fatalf("%s: a file step or handle after a binding refusal", deliver)
		}
	}
}

func TestDownloadInline(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	out, err := e.call(t, context.Background(), dlInput("inline"), "")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("hello"))
	if out.Content.Deliver != kit.DeliverInline || out.Content.Text != "hello" || out.Content.SHA256 != fmt.Sprintf("%x", sum) {
		t.Fatalf("content %+v", out.Content)
	}
	g := e.fileGrant(t, 0)
	if g.Act.Xfer != grant.XferBody || g.Lim == nil || *g.Lim.MaxB != 5 || *g.Lim.Redir != 1 || g.Act.Op != "demo.file.download@1" ||
		g.Cls.Kind != manifest.KindRead {
		t.Fatalf("file step grant %+v %+v", g.Act, g.Lim)
	}
	if e.budget.Used() != 0 {
		t.Fatalf("budget held after the call: %d", e.budget.Used())
	}
	if ev := e.events(); ev[len(ev)-1] != audit.EventFileFetched {
		t.Fatalf("events %v", ev)
	}
	// The file step is sent to the host's URL; no URL of it reaches the audit.
	if u := e.streams.reqs[0].Exec.GetHttp().GetUrl(); u != "https://files.demo.example/dl/F1" {
		t.Fatalf("file step URL %q", u)
	}
	for _, en := range e.audit.all() {
		b, _ := json.Marshal(en)
		if strings.Contains(string(b), "/dl/F1") {
			t.Fatalf("audit entry carries the file URL: %s", b)
		}
	}
}

// Each grant is logged on exactly one entry: the call entry carries the metadata reads' grants and the file object, the
// file.fetched entry the file step's grant; and the call entry's file object has what 25 Audit lists.
func TestDownloadGrantsOnOneEntry(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	if _, err := e.call(t, context.Background(), dlInput("inline"), ""); err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	add := func(g []byte, where string) {
		k := fmt.Sprintf("%x", g)
		if prev, ok := seen[k]; ok {
			t.Fatalf("grant %s on %s and %s", k, prev, where)
		}
		seen[k] = where
	}
	for _, g := range e.last.Grants {
		add(g, "call entry")
	}
	var fetched core.AuditEntry
	for _, en := range e.audit.all() {
		if g, ok := en.Fields["grant"].(string); ok && g != "" {
			b, _ := hexDecode(g)
			add(b, en.Event)
		}
		if en.Event == audit.EventFileFetched {
			fetched = en
		}
	}
	g := e.fileGrant(t, 0)
	fileGrant := fmt.Sprintf("%x", g.Gid)
	if seen[fileGrant] != audit.EventFileFetched || fetched.Fields["broker"] != "brk_1" {
		t.Fatalf("file step grant on %q; entry %+v", seen[fileGrant], fetched.Fields)
	}
	// Reconcile reads the entry's op and connection, which a v2+ receipt must match: the ones the grant signed.
	body, err := json.Marshal(fetched.Fields)
	if err != nil {
		t.Fatal(err)
	}
	_, execs, ok := tlog.Executions(body, 1)
	if !ok || len(execs) != 1 || execs[0].Op != g.Act.Op || execs[0].Con != g.Con || g.Act.Op != "demo.file.download@1" {
		t.Fatalf("file.fetched executions %+v, grant op %q con %q", execs, g.Act.Op, g.Con)
	}
	f, ok := e.last.File.(audit.File)
	sum := sha256.Sum256([]byte("hello"))
	if !ok || f.Deliver != kit.DeliverInline || f.SHA256 != fmt.Sprintf("%x", sum) || len(f.Hosts) == 0 ||
		f.Binding != manifest.BindingMetadata || f.Size == nil || *f.Size != 5 || f.TypeDeclared != "text/plain" {
		t.Fatalf("call file object %+v", e.last.File)
	}
	// A handle call's object says handle and has no digest; a metadata call's says metadata.
	if _, err := e.call(t, context.Background(), dlInput("handle"), ""); err != nil {
		t.Fatal(err)
	}
	if f, _ := e.last.File.(audit.File); f.Deliver != kit.DeliverHandle || f.SHA256 != "" || f.Class != kit.ClassText {
		t.Fatalf("handle file object %+v", e.last.File)
	}
	if _, err := e.call(t, context.Background(), dlInput(""), ""); err != nil {
		t.Fatal(err)
	}
	if f, _ := e.last.File.(audit.File); f.Deliver != kit.DeliverMetadata {
		t.Fatalf("metadata file object %+v", e.last.File)
	}
}

func hexDecode(s string) ([]byte, error) { return hex.DecodeString(s) }

func TestDownloadInlineFallbacks(t *testing.T) {
	cases := []struct {
		name     string
		info     func(*fileInfo)
		body     []byte
		fallback string
		fetched  int
	}{
		{"binary declared", func(f *fileInfo) { f.Type = "application/pdf" }, nil, kit.FallbackBinary, 0},
		{"no type", func(f *fileInfo) { f.Type, f.Name = "", "notes" }, nil, kit.FallbackUnknown, 0},
		{"no type, not a plain text name", func(f *fileInfo) { f.Type, f.Name = "", "page.html" }, nil, kit.FallbackUnknown, 0},
		{"no type, a text name, binary bytes", func(f *fileInfo) { f.Type, f.Size = "", 9 }, []byte("%PDF-1.7\x00"),
			kit.FallbackBinary, 1},
		{"no type, a text name, too large", func(f *fileInfo) { f.Type, f.Size = "", core.FileInlineMax+1 }, nil,
			kit.FallbackSize, 0},
		{"too large", func(f *fileInfo) { f.Size = core.FileInlineMax + 1 }, nil, kit.FallbackSize, 0},
		{"unknown size", func(f *fileInfo) { f.Size = -1 }, nil, kit.FallbackSize, 0},
		{"unknown size, bound too large", func(f *fileInfo) { f.Size, f.AtMost = -1, core.FileInlineMax+1 }, nil,
			kit.FallbackSize, 0},
		{"sniffed binary", func(f *fileInfo) { f.Size = 9 }, []byte("%PDF-1.7\x00"), kit.FallbackBinary, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newDLEnv(t, dlOpts{})
			c.info(&e.info)
			if c.body != nil {
				e.streams.body = c.body
			}
			out, err := e.call(t, context.Background(), dlInput("inline"), "")
			if err != nil {
				t.Fatal(err)
			}
			if out.Content.Deliver != kit.DeliverHandle || out.Content.Fallback != c.fallback || out.Content.Text != "" {
				t.Fatalf("content %+v", out.Content)
			}
			if e.streams.sent() != c.fetched {
				t.Fatalf("%d file steps", e.streams.sent())
			}
		})
	}
}

// A file without an exact size whose metadata bounds it (a mail part's encoded size, kit.FileMeta.SizeAtMost)
// is fetched inline when the bound fits, under a grant whose maxb is the bound and with the bound reserved; bytes
// past the bound are refused by the broker, never read into memory, and the call falls back to a handle (the
// server's listing was wrong, as for an unknown size); past the cap it stays file_too_large.
func TestDownloadInlineSizeBound(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	e.info.Size, e.info.AtMost = -1, 9
	out, err := e.call(t, context.Background(), dlInput("inline"), "")
	if err != nil {
		t.Fatal(err)
	}
	if out.Content.Deliver != kit.DeliverInline || out.Content.Text != "hello" {
		t.Fatalf("content %+v", out.Content)
	}
	if g := e.fileGrant(t, 0); g.Lim == nil || *g.Lim.MaxB != 9 {
		t.Fatalf("file step limits %+v", g.Lim)
	}
	if e.budget.Used() != 0 {
		t.Fatalf("budget held after the call: %d", e.budget.Used())
	}

	e = newDLEnv(t, dlOpts{})
	e.info.Size, e.info.AtMost = -1, 3
	e.streams.next = func(req core.ExecRequest) (opruntime.FileStream, error) {
		st := okStream(req, []byte("hello"), 3)
		sum := sha256.Sum256([]byte("hel"))
		st.end = &brokerv1.ExecTrailer{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
			Refusal: grant.RefusalResponseTooLarge, BodySize: 3, BodySha256: sum[:]}
		return st, nil
	}
	out, err = e.call(t, context.Background(), dlInput("inline"), "")
	if err != nil || out.Content.Deliver != kit.DeliverHandle || out.Content.Fallback != kit.FallbackSize ||
		out.Content.Text != "" {
		t.Fatalf("past the bound: %+v %v", out.Content, err)
	}
	if ev := e.events(); !slices.Contains(ev, audit.EventFileRefused) && !slices.Contains(ev, audit.EventFileFetched) {
		t.Fatalf("the refused step is not audited: %v", ev)
	}
	if e.budget.Used() != 0 {
		t.Fatalf("budget held after the fallback: %d", e.budget.Used())
	}
	// A cap below the bound is the cap's refusal: file_too_large, no handle.
	e = newDLEnv(t, dlOpts{policy: filesPolicy(t, "files: { max_bytes: 3 }")})
	e.info.Size, e.info.AtMost = -1, 9
	if _, err := e.call(t, context.Background(), dlInput("inline"), ""); kelso.CodeOf(err) != problem.FileTooLarge {
		t.Fatalf("past the cap: %v", err)
	}
	// A handle download keeps the cap: the bound only sizes an inline step.
	e = newDLEnv(t, dlOpts{})
	e.info.Size, e.info.AtMost = -1, 9
	if _, err := e.call(t, context.Background(), dlInput("handle"), ""); err != nil {
		t.Fatal(err)
	}
}

// A service that declares no type (the Telegram Bot API) still gets a small text file inline when its name has a
// plain-text extension: the extension declares the type for the decision, and the sniff checks the bytes as for a
// declared type. A handle for such a file says text.
func TestDownloadInlineTypeFromName(t *testing.T) {
	for _, name := range []string{"notes.txt", "NOTES.TXT", "data.csv", "readme.md", "out.log", "a.json", "c.yaml"} {
		e := newDLEnv(t, dlOpts{sniffer: files.Sniffer{}})
		e.info.Type, e.info.Name = "", name
		out, err := e.call(t, context.Background(), dlInput("inline"), "")
		if err != nil {
			t.Fatal(err)
		}
		if out.Content.Deliver != kit.DeliverInline || out.Content.Text != "hello" || out.Content.Class != kit.ClassText {
			t.Fatalf("%s: content %+v", name, out.Content)
		}
	}
	e := newDLEnv(t, dlOpts{})
	e.info.Type, e.info.Size = "", core.FileInlineMax+1
	out, err := e.call(t, context.Background(), dlInput("inline"), "")
	if err != nil {
		t.Fatal(err)
	}
	if out.Content.Deliver != kit.DeliverHandle || out.Content.Class != kit.ClassText {
		t.Fatalf("content %+v", out.Content)
	}
}

// A file step whose bytes are one fewer or one more than the metadata's exact size is file_changed.
func TestDownloadSizeAgainstBytes(t *testing.T) {
	for _, body := range []string{"hell", "hello!"} {
		e := newDLEnv(t, dlOpts{})
		e.streams.body = []byte(body)
		_, err := e.call(t, context.Background(), dlInput("inline"), "")
		if kelso.CodeOf(err) != problem.FileChanged {
			t.Fatalf("%d bytes: %v", len(body), err)
		}
		if ev := e.events(); ev[len(ev)-1] != audit.EventFileFetched && ev[len(ev)-1] != audit.EventFileRefused {
			t.Fatalf("events %v", ev)
		}
	}
}

// One byte more, as the broker answers it: it stops at maxb (the exact size) and ends with REFUSED response_too_large
// after the bytes it sent, without a last chunk. The caller sees file_changed.
func TestDownloadBrokerStopsAtExactSize(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	e.streams.next = func(req core.ExecRequest) (opruntime.FileStream, error) {
		st := okStream(req, []byte("hello!"), 5)
		sum := sha256.Sum256([]byte("hello"))
		st.end = &brokerv1.ExecTrailer{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
			Refusal: grant.RefusalResponseTooLarge, BodySize: 5, BodySha256: sum[:]}
		return st, nil
	}
	if _, err := e.call(t, context.Background(), dlInput("inline"), ""); kelso.CodeOf(err) != problem.FileChanged {
		t.Fatalf("one byte more: %v", err)
	}
}

func TestDownloadBrokerCut(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	e.streams.next = func(req core.ExecRequest) (opruntime.FileStream, error) {
		st := okStream(req, []byte("hello"), 2)
		st.end = &brokerv1.ExecTrailer{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
			Refusal: grant.RefusalSecretInFile}
		return st, nil
	}
	_, err := e.call(t, context.Background(), dlInput("inline"), "")
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Refusal != grant.RefusalSecretInFile {
		t.Fatalf("cut: %v", err)
	}
}

func TestDownloadRefusedHead(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	e.streams.next = func(req core.ExecRequest) (opruntime.FileStream, error) {
		return &fakeStream{FileSource: fakes.NewFileSource(nil), res: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
			Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalCeilingDenied}}, nil
	}
	_, err := e.call(t, context.Background(), dlInput("inline"), "")
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != grant.RefusalCeilingDenied {
		t.Fatalf("a refused file step: %v", err)
	}
	// The refusal names the ceiling fields that bound downloads and the command that widens them.
	for _, want := range []string{"ceiling.files", "ceiling.rate.concurrency", "ceiling.max_file_bytes",
		"kelso-broker ceiling apply --connection "} {
		if !strings.Contains(ke.Detail, want) {
			t.Errorf("detail %q doesn't name %q", ke.Detail, want)
		}
	}
}

// A failure before the stream starts is a plain result: an upstream 404 is the op's not_found, not a stream error.
func TestDownloadPlainResultBeforeTheStream(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	e.streams.next = func(req core.ExecRequest) (opruntime.FileStream, error) {
		return &fakeStream{FileSource: fakes.NewFileSource(nil), res: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
			Status: brokerv1.ExecResult_OK, Http: &brokerv1.HttpResponse{Status: 404}, Receipt: []byte("r")}}, nil
	}
	if _, err := e.call(t, context.Background(), dlInput("inline"), ""); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("plain 404: %v", err)
	}
}

// A mail part the broker answers without a stream: a message the intake check holds is withheld_by_filter, as a read of
// it is; any other refusal is a message or part that is gone.
func TestDownloadMailHeadHeld(t *testing.T) {
	for code, want := range map[string]problem.Code{mailwire.CodeHeld: problem.WithheldByFilter, "": problem.NotFound,
		mailwire.CodeNotFound: problem.NotFound} {
		e := newDLEnv(t, dlOpts{})
		e.streams.next = func(req core.ExecRequest) (opruntime.FileStream, error) {
			return &fakeStream{FileSource: fakes.NewFileSource(nil), res: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_OK, Mail: &brokerv1.MailResponse{Status: mailwire.StatusNo, Code: code},
				Receipt: []byte("r")}}, nil
		}
		_, err := e.call(t, context.Background(), dlInput("inline"), "")
		if kelso.CodeOf(err) != want {
			t.Errorf("mail part answered %q: %v, want %s", code, err, want)
		}
		// Without the service's class the pipeline takes a not_found for the gateway's own, and hides it.
		if se := (*kit.Error)(nil); want == problem.NotFound && (!errors.As(err, &se) || se.Class != kit.ErrNotFound) {
			t.Errorf("mail part answered %q: %#v isn't the service's not_found", code, err)
		}
	}
}

func TestDownloadGateHidesDownloads(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	e.gate.err = kelso.New(problem.BrokerUpgradeNeeded, "")
	if _, err := e.call(t, context.Background(), dlInput("handle"), ""); kelso.CodeOf(err) != problem.BrokerUpgradeNeeded {
		t.Fatalf("gate: %v", err)
	}
	if e.streams.sent() != 0 || len(e.handles.specs) != 0 || len(e.router.Requests) != 0 {
		t.Fatal("work done past a closed gate")
	}
	// Deliver metadata sends no file step: it passes the closed gate.
	if _, err := e.call(t, context.Background(), dlInput(""), ""); err != nil {
		t.Fatalf("metadata past a closed gate: %v", err)
	}
	if e.streams.sent() != 0 {
		t.Fatal("a metadata call sent a file step")
	}
	// Without Files the runtime answers metadata only.
	e = newDLEnv(t, dlOpts{noFiles: true})
	if _, err := e.call(t, context.Background(), dlInput(""), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.call(t, context.Background(), dlInput("handle"), ""); kelso.CodeOf(err) != problem.BrokerUpgradeNeeded {
		t.Fatalf("no files: %v", err)
	}
}

// An empty text file is delivered inline like any other, also as the first file of a gateway: it reserves no memory, and has
// none to give back.
func TestDownloadInlineEmpty(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	e.info.Size, e.streams.body = 0, []byte{}
	out, err := e.call(t, context.Background(), dlInput("inline"), "")
	if err != nil {
		t.Fatal(err)
	}
	if out.Content.Deliver != kit.DeliverInline || out.Content.Text != "" || e.streams.sent() != 1 || e.budget.Used() != 0 {
		t.Fatalf("%+v after %d fetches, %d bytes held", out.Content, e.streams.sent(), e.budget.Used())
	}
}

// Text returned inline counts with its copies until the response it is part of is written.
func TestInlineTextCountsUntilAnswered(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	ctx, answered := core.HoldAnswers(context.Background(), core.MCPCopies)
	if _, err := e.call(t, ctx, dlInput("inline"), ""); err != nil {
		t.Fatal(err)
	}
	if n := e.budget.Used(); n != core.MCPCopies*5 {
		t.Fatalf("%d bytes counted for a text of 5", n)
	}
	answered()
	if n := e.budget.Used(); n != 0 {
		t.Fatalf("%d bytes left behind", n)
	}
}

func TestDownloadMemoryBudget(t *testing.T) {
	e := newDLEnv(t, dlOpts{budget: 8})
	rel, err := e.budget.Reserve("wsp_t", 6)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.call(t, context.Background(), dlInput("inline"), "")
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.RateLimited || ke.RetryAfter <= 0 {
		t.Fatalf("over the budget: %v", err)
	}
	if e.streams.sent() != 0 {
		t.Fatal("fetched over the budget")
	}
	rel()
	if _, err := e.call(t, context.Background(), dlInput("inline"), ""); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadJSONBase64(t *testing.T) {
	e := newDLEnv(t, dlOpts{xfer: manifest.TransferJSONBase64})
	e.streams.body = []byte(`{"meta":{"x":1},"data":"aGVsbG8=","tail":[true]}`)
	out, err := e.call(t, context.Background(), dlInput("inline"), "")
	if err != nil {
		t.Fatal(err)
	}
	if out.Content.Text != "hello" {
		t.Fatalf("content %+v", out.Content)
	}
	if g := e.fileGrant(t, 0); g.Act.Xfer != grant.XferJSONBase64 {
		t.Fatalf("xfer %q", g.Act.Xfer)
	}
}

// With an exact size, a json_base64 body that decodes one byte longer is file_changed, as for a body transfer; without
// one it is file_too_large at the cap.
func TestDownloadJSONBase64Overrun(t *testing.T) {
	e := newDLEnv(t, dlOpts{xfer: manifest.TransferJSONBase64})
	e.streams.body = []byte(`{"data":"aGVsbG8h"}`) // "hello!", the metadata says 5 bytes
	if _, err := e.call(t, context.Background(), dlInput("inline"), ""); kelso.CodeOf(err) != problem.FileChanged {
		t.Fatalf("one byte more: %v", err)
	}
}

// fetch runs the call in handle-fetch mode, as the files service does, and reads the transfer.
func (e *dlEnv) fetch(t *testing.T, fs *opruntime.FetchState, approval core.ApprovalID) ([]byte, error) {
	t.Helper()
	ctx := opruntime.WithFetch(context.Background(), fs)
	if _, err := e.call(t, ctx, dlInput("handle"), approval); err != nil {
		return nil, err
	}
	if fs.Transfer == nil {
		t.Fatal("no transfer")
	}
	defer fs.Transfer.Close()
	return io.ReadAll(fs.Transfer)
}

func TestDownloadFetch(t *testing.T) {
	fp := core.FileFingerprint{Size: 5, Type: "text/plain", Version: "v1"}
	e := newDLEnv(t, dlOpts{})
	fs := &opruntime.FetchState{Handle: "fh_1", Attempt: 2, Fingerprint: fp, Bind: map[string]string{"id": "F1"}}
	b, err := e.fetch(t, fs, "")
	if err != nil || string(b) != "hello" {
		t.Fatalf("fetch: %q %v", b, err)
	}
	tr, ok := fs.Transfer.Trailer()
	if !ok || tr.Size != 5 || tr.SHA256 != sha256.Sum256([]byte("hello")) {
		t.Fatalf("trailer %+v %v", tr, ok)
	}
	if id := e.streams.reqs[0].Exec.GetExecId(); id != "call_dl.f2.1" {
		t.Fatalf("exec id %q", id)
	}
	if x := fs.Transfer.Step(); x.Status != "ok" || x.Broker != "brk_1" || len(x.Grant) != 16 || len(x.Receipt) != 32 ||
		x.Op != "demo.file.download@1" || x.Connection != "con_demo" {
		t.Fatalf("execution %+v", x)
	}

	// The fingerprint and the bind are checked before any file step.
	for name, f := range map[string]func(*opruntime.FetchState){
		"size":    func(s *opruntime.FetchState) { s.Fingerprint.Size = 6 },
		"type":    func(s *opruntime.FetchState) { s.Fingerprint.Type = "text/csv" },
		"version": func(s *opruntime.FetchState) { s.Fingerprint.Version = "v0" },
		"bind":    func(s *opruntime.FetchState) { s.Bind = map[string]string{"id": "F2"} },
	} {
		e := newDLEnv(t, dlOpts{})
		fs := &opruntime.FetchState{Handle: "fh_1", Attempt: 1, Fingerprint: fp, Bind: map[string]string{"id": "F1"}}
		f(fs)
		if _, err := e.fetch(t, fs, ""); kelso.CodeOf(err) != problem.FileChanged {
			t.Fatalf("%s: %v", name, err)
		}
		if e.streams.sent() != 0 {
			t.Fatalf("%s: a file step was sent", name)
		}
	}
}

// Each fetch under an approval signs one file step grant against it, at most n = 3.
func TestDownloadFetchCountsApprovalGrants(t *testing.T) {
	fp := core.FileFingerprint{Size: 5, Type: "text/plain", Version: "v1"}
	e := newDLEnv(t, dlOpts{})
	e.appr.a = opruntime.FileApproval{Usable: true, Exp: time.Now().Add(time.Hour), Broker: "brk_1"}
	for i := 1; i <= 3; i++ {
		fs := &opruntime.FetchState{Handle: "fh_1", Attempt: i, Fingerprint: fp, Bind: map[string]string{"id": "F1"}}
		if _, err := e.fetch(t, fs, "apr_1"); err != nil {
			t.Fatalf("fetch %d: %v", i, err)
		}
	}
	fs := &opruntime.FetchState{Handle: "fh_1", Attempt: 4, Fingerprint: fp, Bind: map[string]string{"id": "F1"}}
	if _, err := e.fetch(t, fs, "apr_1"); kelso.CodeOf(err) != problem.ApprovalClosed {
		t.Fatalf("fourth file step: %v", err)
	}
	if e.streams.sent() != 3 {
		t.Fatalf("%d file steps", e.streams.sent())
	}
	if g := e.fileGrant(t, 0); g.Dec.Out != string(core.OutcomeAsk) || len(g.Act.DH) != 32 || g.Act.DH[0] != 7 {
		t.Fatalf("grant decision %+v dh %x", g.Dec, g.Act.DH)
	}
}

// A file step the router refuses before sending (rate_limited at the in-flight limit) spends none of the approval's n
// grants.
func TestDownloadRefusedBeforeSendSpendsNoGrant(t *testing.T) {
	fp := core.FileFingerprint{Size: 5, Type: "text/plain", Version: "v1"}
	e := newDLEnv(t, dlOpts{})
	e.appr.a = opruntime.FileApproval{Usable: true, Exp: time.Now().Add(time.Hour), Broker: "brk_1"}
	e.streams.next = func(core.ExecRequest) (opruntime.FileStream, error) {
		return nil, kelso.New(problem.RateLimited, "in-flight limit")
	}
	for i := 1; i <= 4; i++ {
		fs := &opruntime.FetchState{Handle: "fh_1", Attempt: i, Fingerprint: fp, Bind: map[string]string{"id": "F1"}}
		if _, err := e.fetch(t, fs, "apr_1"); kelso.CodeOf(err) != problem.RateLimited {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if e.appr.used != 0 {
		t.Fatalf("%d grants spent on refused sends", e.appr.used)
	}
	// A timed-out step may have reached the broker, which counts it: so does the gateway.
	e.streams.next = func(core.ExecRequest) (opruntime.FileStream, error) { return nil, context.DeadlineExceeded }
	fs := &opruntime.FetchState{Handle: "fh_1", Attempt: 1, Fingerprint: fp, Bind: map[string]string{"id": "F1"}}
	if _, err := e.fetch(t, fs, "apr_1"); kelso.CodeOf(err) != problem.Transient {
		t.Fatalf("timeout: %v", err)
	}
	if e.appr.used != 1 {
		t.Fatalf("%d grants counted after a timed-out step", e.appr.used)
	}
}

// 06 Held requests: an approved handle's file step asks the broker to hold it for its rate tokens, and one the
// broker refused rate_limited all the same ran nothing, so it spends none of the approval's n: the caller's next
// attempt still has its grant. A step the broker answered stays counted. An unapproved step asks for no hold.
func TestDownloadBrokerRateRefusalSpendsNoGrant(t *testing.T) {
	fp := core.FileFingerprint{Size: 5, Type: "text/plain", Version: "v1"}
	e := newDLEnv(t, dlOpts{})
	e.appr.a = opruntime.FileApproval{Usable: true, Exp: time.Now().Add(time.Hour), Broker: "brk_1"}
	refused := 0
	e.streams.next = func(req core.ExecRequest) (opruntime.FileStream, error) {
		if refused < 4 {
			refused++
			return &fakeStream{FileSource: fakes.NewFileSource(nil), res: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited, RetryAfterMs: 5}}, nil
		}
		return okStream(req, []byte("hello"), -1), nil
	}
	for i := 1; i <= 4; i++ {
		fs := &opruntime.FetchState{Handle: "fh_1", Attempt: i, Fingerprint: fp, Bind: map[string]string{"id": "F1"}}
		if _, err := e.fetch(t, fs, "apr_1"); kelso.CodeOf(err) != problem.RateLimited {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if e.appr.used != 0 {
		t.Fatalf("%d grants spent on steps the broker refused rate_limited", e.appr.used)
	}
	fs := &opruntime.FetchState{Handle: "fh_1", Attempt: 5, Fingerprint: fp, Bind: map[string]string{"id": "F1"}}
	if b, err := e.fetch(t, fs, "apr_1"); err != nil || string(b) != "hello" {
		t.Fatalf("after the refusals: %q %v", b, err)
	}
	if e.appr.used != 1 {
		t.Fatalf("%d grants counted for one answered step", e.appr.used)
	}
	for i, req := range e.streams.reqs {
		if h := req.Exec.GetHoldMs(); h != 20000 {
			t.Fatalf("approved step %d asks a hold of %d ms, want 20000", i, h)
		}
	}
	e = newDLEnv(t, dlOpts{})
	fs = &opruntime.FetchState{Handle: "fh_1", Attempt: 1, Fingerprint: fp, Bind: map[string]string{"id": "F1"}}
	if _, err := e.fetch(t, fs, ""); err != nil {
		t.Fatal(err)
	}
	if h := e.streams.reqs[0].Exec.GetHoldMs(); h != 0 {
		t.Fatalf("unapproved step asks a hold of %d ms", h)
	}
}

// A file step refused rate_limited is left uncounted only when its frame proves the refusal (06 Held requests): no
// receipt (the broker's unsigned busy refusal), or the receipt the broker signed for this step's grant and request,
// out "refused" with ref rate_limited. Bytes that aren't a receipt, one signed by another key, the receipt of an
// earlier step (another grant) or one that says the step ran leave it counted.
func TestDownloadUnprovedRateRefusalSpendsAGrant(t *testing.T) {
	fp := core.FileFingerprint{Size: 5, Type: "text/plain", Version: "v1"}
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	for name, tc := range map[string]struct {
		receipt func(e *dlEnv, req core.ExecRequest, prev []byte) []byte
		counted bool
	}{
		"unsigned": {receipt: func(*dlEnv, core.ExecRequest, []byte) []byte { return nil }},
		"signed": {receipt: func(e *dlEnv, req core.ExecRequest, _ []byte) []byte {
			return e.refusalReceipt(t, req, e.bpriv, nil)
		}},
		"not a receipt": {receipt: func(*dlEnv, core.ExecRequest, []byte) []byte { return []byte("not a signed receipt") },
			counted: true},
		"another key": {receipt: func(e *dlEnv, req core.ExecRequest, _ []byte) []byte {
			return e.refusalReceipt(t, req, otherPriv, nil)
		}, counted: true},
		"earlier step": {receipt: func(_ *dlEnv, _ core.ExecRequest, prev []byte) []byte { return prev }, counted: true},
		"ran": {receipt: func(e *dlEnv, req core.ExecRequest, _ []byte) []byte {
			return e.refusalReceipt(t, req, e.bpriv, func(r *grant.Receipt) { r.Out, r.Ref = "ok", "" })
		}, counted: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newDLEnv(t, dlOpts{keys: true})
			e.appr.a = opruntime.FileApproval{Usable: true, Exp: time.Now().Add(time.Hour), Broker: e.router.Broker}
			var prev []byte // the genuine receipt of the first step's refusal
			e.streams.next = func(req core.ExecRequest) (opruntime.FileStream, error) {
				rc := tc.receipt(e, req, prev)
				if prev == nil {
					prev = e.refusalReceipt(t, req, e.bpriv, nil)
					rc = prev // the first step is refused genuinely
				}
				return &fakeStream{FileSource: fakes.NewFileSource(nil), res: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
					Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited, RetryAfterMs: 5, Receipt: rc}}, nil
			}
			for i := 1; i <= 2; i++ {
				fs := &opruntime.FetchState{Handle: "fh_1", Attempt: i, Fingerprint: fp, Bind: map[string]string{"id": "F1"}}
				if _, err := e.fetch(t, fs, "apr_1"); kelso.CodeOf(err) != problem.RateLimited {
					t.Fatalf("refused step %d: %v", i, err)
				}
			}
			want := 0
			if tc.counted {
				want = 1 // the second step's: the first's genuine receipt proves its refusal
			}
			if e.appr.used != want {
				t.Fatalf("%d grants counted, want %d", e.appr.used, want)
			}
		})
	}
}

// refusalReceipt is the receipt a broker signs with priv for its rate_limited refusal of a file step req; mutate
// alters it first.
func (e *dlEnv) refusalReceipt(t *testing.T, req core.ExecRequest, priv ed25519.PrivateKey, mutate func(*grant.Receipt)) []byte {
	t.Helper()
	g, err := grant.Verify(req.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
		Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.gpub}}})
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().UnixMilli())
	rc := grant.Receipt{V: 1, Brk: g.Aud, Gid: g.Gid, Call: g.Call, RH: g.Act.RH, Out: "refused",
		Ref: grant.RefusalRateLimited, RespD: make([]byte, 32), T0: now, T1: now}
	if mutate != nil {
		mutate(&rc)
	}
	signed, err := grant.SignReceipt(context.Background(), signer{g.Aud, priv}, rc)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// A query: signed file route sends the metadata's signed URL to the broker unchanged, and the signed URL reaches no
// output, run result, audit entry, handle or error (25 The manifest: file hosts and download routes;
// conformance.SignedURLCanary).
func TestDownloadSignedURLCanary(t *testing.T) {
	ctx := context.Background()
	leaks := func(t *testing.T, e *dlEnv, err error) {
		t.Helper()
		var data [][]byte
		for _, v := range []any{e.last, e.audit.all(), e.handles.specs} {
			b, merr := json.Marshal(v)
			if merr != nil {
				t.Fatal(merr)
			}
			data = append(data, b)
		}
		if err != nil {
			data = append(data, []byte(err.Error()), []byte(fmt.Sprintf("%+v", err)))
		}
		if conformance.FindSignedURL(data...) {
			t.Fatal("the signed URL leaked")
		}
	}
	for _, deliver := range []string{"inline", "handle"} {
		e := newDLEnv(t, dlOpts{signed: true})
		out, err := e.call(t, ctx, dlInput(deliver), "")
		if err != nil {
			t.Fatalf("%s: %v", deliver, err)
		}
		if b, _ := json.Marshal(out); conformance.FindSignedURL(b) {
			t.Fatalf("%s: the output holds the signed URL", deliver)
		}
		if deliver == "handle" { // the handle's fetch runs the file step
			fs := &opruntime.FetchState{Handle: "fh_1", Attempt: 1,
				Fingerprint: core.FileFingerprint{Size: 5, Type: "text/plain", Version: "v1"}}
			if b, err := e.fetch(t, fs, ""); err != nil || string(b) != "hello" {
				t.Fatalf("fetch: %q %v", b, err)
			}
		}
		if e.streams.sent() != 1 {
			t.Fatalf("%s: %d file steps", deliver, e.streams.sent())
		}
		if got := e.streams.reqs[0].Exec.GetHttp().GetUrl(); got != e.info.URL {
			t.Fatalf("%s: the file step went to %q", deliver, got)
		}
		g := e.fileGrant(t, 0)
		rh, herr := grant.RequestHash("GET", e.info.URL, nil, nil)
		if herr != nil || !bytes.Equal(g.Act.RH, rh) {
			t.Fatalf("%s: the grant does not bind the signed URL", deliver)
		}
		leaks(t, e, nil)
	}
	// A refused file step: the error and its records still don't quote it.
	e := newDLEnv(t, dlOpts{signed: true})
	e.streams.next = func(req core.ExecRequest) (opruntime.FileStream, error) {
		return &fakeStream{FileSource: fakes.NewFileSource(nil), res: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
			Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalCeilingDenied}}, nil
	}
	_, err := e.call(t, ctx, dlInput("inline"), "")
	if err == nil {
		t.Fatal("a refused file step answered")
	}
	leaks(t, e, err)
}

// A read op whose own code finds the file outside the target answers file_not_in_target from Describe (25 Binding),
// while a failed metadata read is still target_unresolved.
func TestDownloadDescribeBindingRefusal(t *testing.T) {
	e := newDLEnv(t, dlOpts{canon: true})
	if _, err := e.call(t, context.Background(), dlInput(""), ""); err != nil {
		t.Fatalf("in the target: %v", err)
	}
	e.info.Project = "P2"
	_, err := e.call(t, context.Background(), dlInput("inline"), "")
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.FileNotInTarget || !strings.Contains(ke.Error(), "project") {
		t.Fatalf("outside the target: %v", err)
	}
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 404}}}, nil
	}
	if _, err := e.call(t, context.Background(), dlInput("inline"), ""); kelso.CodeOf(err) != problem.TargetUnresolved {
		t.Fatalf("a failed metadata read: %v", err)
	}
	if e.streams.sent() != 0 {
		t.Fatal("a file step after a refusal")
	}
}

// The entries a real inline run writes reconcile cleanly against the broker's receipts: every grant sent (the metadata
// reads' and the file step's) is on exactly one entry that names its call, op and connection, and the file step's entry
// carries the hosts and sha256_source its v3 receipt names. Covered for a text file delivered inline and for a sniffed
// binary that falls back to a handle after its inline step.
func TestDownloadInlineReconciles(t *testing.T) {
	cases := []struct {
		name string
		info func(*fileInfo)
		body []byte
	}{
		{"inline text", func(*fileInfo) {}, []byte("hello")},
		{"binary fallback", func(f *fileInfo) { f.Size = 9 }, []byte("%PDF-1.7\x00")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newDLEnv(t, dlOpts{})
			c.info(&e.info)
			e.streams.body = c.body
			read := e.router.Func
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				res, err := read(req)
				if res.Result != nil {
					res.Result.Receipt = []byte("read receipt " + req.Exec.GetExecId())
				}
				return res, err
			}
			if _, err := e.call(t, context.Background(), dlInput("inline"), ""); err != nil {
				t.Fatal(err)
			}
			if e.streams.sent() != 1 {
				t.Fatalf("%d file steps", e.streams.sent())
			}
			if len(e.last.Grants) != 0 {
				t.Fatalf("the call entry lists grants %x", e.last.Grants)
			}

			// What the broker logged: a receipt for every grant it was sent.
			keyset := grant.Keyset{V: 1, Wsp: "wsp_t", Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.gpub}}}
			var receipts []tlog.BrokerReceipt
			var fileReceipts []tlog.FileReceipt
			add := func(signed, receipt []byte, v uint) grant.Grant {
				g, err := grant.Verify(signed, keyset)
				if err != nil {
					t.Fatal(err)
				}
				h := sha256.Sum256(receipt)
				receipts = append(receipts, tlog.BrokerReceipt{Grant: g.Gid, Call: g.Call, Hash: h[:], Outcome: "ok", V: v,
					Op: g.Act.Op, Con: g.Con})
				return g
			}
			for _, req := range e.router.Requests {
				add(req.Exec.GetGrant(), []byte("read receipt "+req.Exec.GetExecId()), 2)
			}
			fileReq := e.streams.reqs[0]
			g := add(fileReq.Exec.GetGrant(), []byte("receipt"), grant.ReceiptV3)
			respd := sha256.Sum256(c.body)
			fileReceipts = append(fileReceipts, tlog.FileReceipt{Grant: g.Gid, Hosts: []string{"files.demo.example"},
				RespD: respd[:], Outcome: "ok"})

			// What the gateway logged, read as reconcile reads it.
			var calls []tlog.GatewayCall
			var fileCalls []tlog.FileCall
			for i, en := range e.audit.all() {
				if _, ok := en.Fields["grant"]; !ok {
					continue
				}
				body, err := json.Marshal(en.Fields)
				if err != nil {
					t.Fatal(err)
				}
				_, execs, ok := tlog.Executions(body, uint64(i+1))
				if !ok {
					t.Fatalf("%s does not parse", en.Event)
				}
				calls = append(calls, execs...)
				if fo, ok := (tlog.Record{Entry: body}).FileObject(); ok {
					for _, x := range execs {
						fileCalls = append(fileCalls, tlog.FileCall{Seq: x.Seq, Grant: x.Grant, File: &fo})
					}
				}
			}
			if len(calls) != len(receipts) {
				t.Fatalf("%d executions logged, %d receipts", len(calls), len(receipts))
			}
			if f, learned := tlog.Reconcile(calls, receipts); len(f) != 0 || len(learned) != 0 {
				t.Fatalf("reconcile: %+v %+v", f, learned)
			}
			if f := tlog.ReconcileFiles(fileCalls, fileReceipts); len(f) != 0 {
				t.Fatalf("reconcile files: %+v", f)
			}
		})
	}
}
