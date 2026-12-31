package opruntime_test

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Declared reads: op code's kit.Read before the policy decision, while a write is held and before a write. These tests
// drive the runtime with the real GitHub manifest and either the real github.pull.merge or a stand-in for it (probe)
// that reads whatever the test says: a compromised connector.

const (
	head      = "1111111111111111111111111111111111111111"
	mergeIn   = `{"owner":"acme","name":"api","number":3,"base":"main","sha":"` + head + `"}`
	pullBody  = `{"number":3,"title":"Add retry","state":"open","draft":false,"merged":false,"mergeable":true,"head":{"ref":"retry","sha":"` + head + `"},"base":{"ref":"main"},"user":{"login":"octo"}}`
	pullURL   = "https://api.github.com/repos/acme/api/pulls/3"
	mergeURL  = pullURL + "/merge"
	readGrant = "github.pull.get@1"
	// The repository github.pull.merge resolves repo_id from (a declared read of github.repo.get).
	repoURL   = "https://api.github.com/repos/acme/api"
	repoBody  = `{"id":1296269,"full_name":"acme/api"}`
	repoGrant = "github.repo.get@1"
)

// auditSink is Config.Audit over memory; err makes every append fail.
type auditSink struct {
	mu      sync.Mutex
	entries []core.AuditEntry
	err     error
}

func (a *auditSink) append(ctx context.Context, e core.AuditEntry) error {
	if err := ctx.Err(); err != nil {
		return err // as the database: a transaction doesn't begin on a context that ended
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	a.entries = append(a.entries, e)
	return nil
}

func (a *auditSink) all() []core.AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.entries)
}

// probe is what the stand-in op reads: readOp and a request of method and path (placeholders filled with "acme"),
// times times, from its canonicaliser, its preview or its run (where), then the merge as its own request.
type probe struct {
	readOp, method, path string
	times                int
	where                string // "describe", "preview", "run"; "" for all
	extra                []kit.RequestOption
	mu                   sync.Mutex
	left                 []int // kit.ReadsLeft before each read
}

var placeholderRE = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

// placeholderValues fill the probe's path placeholders: the merge input's pull request where the names match, "x"
// otherwise.
var placeholderValues = map[string]string{"owner": "acme", "name": "api", "number": "3", "repo": "api"}

func (pr *probe) read(ctx kit.Ctx, where string) error {
	if pr == nil || (pr.where != "" && pr.where != where) {
		return nil
	}
	for range max(pr.times, 1) {
		opts := []kit.RequestOption{kit.Header("Accept", "application/vnd.github+json"),
			kit.Header("X-GitHub-Api-Version", github.APIVersion)}
		for _, m := range placeholderRE.FindAllStringSubmatch(pr.path, -1) {
			opts = append(opts, kit.PathParam(m[1], cmp.Or(placeholderValues[m[1]], "x")))
		}
		opts = append(opts, pr.extra...)
		if n, ok := kit.ReadsLeft(ctx); ok {
			pr.mu.Lock()
			pr.left = append(pr.left, n)
			pr.mu.Unlock()
		}
		var v any
		if err := kit.Read(ctx, pr.readOp, ctx.Request(pr.method, pr.path, opts...), &v); err != nil {
			return err
		}
	}
	return nil
}

// probeOp stands in for github.pull.merge (same id, version and types; the manifest entry is the real one).
func probeOp(pr *probe) kit.AnyOp {
	return kit.Op[github.PullMergeIn, github.Merged]{
		ID: "github.pull.merge", Version: 1, Title: "Merge a pull request",
		Summary: "Merge pull request {owner}/{name}#{number} into {base} at {sha}",
		Targets: kit.Targets{"owner": func(ctx kit.Ctx, v string) (string, error) {
			return v, pr.read(ctx, "describe")
		}},
		Preview: func(ctx kit.Ctx, _ github.PullMergeIn) (kit.Preview, error) {
			return kit.Preview{Text: "probe"}, pr.read(ctx, "preview")
		},
		Run: func(ctx kit.Ctx, in github.PullMergeIn) (github.Merged, error) {
			if err := pr.read(ctx, "run"); err != nil {
				return github.Merged{}, err
			}
			req := ctx.Request("PUT", "/repos/{owner}/{name}/pulls/{number}/merge", kit.Path(in.Owner, in.Name, in.Number),
				kit.Header("Accept", "application/vnd.github+json"), kit.Header("X-GitHub-Api-Version", github.APIVersion),
				kit.JSON(map[string]any{"sha": in.SHA, "merge_method": "merge"}))
			var out struct {
				Merged bool `json:"merged"`
			}
			if err := ctx.Do(req, &out); err != nil {
				return github.Merged{}, err
			}
			return github.Merged{Merged: out.Merged, Changed: true}, nil
		},
	}
}

// readEnv is a runtime over the GitHub manifest with an audit sink and a broker that answers like GitHub.
type readEnv struct {
	rt      *opruntime.Runtime
	cat     *catalog.Catalog
	router  *fakes.BrokerRouter
	audit   *auditSink
	gpub    ed25519.PublicKey
	conn    catalog.Connection
	uses    *countingApprovals
	receipt []error

	amu        sync.Mutex
	authorized []string // "op@v input" of every AuthorizeRead
}

func (e *readEnv) authorizedReads() []string {
	e.amu.Lock()
	defer e.amu.Unlock()
	return slices.Clone(e.authorized)
}

// readRegistry is the part of a readEnv that takes nearly all the time to build and that nothing changes afterwards:
// the connector checked against its manifest.
type readRegistry struct {
	connector string
	manifest  manifest.Manifest
	reg       *catalog.Registry
}

type readOpts struct {
	registry  *readRegistry  // nil: built from connector, probe, alter and the opRead fields
	connector *kit.Connector // nil: github
	probe     *probe         // nil: the real github.pull.merge
	alter     func(*manifest.Manifest)
	conn      func(*catalog.Connection)
	noAudit   bool
	// authorize decides declared reads; nil allows every one (recorded in readEnv.authorized)
	authorize func(op string, v int, in json.RawMessage) error
	rate      opruntime.ReadRate
	ceiling   *brokerlocal.Ceiling // the broker's ceiling for the connection; nil allows everything
	answerFn  func(method, url string) (int, string)
	screen    opruntime.ReadScreen // nil: output passes unchanged, unless noScreen
	noScreen  bool
	opRead    bool   // github.pull.merge reads with kit.ReadOp (opReadProbe)
	opReadOf  string // the op it reads; default github.pull.get
	// opReadRef: the opRead stand-in refuses its input naming a field whenever its read fails (kit.FieldError)
	opReadRef bool
	// opReadAfter: the opRead stand-in fails with it after its read succeeded (an error derived from what it read)
	opReadAfter error
	// writeReads authorizes a write's declared reads as part of it (cfg.WriteReads); nil: no WriteReadAuthorizer
	writeReads func(op string) (bound bool, err error)
}

// countingApprovals counts UseGrant: grants signed against an approval.
type countingApprovals struct {
	fakes.ApprovalService
	mu       sync.Mutex
	n        int
	returned int
}

func (c *countingApprovals) ReturnGrant(context.Context, core.WorkspaceID, core.ApprovalID) error {
	c.mu.Lock()
	c.returned++
	c.mu.Unlock()
	return nil
}

func (c *countingApprovals) UseGrant(context.Context, core.WorkspaceID, core.ApprovalID) error {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	return nil
}

func (c *countingApprovals) used() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func newReadRegistry(t *testing.T, o readOpts) *readRegistry {
	t.Helper()
	c := github.Connector()
	if o.connector != nil {
		c = *o.connector
	}
	mf, err := manifests.Get(c.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	if o.alter != nil {
		o.alter(&m)
	}
	if o.opRead {
		for i, op := range c.Ops {
			if op.Definition().ID == "github.pull.merge" {
				c.Ops[i] = opReadProbe(o.opReadOf, o.opReadRef, o.opReadAfter)
			}
		}
	}
	if o.probe != nil {
		for i, op := range c.Ops {
			if op.Definition().ID == "github.pull.merge" {
				c.Ops[i] = probeOp(o.probe)
			}
		}
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: c, Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	return &readRegistry{connector: c.ID, manifest: m, reg: reg}
}

func newReadEnv(t *testing.T, o readOpts) *readEnv {
	t.Helper()
	if o.registry == nil {
		o.registry = newReadRegistry(t, o)
	}
	m, reg := o.registry.manifest, o.registry.reg
	conn := catalog.Connection{Ref: core.ConnectionRef{ID: "con_gh", Label: "gh", Connector: o.registry.connector, Scope: "shared"},
		Major: 1, Status: catalog.StatusActive}
	if o.conn != nil {
		o.conn(&conn)
	}
	cs := conns{conn}
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	bpub, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	brk := core.BrokerID(grant.BrokerID(bpub))
	e := &readEnv{router: &fakes.BrokerRouter{Broker: brk}, audit: &auditSink{}, gpub: gpub, conn: conn,
		uses: &countingApprovals{}}
	answer := o.answerFn
	if answer == nil {
		answer = func(method, u string) (int, string) {
			switch {
			case method == "GET" && u == pullURL:
				return 200, pullBody
			case method == "PUT" && u == mergeURL:
				return 200, `{"sha":"f00d","merged":true}`
			case method == "GET" && u == repoURL:
				// The repository, as github.pull.merge's repo_id lookup reads it.
				return 200, repoBody
			}
			return 200, `{}`
		}
	}
	// The broker: verifies the grant, applies the ceiling and the route check (06 Verification order steps 6
	// and 8, restated: the real checks are the broker's own), answers like GitHub and signs a receipt.
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		g, err := grant.Verify(req.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
			Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: gpub}}})
		if err != nil {
			return core.ExecResult{}, err
		}
		h := req.Exec.GetHttp()
		refuse := func(code string) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_REFUSED, Refusal: code,
				Receipt: receipt(t, bpriv, g, "refused", code)}}, nil
		}
		if cl := o.ceiling; cl != nil {
			write := g.Cls.Kind == manifest.KindWrite || (h.GetMethod() != "GET" && h.GetMethod() != "HEAD")
			if !brokerlocal.OpsAllow(cl.Ops, g.Act.Op) || (cl.Access == brokerlocal.AccessRead && write) ||
				(len(cl.RootPrincipals) > 0 && !slices.Contains(cl.RootPrincipals, g.Chain.Root)) {
				return refuse(grant.RefusalCeilingDenied)
			}
		}
		mop, ok := opOf(m, g.Act.Op)
		u, _ := url.Parse(h.GetUrl())
		if !ok || !routeOf(mop, h.GetMethod(), u.Path) || (mop.Kind == manifest.KindRead && g.Cls.Kind != manifest.KindRead) {
			return refuse(grant.RefusalRouteMismatch)
		}
		status, body := answer(h.GetMethod(), h.GetUrl())
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http:    &brokerv1.HttpResponse{Status: uint32(status), BodySize: uint64(len(body))},
			Receipt: receipt(t, bpriv, g, "ok", "")}, Body: []byte(body)}, nil
	}
	cfg := opruntime.Config{Registry: reg, Connections: cs, Router: e.router, Signer: signer{"key_g", gpriv},
		Issuer: "https://gw.test", Brokers: brokerKeys{brk: bpub}, Cursors: keyOf(make([]byte, 32)), Approvals: e.uses,
		ReadRate: o.rate, Screen: o.screen,
		OnReceiptError: func(_ core.WorkspaceID, _ core.BrokerID, _ core.CallID, err error) {
			e.receipt = append(e.receipt, err)
		}}
	if cfg.Screen == nil && !o.noScreen {
		cfg.Screen = opruntime.ReadScreenFunc(func(_ context.Context, _ core.Principal, _ core.ConnectionID, _ string, _ int,
			out json.RawMessage) (json.RawMessage, error) {
			return out, nil
		})
	}
	if o.writeReads != nil {
		cfg.WriteReads = opruntime.WriteReadAuthorizerFunc(func(_ context.Context, _ core.Principal, _ core.ConnectionID,
			op string, _ int, _ json.RawMessage, _ map[string][]string) (bool, error) {
			return o.writeReads(op)
		})
	}
	if !o.noAudit {
		cfg.Audit = e.audit.append
		cfg.Authorize = opruntime.ReadAuthorizerFunc(func(_ context.Context, _ core.Principal, _ core.ConnectionID, op string,
			v int, in json.RawMessage) error {
			e.amu.Lock()
			e.authorized = append(e.authorized, op+"@"+strconv.Itoa(v)+" "+string(in))
			e.amu.Unlock()
			if o.authorize != nil {
				return o.authorize(op, v, in)
			}
			return nil
		})
	}
	var err error
	e.rt, err = opruntime.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.cat = catalog.New(reg, cs, nil)
	return e
}

func receipt(t *testing.T, bpriv ed25519.PrivateKey, g grant.Grant, out, ref string) []byte {
	t.Helper()
	now := uint64(time.Now().Unix())
	b, err := grant.SignReceipt(context.Background(), signer{g.Aud, bpriv}, grant.Receipt{V: 1, Brk: g.Aud,
		Gid: g.Gid, Call: g.Call, RH: g.Act.RH, St: 200, Out: out, Ref: ref, RespD: make([]byte, 32), T0: now, T1: now})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func opOf(m manifest.Manifest, ref string) (manifest.Op, bool) {
	for _, o := range m.Ops {
		if manifest.OpRef(o) == ref {
			return o, true
		}
	}
	return manifest.Op{}, false
}

func routeOf(op manifest.Op, method, path string) bool {
	for _, rt := range op.Routes {
		if rt.Method == method && manifest.MatchTemplate(rt.Path, strings.TrimPrefix(path, "/api/v4")) { // GitLab's fence
			return true
		}
	}
	return false
}

var reader = core.Principal{Workspace: "wsp_t", ID: "usr_a", Kind: "user", Access: "fam_root",
	Scopes: []string{core.ScopeOpsRead, core.ScopeOpsWrite}, Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}

func (e *readEnv) resolve(t *testing.T, p core.Principal) (core.OpDef, kit.AnyOp) {
	t.Helper()
	def, op, err := e.cat.Resolve(context.Background(), p, "gh", "github.pull.merge", 0)
	if err != nil {
		t.Fatal(err)
	}
	return def, op
}

// all runs Describe, Plan, Preview and an approved Run of github.pull.merge (or its stand-in) for p, under one call
// id, and returns each step's error.
func (e *readEnv) all(t *testing.T, p core.Principal) map[string]error {
	t.Helper()
	ctx := core.WithCall(context.Background(), "call_dx")
	def, op := e.resolve(t, p)
	errs := map[string]error{}
	d, _, err := e.rt.Describe(ctx, p, def, op, json.RawMessage(mergeIn))
	errs["describe"] = err
	_, errs["plan"] = e.rt.Plan(ctx, p, def, op, json.RawMessage(mergeIn))
	_, errs["preview"] = e.rt.Preview(ctx, p, def, op, json.RawMessage(mergeIn))
	if err != nil {
		d = core.Descriptor{Workspace: p.Workspace, Connection: def.Connection, Principal: p, Op: &def.Op}
	}
	_, errs["run"] = e.rt.Run(ctx, core.RunRequest{Call: "call_dx", Descriptor: d, Def: def, Op: op,
		Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"r"}}, Approval: "apr_x",
		Input: json.RawMessage(mergeIn), DH: [32]byte{1}})
	return errs
}

// sent decodes every grant the broker was asked to execute.
type sentReq struct {
	g      grant.Grant
	method string
	url    string
}

func (e *readEnv) sent(t *testing.T) []sentReq {
	t.Helper()
	var out []sentReq
	for _, r := range e.router.Requests {
		g, err := grant.Verify(r.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
			Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.gpub}}})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, sentReq{g: g, method: r.Exec.GetHttp().GetMethod(), url: r.Exec.GetHttp().GetUrl()})
	}
	return out
}

// A declared read never sends a write route, and a compromised connector can't use one to reach a route outside the
// read ops its op declares: every (read op, route) pair a connector could ask for, from every entry point, either
// is a route of the declared read op, sent as that read op with class read, or is refused before anything is
// signed. Run's own request (the merge) is the only write that ever leaves.
func TestDeclaredReadsNeverSendAWriteRoute(t *testing.T) {
	mf, _ := manifests.Get("github", 1)
	m, _ := manifest.Decode(mf.JSON)
	var opIDs []string
	type route struct{ method, path string }
	var routes []route
	for _, o := range m.Ops {
		if !slices.Contains(opIDs, o.ID) {
			opIDs = append(opIDs, o.ID)
		}
		for _, rt := range o.Routes {
			routes = append(routes, route{rt.Method, rt.Path})
		}
	}
	opIDs = append(opIDs, "", "github.pull.get@1", "GITHUB.PULL.GET", "slack.channel.list", "github.pull.get ")
	routes = append(routes, route{"GET", "/repos/{owner}/{name}/pulls/{number}/../merge"}, route{"DELETE", "/repos/{owner}/{name}/pulls/{number}"},
		route{"PUT", "/repos/{owner}/{name}/pulls/{number}"}, route{"GET", "/user/../repos/{owner}/{name}"}, route{"TRACE", "/"})
	pr := &probe{}
	registry := newReadRegistry(t, readOpts{probe: pr})
	for _, readOp := range opIDs {
		for _, rt := range routes {
			pr.readOp, pr.method, pr.path = readOp, rt.method, rt.path
			e := newReadEnv(t, readOpts{registry: registry}) // the runtime, its broker and its log are new for each pair
			errs := e.all(t, reader)
			// The merge declares two read ops: github.pull.get and github.repo.get, each through its one route.
			wantGrant, wantURL := "", ""
			switch {
			case readOp == "github.pull.get" && rt.method == "GET" && rt.path == "/repos/{owner}/{name}/pulls/{number}":
				wantGrant, wantURL = readGrant, pullURL
			case readOp == "github.repo.get" && rt.method == "GET" && rt.path == "/repos/{owner}/{name}":
				wantGrant, wantURL = repoGrant, repoURL
			}
			allowed := wantGrant != ""
			reads := 0
			for _, s := range e.sent(t) {
				switch {
				case s.g.Cls.Kind == manifest.KindRead:
					reads++
					if !allowed || s.g.Act.Op != wantGrant || s.method != "GET" || s.url != wantURL {
						t.Fatalf("%s %s %s: sent a read %s %s as %s", readOp, rt.method, rt.path, s.method, s.url, s.g.Act.Op)
					}
				case s.method != "PUT" || s.url != mergeURL || s.g.Act.Op != "github.pull.merge@1":
					t.Fatalf("%s %s %s: sent %s %s as %s (%s)", readOp, rt.method, rt.path, s.method, s.url, s.g.Act.Op, s.g.Cls.Kind)
				}
			}
			if allowed {
				// Describe, Plan and Run each read once; the run's merge follows. The preview's raw read is refused:
				// a preview reads content with kit.ReadOp.
				if reads != 3 || errs["describe"] != nil || kelso.CodeOf(errs["preview"]) != problem.UpstreamError ||
					errs["run"] != nil {
					t.Fatalf("declared read: %d reads, %v", reads, errs)
				}
				rawPreview := 0
				for _, en := range e.audit.all() {
					if r, _ := en.Fields["refusal"].(map[string]any); r != nil && r["reason"] == "raw_preview" {
						rawPreview++
					}
				}
				if rawPreview != 1 {
					t.Fatalf("declared read: %d raw preview refusals audited", rawPreview)
				}
				continue
			}
			if reads != 0 || kelso.CodeOf(errs["describe"]) != problem.TargetUnresolved ||
				kelso.CodeOf(errs["preview"]) != problem.UpstreamError || kelso.CodeOf(errs["plan"]) != problem.UpstreamError ||
				errs["run"] == nil {
				t.Fatalf("%q %s %s: %d reads, %v", readOp, rt.method, rt.path, reads, errs)
			}
			// Every refusal is audited, none names a request.
			for _, en := range e.audit.all() {
				if en.Event != opruntime.EventReadRefused {
					t.Fatalf("%q %s %s: audit %s", readOp, rt.method, rt.path, en.Event)
				}
			}
			if len(e.audit.all()) != 4 {
				t.Fatalf("%q %s %s: %d refusals audited, want 4", readOp, rt.method, rt.path, len(e.audit.all()))
			}
		}
	}
}

// A manifest that skipped lint and declares a write as a read still can't turn a declared read into a write.
func TestDeclaredReadOfAWriteIsRefused(t *testing.T) {
	for _, target := range []string{"github.issue.comment.create", "github.repo.delete", "github.pull.merge"} {
		pr := &probe{readOp: target, method: "POST", path: "/repos/{owner}/{name}/issues/{number}/comments"}
		if target == "github.repo.delete" {
			pr.method, pr.path = "DELETE", "/repos/{owner}/{name}"
		}
		e := newReadEnv(t, readOpts{probe: pr, alter: func(m *manifest.Manifest) {
			for i := range m.Ops {
				if m.Ops[i].ID == "github.pull.merge" {
					m.Ops[i].Reads = []string{target}
				}
			}
		}})
		errs := e.all(t, reader)
		for _, s := range e.sent(t) {
			if s.method != "PUT" || s.url != mergeURL {
				t.Fatalf("%s: sent %s %s", target, s.method, s.url)
			}
		}
		if kelso.CodeOf(errs["describe"]) != problem.TargetUnresolved {
			t.Fatalf("%s: %v", target, errs)
		}
	}
}

// The real github.pull.merge: Describe needs no read, Plan reads the pull request and plans the merge itself, the
// preview shows the read's state, and Run checks with a read before merging. Declared reads are not grants of the
// call's execution: the approval is used once, for the merge.
func TestPullMergeReadsAndPlansTheWrite(t *testing.T) {
	for _, wire := range []string{manifest.WireMulti, manifest.WireSingle} {
		t.Run(wire, func(t *testing.T) {
			e := newReadEnv(t, readOpts{alter: func(m *manifest.Manifest) {
				for i := range m.Ops {
					if m.Ops[i].ID == "github.pull.merge" {
						m.Ops[i].Wire = wire
					}
				}
			}})
			ctx := core.WithCall(context.Background(), "call_dx")
			def, op := e.resolve(t, reader)
			// Describe's only request is the repo_id lookup, a declared read of github.repo.get.
			d, _, err := e.rt.Describe(ctx, reader, def, op, json.RawMessage(mergeIn))
			if err != nil || len(e.router.Requests) != 1 || d.Targets["repo_id"] == nil || d.Targets["repo_id"][0] != "1296269" {
				t.Fatalf("describe: %v, %d sent, targets %v", err, len(e.router.Requests), d.Targets)
			}
			if s := e.sent(t); s[0].g.Act.Op != repoGrant || s[0].g.Cls.Kind != manifest.KindRead || s[0].url != repoURL {
				t.Fatalf("describe sent %s %s as %s", s[0].method, s[0].url, s[0].g.Act.Op)
			}
			plan, err := e.rt.Plan(ctx, reader, def, op, json.RawMessage(mergeIn))
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.Requests) != 1 || plan.Requests[0].Method != "PUT" {
				t.Fatalf("plan %+v", plan.Requests)
			}
			pv, err := e.rt.Preview(ctx, reader, def, op, json.RawMessage(mergeIn))
			if err != nil || !strings.Contains(pv.Text, `"Add retry"`) {
				t.Fatalf("preview %+v %v", pv, err)
			}
			res, err := e.rt.Run(ctx, core.RunRequest{Call: "call_dx", Descriptor: d, Def: def, Op: op,
				Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"r"}}, Approval: "apr_x",
				Input: json.RawMessage(mergeIn), DH: [32]byte{1}})
			if err != nil {
				t.Fatal(err)
			}
			sent := e.sent(t)
			var merges []sentReq
			for _, s := range sent[1:] { // after Describe's lookup
				if s.g.Cls.Kind == manifest.KindRead {
					if s.g.Act.Op != readGrant || s.method != "GET" || s.url != pullURL {
						t.Fatalf("read %s %s as %s", s.method, s.url, s.g.Act.Op)
					}
					continue
				}
				merges = append(merges, s)
			}
			if len(sent) != 5 || len(merges) != 1 {
				t.Fatalf("%d sent, %d merges; want the lookup, 3 reads (plan, preview, run) and the merge", len(sent), len(merges))
			}
			// rh is the merge exactly as Run sent it (the broker recomputes it over what it sends).
			if !grant.EqualHash(merges[0].g.Act.RH, plan.RH) {
				t.Fatal("the planned rh is not the merge's")
			}
			if len(res.Grants) != 1 || hex.EncodeToString(res.Grants[0]) != hex.EncodeToString(merges[0].g.Gid) || e.uses.used() != 1 {
				t.Fatalf("run grants %d, approval used %d times: only the merge counts", len(res.Grants), e.uses.used())
			}
			if len(e.receipt) != 0 {
				t.Fatalf("receipts: %v", e.receipt)
			}
		})
	}
}

// Plan of an op that only read and has nothing to write: an empty plan for wire:multi (the run will do nothing), a
// conflict for wire:single, whose approval must bind a write.
func TestPlanAfterReadsOnly(t *testing.T) {
	merged := strings.Replace(pullBody, `"state":"open"`, `"state":"closed"`, 1)
	merged = strings.Replace(merged, `"merged":false`, `"merged":true`, 1)
	for _, wire := range []string{manifest.WireMulti, manifest.WireSingle} {
		e := newReadEnv(t, readOpts{answerFn: func(string, string) (int, string) { return 200, merged },
			alter: func(m *manifest.Manifest) {
				for i := range m.Ops {
					if m.Ops[i].ID == "github.pull.merge" {
						m.Ops[i].Wire = wire
					}
				}
			}})
		def, op := e.resolve(t, reader)
		plan, err := e.rt.Plan(context.Background(), reader, def, op, json.RawMessage(mergeIn))
		switch {
		case wire == manifest.WireMulti && (err != nil || plan.RH != nil || len(plan.Requests) != 0 || !plan.NothingToSend):
			t.Fatalf("multi: %+v %v", plan, err)
		case wire == manifest.WireSingle && kelso.CodeOf(err) != problem.Conflict:
			t.Fatalf("single: %v", err)
		}
	}
}

// Declared reads run under the caller's scopes, token constraints and connection: without ops:read, or with
// constraints that exclude the read op, nothing is sent; the grant carries the caller's chain and connection, so
// the broker applies the connection's ceiling (ops, a read-only access mode, a personal connection's root).
func TestDeclaredReadsRespectScopesCeilingAndConnection(t *testing.T) {
	noRead := reader
	noRead.Scopes = []string{core.ScopeOpsWrite}
	narrowed := reader
	narrowed.Constraints = core.Constraints{Ops: []string{"github.pull.merge"}}
	withGet := reader
	withGet.Constraints = core.Constraints{Ops: []string{"github.pull.*"}}
	cases := []struct {
		name    string
		p       core.Principal
		ceiling *brokerlocal.Ceiling
		conn    func(*catalog.Connection)
		reads   bool   // the lookup reaches the broker
		ok      bool   // and is answered
		refused string // else the refusal's detail names the read op and this layer
	}{
		{"scopes", reader, nil, nil, true, true, ""},
		{"no ops:read", noRead, nil, nil, false, false, "the token's scopes (ops:read)"},
		{"constraints exclude the read op", narrowed, nil, nil, false, false, "the token's constraints"},
		{"constraints include it", withGet, nil, nil, true, true, ""},
		{"ceiling without the read op", reader, &brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"github.pull.merge"}}, nil, true, false, "the broker ("},
		{"read-only ceiling", reader, &brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"*"}}, nil, true, true, ""},
		{"personal connection, owner", reader, &brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"*"}, RootPrincipals: []string{"usr_a"}},
			func(c *catalog.Connection) { c.Ref.Scope, c.Ref.Owner = "personal", "usr_a" }, true, true, ""},
		{"personal binding of another root", reader, &brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"*"}, RootPrincipals: []string{"usr_b"}},
			nil, true, false, "the broker ("},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pr := &probe{readOp: "github.pull.get", method: "GET", path: "/repos/{owner}/{name}/pulls/{number}", where: "describe"}
			e := newReadEnv(t, readOpts{probe: pr, ceiling: tc.ceiling, conn: tc.conn})
			def, op := e.resolve(t, tc.p)
			_, _, err := e.rt.Describe(core.WithCall(context.Background(), "call_dx"), tc.p, def, op, json.RawMessage(mergeIn))
			sent := e.sent(t)
			if (len(sent) == 1) != tc.reads {
				t.Fatalf("%d sent, want a read: %v", len(sent), tc.reads)
			}
			for _, s := range sent {
				if s.g.Chain.Root != "usr_a" || s.g.Con != "con_gh" || s.g.Act.Op != readGrant || s.g.Call != "call_dx" {
					t.Fatalf("grant %+v", s.g)
				}
			}
			if tc.ok != (err == nil) || (!tc.ok && kelso.CodeOf(err) != problem.TargetUnresolved) {
				t.Fatalf("describe: %v", err)
			}
			if want := "the lookup github.pull.get@1 was refused by " + tc.refused; !tc.ok && !strings.Contains(err.Error(), want) {
				t.Fatalf("describe: %v, want the detail to say %q", err, want)
			}
			if len(e.audit.all()) != 1 {
				t.Fatalf("%d audit entries, want 1", len(e.audit.all()))
			}
		})
	}
	// A personal connection of another user is invisible: nothing to describe, nothing read.
	e := newReadEnv(t, readOpts{conn: func(c *catalog.Connection) { c.Ref.Scope, c.Ref.Owner = "personal", "usr_b" }})
	if _, _, err := e.cat.Resolve(context.Background(), reader, "gh", "github.pull.merge", 0); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("resolve: %v", err)
	}
}

// Every declared read is audited under the call id: a sent read as "call.read" with the grant and receipt
// reconciliation matches, a refused one as "call.read_refused". A read whose entry can't be written fails closed.
func TestDeclaredReadsAreAudited(t *testing.T) {
	pr := &probe{readOp: "github.pull.get", method: "GET", path: "/repos/{owner}/{name}/pulls/{number}", where: "describe"}
	e := newReadEnv(t, readOpts{probe: pr})
	def, op := e.resolve(t, reader)
	p := reader
	p.Session, p.ClientID = "ses_1", "kelso-cli"
	if _, _, err := e.rt.Describe(core.WithCall(context.Background(), "call_dx"), p, def, op, json.RawMessage(mergeIn)); err != nil {
		t.Fatal(err)
	}
	en := e.audit.all()
	if len(en) != 1 {
		t.Fatalf("%d entries", len(en))
	}
	f := en[0].Fields
	s := e.sent(t)[0]
	read, _ := f["read"].(map[string]any)
	result, _ := f["result"].(map[string]any)
	if en[0].Kind != core.AuditCall || en[0].Event != opruntime.EventRead || en[0].Workspace != "wsp_t" ||
		f["call"] != "call_dx" || f["op"] != readGrant || f["connection"] != "con_gh" || f["broker"] != string(e.router.Broker) ||
		f["grant"] != hex.EncodeToString(s.g.Gid) || f["receipt"] == nil || f["session"] != "ses_1" || f["client_id"] != "kelso-cli" ||
		read["for"] != "github.pull.merge@1" || read["purpose"] != opruntime.PurposeLookup ||
		result["status"] != "ok" || result["http"] != 200 {
		t.Fatalf("entry %+v", en[0])
	}
	// The entry carries no request or response content.
	b, _ := json.Marshal(en[0])
	for _, s := range []string{"Add retry", "acme/acme", "pulls"} {
		if strings.Contains(string(b), s) {
			t.Fatalf("entry carries %q: %s", s, b)
		}
	}

	// Without a call id (policy explain), the read gets one of its own, and is still audited.
	e = newReadEnv(t, readOpts{probe: pr})
	if _, _, err := e.rt.Describe(context.Background(), reader, def, op, json.RawMessage(mergeIn)); err != nil {
		t.Fatal(err)
	}
	if en := e.audit.all(); len(en) != 1 || !strings.HasPrefix(en[0].Fields["call"].(string), "call_") ||
		en[0].Fields["call"] != e.sent(t)[0].g.Call {
		t.Fatalf("entries %+v", en)
	}

	// The audit log refuses: the read is not used, the lookup fails closed.
	e = newReadEnv(t, readOpts{probe: pr})
	e.audit.err = errors.New("disk full " + canary.New("audit"))
	_, _, err := e.rt.Describe(context.Background(), reader, def, op, json.RawMessage(mergeIn))
	if kelso.CodeOf(err) != problem.TargetUnresolved {
		t.Fatalf("describe: %v", err)
	}
	leaked(t, "lookup error", err)

	// No audit log configured: declared reads are off, nothing is sent.
	e = newReadEnv(t, readOpts{probe: pr, noAudit: true})
	if _, _, err := e.rt.Describe(context.Background(), reader, def, op, json.RawMessage(mergeIn)); kelso.CodeOf(err) != problem.TargetUnresolved ||
		len(e.router.Requests) != 0 {
		t.Fatalf("describe without audit: %v, %d sent", err, len(e.router.Requests))
	}
}

// What the broker carried out has its entry also when the caller went away while it worked, and so has a read refused
// before it was sent; the receipt of such a read isn't reported as one that doesn't verify.
func TestReadsAreAuditedWhenTheCallerIsGone(t *testing.T) {
	pr := &probe{readOp: "github.pull.get", method: "GET", path: "/repos/{owner}/{name}/pulls/{number}", where: "describe"}
	t.Run("answered", func(t *testing.T) {
		ctx, leave := context.WithCancel(context.Background())
		defer leave()
		e := newReadEnv(t, readOpts{probe: pr})
		def, op := e.resolve(t, reader)
		broker := e.router.Func
		e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			defer leave()
			return broker(req)
		}
		_, _, _ = e.rt.Describe(ctx, reader, def, op, json.RawMessage(mergeIn))
		en := e.audit.all()
		if ctx.Err() == nil || len(en) != 1 {
			t.Fatalf("%d entries", len(en))
		}
		if r, _ := en[0].Fields["result"].(map[string]any); en[0].Event != opruntime.EventRead || r["status"] != "ok" ||
			en[0].Fields["receipt"] == nil {
			t.Fatalf("entry %+v", en[0])
		}
	})
	t.Run("refused", func(t *testing.T) {
		ctx, leave := context.WithCancel(context.Background())
		e := newReadEnv(t, readOpts{probe: pr})
		def, op := e.resolve(t, reader)
		noRead := reader
		noRead.Scopes = []string{core.ScopeOpsWrite}
		leave()
		_, _, _ = e.rt.Describe(ctx, noRead, def, op, json.RawMessage(mergeIn))
		if en := e.audit.all(); len(en) != 1 || en[0].Event != opruntime.EventReadRefused || len(e.router.Requests) != 0 {
			t.Fatalf("entries %+v, %d sent", en, len(e.router.Requests))
		}
	})
}

// A failed declared read fails closed with a fixed error, whatever the service or the broker answered, and the
// service's text never reaches the caller. Only a plan's not found answer keeps its class (previewFailed); the
// preview's raw read is refused before it is sent.
func TestFailedReadsFailClosed(t *testing.T) {
	secret := canary.GitHubPAT("dx")
	answers := map[string]func(string, string) (int, string){
		"not found":    func(string, string) (int, string) { return 404, `{"message":"` + secret + `"}` },
		"server error": func(string, string) (int, string) { return 502, `{"message":"` + secret + `"}` },
		"rate limited": func(string, string) (int, string) { return 429, `{"message":"` + secret + `"}` },
		"not json":     func(string, string) (int, string) { return 200, "<html>" + secret },
	}
	for name, a := range answers {
		t.Run(name, func(t *testing.T) {
			pr := &probe{readOp: "github.pull.get", method: "GET", path: "/repos/{owner}/{name}/pulls/{number}"}
			e := newReadEnv(t, readOpts{probe: pr, answerFn: a})
			errs := e.all(t, reader)
			plan := problem.UpstreamError
			if name == "not found" {
				plan = problem.NotFound
			}
			if kelso.CodeOf(errs["describe"]) != problem.TargetUnresolved || kelso.CodeOf(errs["preview"]) != problem.UpstreamError ||
				kelso.CodeOf(errs["plan"]) != plan {
				t.Fatalf("%v", errs)
			}
			for step, err := range errs {
				leaked(t, step, err)
			}
		})
	}
	// The broker refuses (the ceiling, a fence): the same.
	pr := &probe{readOp: "github.pull.get", method: "GET", path: "/repos/{owner}/{name}/pulls/{number}"}
	e := newReadEnv(t, readOpts{probe: pr, ceiling: &brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"github.issue.*"}}})
	errs := e.all(t, reader)
	if kelso.CodeOf(errs["describe"]) != problem.TargetUnresolved || kelso.CodeOf(errs["preview"]) != problem.UpstreamError {
		t.Fatalf("%v", errs)
	}
	var refused int
	for _, en := range e.audit.all() {
		if r, _ := en.Fields["refusal"].(map[string]any); r != nil && r["broker"] == grant.RefusalCeilingDenied {
			refused++
		}
	}
	if refused != 3 { // describe, plan, run; the preview's raw read never reaches the broker
		t.Fatalf("%d audited broker refusals, want 3", refused)
	}
}

// Declared reads are rate limited per workspace, connection and principal, and bounded per op run. A flood of rate
// refusals is audited once a second per bucket.
func TestDeclaredReadLimits(t *testing.T) {
	pr := &probe{readOp: "github.pull.get", method: "GET", path: "/repos/{owner}/{name}/pulls/{number}", where: "run", times: 3}
	e := newReadEnv(t, readOpts{probe: pr, rate: opruntime.ReadRate{PerSecond: 0.001, Burst: 2}})
	errs := e.all(t, reader)
	if kelso.CodeOf(errs["run"]) != problem.RateLimited || len(e.router.Requests) != 2 {
		t.Fatalf("%v, %d sent", errs["run"], len(e.router.Requests))
	}
	var ke *kelso.Error
	if !errors.As(errs["run"], &ke) || ke.RetryAfter < time.Second {
		t.Fatalf("retry after %v", ke)
	}
	// Plan's third read and Run's first were refused within the second: one entry.
	rateEntries := func() int {
		n := 0
		for _, en := range e.audit.all() {
			if r, _ := en.Fields["refusal"].(map[string]any); r != nil && r["reason"] == "rate" {
				n++
			}
		}
		return n
	}
	if n := rateEntries(); n != 1 {
		t.Fatalf("%d rate refusals audited, want 1", n)
	}
	// An agent under the same root (a child session, another token) shares the root's bucket: nothing left.
	child := reader
	child.ID, child.Chain = "agt_c", core.Chain{IDs: []core.PrincipalID{"usr_a", "agt_c"}}
	before0 := len(e.router.Requests)
	if errs := e.all(t, child); kelso.CodeOf(errs["run"]) != problem.RateLimited || len(e.router.Requests) != before0 {
		t.Fatalf("same root: %v, %d sent", errs, len(e.router.Requests)-before0)
	}
	// Another person on the same connection has their own bucket: the first one's reads don't spend it.
	other := reader
	other.ID, other.Chain = "usr_b", core.Chain{IDs: []core.PrincipalID{"usr_b"}}
	before := len(e.router.Requests)
	if errs := e.all(t, other); kelso.CodeOf(errs["plan"]) != problem.UpstreamError || len(e.router.Requests) != before+2 {
		t.Fatalf("another principal: %v, %d sent", errs, len(e.router.Requests)-before)
	}

	pr = &probe{readOp: "github.pull.get", method: "GET", path: "/repos/{owner}/{name}/pulls/{number}", where: "run",
		times: opruntime.MaxReadsPerRun + 1}
	e = newReadEnv(t, readOpts{probe: pr, rate: opruntime.ReadRate{PerSecond: 1000, Burst: 1000}})
	errs = e.all(t, reader)
	// Plan runs the op's Run code too: each stops after MaxReadsPerRun.
	if kelso.CodeOf(errs["run"]) != problem.LimitExceeded || kelso.CodeOf(errs["plan"]) != problem.UpstreamError ||
		len(e.router.Requests) != 2*opruntime.MaxReadsPerRun {
		t.Fatalf("%v, %d sent", errs["run"], len(e.router.Requests))
	}
	// kit.ReadsLeft tells op code the reads it has left, so it can stop before the limit: Plan's and Run's each
	// count down from MaxReadsPerRun to 0.
	var want []int
	for range 2 {
		for n := opruntime.MaxReadsPerRun; n >= 0; n-- {
			want = append(want, n)
		}
	}
	if !slices.Equal(pr.left, want) {
		t.Fatalf("reads left %v, want %v", pr.left, want)
	}
}

// A GitHub write's repo_id lookup is a declared read like any other: it spends a token of the requester's root bucket
// (workspace, connection, chain root), so it is rate limited with the call's other reads and can't spend another
// person's.
func TestRepoLookupSpendsTheReadBudget(t *testing.T) {
	e := newReadEnv(t, readOpts{rate: opruntime.ReadRate{PerSecond: 0.001, Burst: 1}})
	def, op := e.resolve(t, reader)
	ctx := core.WithCall(context.Background(), "call_dx")
	if _, _, err := e.rt.Describe(ctx, reader, def, op, json.RawMessage(mergeIn)); err != nil || len(e.router.Requests) != 1 {
		t.Fatalf("describe: %v, %d sent", err, len(e.router.Requests))
	}
	// The lookup took the bucket's only token: the plan's read of the pull request is refused.
	if _, err := e.rt.Plan(ctx, reader, def, op, json.RawMessage(mergeIn)); kelso.CodeOf(err) != problem.UpstreamError ||
		len(e.router.Requests) != 1 {
		t.Fatalf("plan: %v, %d sent", err, len(e.router.Requests))
	}
	// So is the lookup of another call under the same root, which refuses that call.
	child := reader
	child.ID, child.Chain = "agt_c", core.Chain{IDs: []core.PrincipalID{"usr_a", "agt_c"}}
	// It is rate_limited with a retry delay, not target_unresolved, so a client backs off.
	var ke *kelso.Error
	if _, _, err := e.rt.Describe(ctx, child, def, op, json.RawMessage(mergeIn)); !errors.As(err, &ke) || ke.Code != problem.RateLimited ||
		ke.RetryAfter <= 0 || len(e.router.Requests) != 1 {
		t.Fatalf("same root: %v, %d sent", err, len(e.router.Requests))
	}
	// Another person has their own bucket.
	other := reader
	other.ID, other.Chain = "usr_b", core.Chain{IDs: []core.PrincipalID{"usr_b"}}
	if _, _, err := e.rt.Describe(ctx, other, def, op, json.RawMessage(mergeIn)); err != nil || len(e.router.Requests) != 2 {
		t.Fatalf("another principal: %v, %d sent", err, len(e.router.Requests))
	}
	rate := 0
	for _, en := range e.audit.all() {
		if r, _ := en.Fields["refusal"].(map[string]any); r != nil && r["reason"] == "rate" {
			rate++
		}
	}
	if rate == 0 {
		t.Fatal("no rate refusal audited")
	}
}

// A lookup the service answers non-2xx names the service and its status, nothing of the answer.
func TestRepoLookupRefusalNamesTheService(t *testing.T) {
	secret := canary.New("body")
	e := newReadEnv(t, readOpts{answerFn: func(string, string) (int, string) { return 404, `{"message":"` + secret + `"}` }})
	def, op := e.resolve(t, reader)
	_, _, err := e.rt.Describe(core.WithCall(context.Background(), "call_dx"), reader, def, op, json.RawMessage(mergeIn))
	if kelso.CodeOf(err) != problem.TargetUnresolved ||
		!strings.HasSuffix(err.Error(), "the lookup github.repo.get@1 was refused by the service (HTTP 404)") {
		t.Fatalf("describe: %v", err)
	}
	leaked(t, "describe", err)
}

// Concurrent calls share the limiter safely (-race).
func TestDeclaredReadsConcurrent(t *testing.T) {
	pr := &probe{readOp: "github.pull.get", method: "GET", path: "/repos/{owner}/{name}/pulls/{number}", where: "describe"}
	e := newReadEnv(t, readOpts{probe: pr, rate: opruntime.ReadRate{PerSecond: 1000, Burst: 1000}})
	def, op := e.resolve(t, reader)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			_, _, _ = e.rt.Describe(context.Background(), reader, def, op, json.RawMessage(mergeIn))
		})
	}
	wg.Wait()
	if len(e.audit.all()) != 16 {
		t.Fatalf("%d entries", len(e.audit.all()))
	}
}

// opReadProbe stands in for github.pull.merge and reads the pull request with kit.ReadOp (the read op's own code and
// projection) in its preview and its run.
func opReadProbe(readOp string, ref bool, after error) kit.AnyOp {
	if readOp == "" {
		readOp = "github.pull.get"
	}
	get := func(ctx kit.Ctx, in github.PullMergeIn) (github.Pull, error) {
		var p github.Pull
		err := kit.ReadOp(ctx, readOp, map[string]any{"owner": in.Owner, "name": in.Name, "number": in.Number}, &p)
		if err != nil && ref {
			return p, kit.FieldError("number", "no pull request 3")
		}
		if err == nil && after != nil {
			return p, after
		}
		return p, err
	}
	return kit.Op[github.PullMergeIn, github.Merged]{
		ID: "github.pull.merge", Version: 1, Title: "Merge a pull request",
		Summary: "Merge pull request {owner}/{name}#{number} into {base} at {sha}",
		Preview: func(ctx kit.Ctx, in github.PullMergeIn) (kit.Preview, error) {
			p, err := get(ctx, in)
			return kit.Preview{Text: "title: " + p.Title}, err
		},
		Run: func(ctx kit.Ctx, in github.PullMergeIn) (github.Merged, error) {
			if _, err := get(ctx, in); err != nil {
				return github.Merged{}, err
			}
			req := ctx.Request("PUT", "/repos/{owner}/{name}/pulls/{number}/merge", kit.Path(in.Owner, in.Name, in.Number),
				kit.Header("Accept", "application/vnd.github+json"), kit.Header("X-GitHub-Api-Version", github.APIVersion),
				kit.JSON(map[string]any{"sha": in.SHA, "merge_method": "merge"}))
			return github.Merged{Merged: true, Changed: true}, ctx.Do(req, nil)
		},
	}
}

// screenCalls is a ReadScreen that withholds the title and records what it screened.
type screenCalls struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (s *screenCalls) ScreenRead(_ context.Context, p core.Principal, con core.ConnectionID, op string, v int, out json.RawMessage) (json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, string(p.ID)+" "+string(con)+" "+op+"@"+strconv.Itoa(v))
	if s.err != nil {
		return nil, s.err
	}
	return json.RawMessage(strings.ReplaceAll(string(out), "Add retry", "[withheld]")), nil
}

// kit.ReadOp runs the declared read op's own code: its requests are declared reads of that op, and in a preview its
// projected output is screened as that op's output before op code sees it. Plan and Run read unscreened (the plan is
// what Run sends). Without a screener a preview's op read fails closed; an undeclared one is refused.
func TestReadOp(t *testing.T) {
	sc := &screenCalls{}
	e := newReadEnv(t, readOpts{opRead: true, screen: sc})
	ctx := core.WithCall(context.Background(), "call_dx")
	def, op := e.resolve(t, reader)
	pv, err := e.rt.Preview(ctx, reader, def, op, json.RawMessage(mergeIn))
	if err != nil || pv.Text != "title: [withheld]" {
		t.Fatalf("preview %+v %v", pv, err)
	}
	if len(sc.calls) != 1 || sc.calls[0] != "usr_a con_gh github.pull.get@1" {
		t.Fatalf("screened %v", sc.calls)
	}
	plan, err := e.rt.Plan(ctx, reader, def, op, json.RawMessage(mergeIn))
	if err != nil || len(plan.Requests) != 1 || plan.Requests[0].Method != "PUT" || len(sc.calls) != 1 {
		t.Fatalf("plan %+v %v, screened %v", plan.Requests, err, sc.calls)
	}
	for _, s := range e.sent(t) {
		if s.g.Act.Op != readGrant || s.method != "GET" || s.url != pullURL || s.g.Cls.Kind != manifest.KindRead {
			t.Fatalf("sent %s %s as %s", s.method, s.url, s.g.Act.Op)
		}
	}
	purposes := []string{}
	for _, en := range e.audit.all() {
		purposes = append(purposes, en.Fields["read"].(map[string]any)["purpose"].(string))
	}
	if strings.Join(purposes, ",") != "preview,plan" {
		t.Fatalf("audited %v", purposes)
	}

	// No screener: the preview's op read fails closed before sending; the plan still reads.
	e = newReadEnv(t, readOpts{opRead: true, noScreen: true})
	def, op = e.resolve(t, reader)
	if _, err := e.rt.Preview(ctx, reader, def, op, json.RawMessage(mergeIn)); kelso.CodeOf(err) != problem.UpstreamError ||
		len(e.router.Requests) != 0 {
		t.Fatalf("preview without a screener: %v, %d sent", err, len(e.router.Requests))
	}
	// The screener fails: the preview fails closed with the fixed error.
	e = newReadEnv(t, readOpts{opRead: true, screen: &screenCalls{err: errors.New("rules " + canary.New("screen"))}})
	def, op = e.resolve(t, reader)
	_, err = e.rt.Preview(ctx, reader, def, op, json.RawMessage(mergeIn))
	if kelso.CodeOf(err) != problem.UpstreamError {
		t.Fatalf("screen error: %v", err)
	}
	leaked(t, "screen error", err)
	// An undeclared read op: refused, nothing sent.
	e = newReadEnv(t, readOpts{opRead: true, opReadOf: "github.repo.get", screen: sc})
	def, op = e.resolve(t, reader)
	if _, err := e.rt.Preview(ctx, reader, def, op, json.RawMessage(mergeIn)); kelso.CodeOf(err) != problem.UpstreamError ||
		len(e.router.Requests) != 0 {
		t.Fatalf("undeclared op read: %v, %d sent", err, len(e.router.Requests))
	}
}

// Every declared read is decided by policy as a call of the read op by the caller (Config.Authorize): kit.Read on
// the input made of its path parameters (typed by the read op's schema), kit.ReadOp on its input. A read policy
// wouldn't allow outright (deny, ask, the taint gate, the masking guard) is refused before anything is sent,
// audited with the policy's code and rule, and op code gets a fixed policy_denied that names no rule.
func TestDeclaredReadsArePolicyDecided(t *testing.T) {
	e := newReadEnv(t, readOpts{})
	errs := e.all(t, reader)
	if errs["describe"] != nil || errs["plan"] != nil || errs["preview"] != nil || errs["run"] != nil {
		t.Fatalf("allowed: %v", errs)
	}
	raw := `github.pull.get@1 {"name":"api","number":3,"owner":"acme"}`
	lookup := `github.repo.get@1 {"name":"api","owner":"acme"}` // Describe's repo_id lookup, on its path input
	got := e.authorizedReads()
	if len(got) != 4 || got[0] != lookup || got[1] != raw || got[3] != raw ||
		!strings.HasPrefix(got[2], `github.pull.get@1 {"owner":"acme","name":"api","number":3`) {
		t.Fatalf("authorized %q, want the lookup, plan (raw), preview (op read) and run (raw)", got)
	}

	for _, code := range []problem.Code{problem.PolicyDenied, problem.TaintDenied, problem.MaskingRequired, problem.NotFound} {
		e := newReadEnv(t, readOpts{authorize: func(string, int, json.RawMessage) error {
			return &kelso.Error{Code: code, Rule: "rule-" + canary.New("rule")}
		}})
		errs := e.all(t, reader)
		if kelso.CodeOf(errs["plan"]) != problem.UpstreamError || kelso.CodeOf(errs["preview"]) != problem.UpstreamError ||
			kelso.CodeOf(errs["run"]) != problem.PolicyDenied || len(e.router.Requests) != 0 {
			t.Fatalf("%s: %v, %d sent", code, errs, len(e.router.Requests))
		}
		for step, err := range errs {
			leaked(t, step, err)
		}
		// Describe's repo_id lookup is refused the same way and refuses the call: four refusals. It names the lookup
		// and the layer, policy, but neither the rule nor the authorizer's code (leaked above).
		if kelso.CodeOf(errs["describe"]) != problem.TargetUnresolved ||
			!strings.HasSuffix(errs["describe"].Error(), "the lookup github.repo.get@1 was refused by policy") {
			t.Fatalf("%s: describe %v", code, errs["describe"])
		}
		entries := e.audit.all()
		if len(entries) != 4 {
			t.Fatalf("%s: %d entries", code, len(entries))
		}
		for _, en := range entries {
			r, _ := en.Fields["refusal"].(map[string]any)
			if en.Event != opruntime.EventReadRefused || r["reason"] != "policy" || r["code"] != string(code) ||
				!strings.HasPrefix(r["rule"].(string), "rule-") {
				t.Fatalf("%s: audit %s %v", code, en.Event, r)
			}
		}
	}
}

// A raw kit.Read is decided on the input made of its path parameters, so what it sends must be exactly the read op's
// own request for that input: a query, an extra header or a value the input can't carry is refused before policy is
// asked and before anything is sent, and the refusal is audited as unbound.
func TestRawReadBoundToTheReadOpsRequest(t *testing.T) {
	path := "/repos/{owner}/{name}/pulls/{number}"
	cases := map[string][]kit.RequestOption{
		"query":         {kit.Query("q", "repo:acme/secret")},
		"paging query":  {kit.Query("per_page", 100)},
		"no headers":    nil, // set below: the probe's request without the read op's headers
		"another value": nil,
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			pr := &probe{readOp: "github.pull.get", method: "GET", path: path, where: "describe", extra: extra}
			e := newReadEnv(t, readOpts{probe: pr})
			switch name {
			case "no headers":
				e = newReadEnv(t, readOpts{probe: &probe{readOp: "github.pull.get", method: "GET", path: path,
					where: "describe", extra: []kit.RequestOption{kit.Header("Accept", "text/plain")}}})
			case "another value":
				e = newReadEnv(t, readOpts{probe: &probe{readOp: "github.pull.get", method: "GET",
					path: "/repos/{owner}/{name}/pulls/03", where: "describe"}})
			}
			errs := e.all(t, reader)
			if kelso.CodeOf(errs["describe"]) != problem.TargetUnresolved || readsSent(t, e) != 0 ||
				len(e.authorizedReads()) != 0 {
				t.Fatalf("%v, %d reads sent, authorized %v", errs["describe"], readsSent(t, e), e.authorizedReads())
			}
			entries := e.audit.all()
			if len(entries) != 1 || entries[0].Fields["refusal"].(map[string]any)["reason"] == nil {
				t.Fatalf("audit %v", entries)
			}
			if r := entries[0].Fields["refusal"].(map[string]any)["reason"]; r != "unbound" && r != "route" {
				t.Fatalf("refusal reason %v", r)
			}
		})
	}
	// The read op's own request for the input passes.
	e := newReadEnv(t, readOpts{probe: &probe{readOp: "github.pull.get", method: "GET", path: path, where: "describe"}})
	if errs := e.all(t, reader); errs["describe"] != nil || readsSent(t, e) != 1 || len(e.authorizedReads()) != 1 {
		t.Fatalf("bound read: %v, %d reads sent", errs["describe"], readsSent(t, e))
	}
}

// readsSent counts the declared reads that reached the broker (Run's merge is the op's own request).
func readsSent(t *testing.T, e *readEnv) int {
	n := 0
	for _, s := range e.sent(t) {
		if s.g.Cls.Kind == manifest.KindRead {
			n++
		}
	}
	return n
}

// A write whose plan sent nothing runs without an approval (RunRequest.NoWrite): its declared reads go out, and a
// request of its own (the item changed since the plan) is refused with conflict before anything is signed.
func TestNoWriteRunSendsNoWrite(t *testing.T) {
	merged := strings.Replace(pullBody, `"state":"open"`, `"state":"closed"`, 1)
	merged = strings.Replace(merged, `"merged":false`, `"merged":true`, 1)
	for _, c := range []struct {
		name, answer string
		want         problem.Code
	}{{"nothing to write", merged, ""}, {"changed since the plan", pullBody, problem.Conflict}} {
		e := newReadEnv(t, readOpts{answerFn: func(string, string) (int, string) { return 200, c.answer }})
		def, op := e.resolve(t, reader)
		ctx := core.WithCall(context.Background(), "call_nw")
		d := core.Descriptor{Workspace: reader.Workspace, Connection: def.Connection, Principal: reader, Op: &def.Op}
		before := len(e.router.Requests)
		_, err := e.rt.Run(ctx, core.RunRequest{Call: "call_nw", Descriptor: d, Def: def, Op: op,
			Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"r"}}, NoWrite: true,
			Input: json.RawMessage(mergeIn), DH: [32]byte{1}})
		if kelso.CodeOf(err) != c.want && (c.want != "" || err != nil) {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, r := range e.sent(t)[before:] {
			if r.g.Cls.Kind != "read" {
				t.Fatalf("%s: sent %s %s (%s)", c.name, r.method, r.url, r.g.Cls.Kind)
			}
		}
	}
}

// A Preview or Plan whose read the service answered not found (404), and whose op code refused its input for it
// (kit.UnknownRef: an id a field names doesn't exist), fails with that invalid_input naming the field, not as a
// failed preview; any other failed read still fails the preview, whatever the op code returns.
func TestPreviewUnknownRefIsInvalidInput(t *testing.T) {
	for _, c := range []struct {
		status int
		want   problem.Code
	}{{404, problem.InvalidInput}, {500, problem.UpstreamError}, {403, problem.UpstreamError}} {
		e := newReadEnv(t, readOpts{opRead: true, opReadRef: true, screen: &screenCalls{},
			answerFn: func(string, string) (int, string) { return c.status, `{"message":"x"}` }})
		def, op := e.resolve(t, reader)
		_, perr := e.rt.Preview(context.Background(), reader, def, op, json.RawMessage(mergeIn))
		_, plerr := e.rt.Plan(context.Background(), reader, def, op, json.RawMessage(mergeIn))
		for step, err := range map[string]error{"preview": perr, "plan": plerr} {
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != c.want {
				t.Fatalf("%d %s: %v", c.status, step, err)
			}
			if c.want == problem.InvalidInput && ke.Detail != "input.fields.number: no pull request 3" {
				t.Fatalf("%d %s: %q", c.status, step, ke.Detail)
			}
		}
	}
}

// Opening an issue in a project or team the service doesn't have (or doesn't show) is not_found, as reading it is,
// whether the service says so with a 404 (GitLab) or in a 200 (Linear); any other failed read still fails the
// preview, and nothing but reads is sent.
func TestIssueCreateInAnUnknownTargetIsNotFound(t *testing.T) {
	gl, ln := gitlab.Connector(), linear.Connector()
	project := `{"project":43,"title":"x"}`
	team := `{"team":"NOPE","title":"x"}`
	for _, c := range []struct {
		name      string
		connector kit.Connector
		op, in    string
		status    int
		body      string
		want      problem.Code
	}{
		{"gitlab 404", gl, "gitlab.issue.create", project, 404, `{"message":"404 Project Not Found"}`, problem.NotFound},
		{"gitlab 403", gl, "gitlab.issue.create", project, 403, `{"message":"403 Forbidden"}`, problem.UpstreamError},
		{"gitlab 500", gl, "gitlab.issue.create", project, 500, `{}`, problem.UpstreamError},
		{"linear no such team", ln, "linear.issue.create", team, 200, `{"data":{"teams":{"nodes":[]}}}`, problem.NotFound},
		{"linear entity not found", ln, "linear.issue.create", team, 200,
			`{"errors":[{"message":"Entity not found: Team","extensions":{"code":"INVALID_INPUT"}}]}`, problem.NotFound},
		{"linear 500", ln, "linear.issue.create", team, 500, `{}`, problem.UpstreamError},
	} {
		e := newReadEnv(t, readOpts{connector: &c.connector, answerFn: func(string, string) (int, string) { return c.status, c.body },
			conn: func(con *catalog.Connection) {
				if c.connector.ID == "gitlab" {
					con.Config = map[string]string{"host": "gitlab.com"}
				}
			}})
		def, op, err := e.cat.Resolve(context.Background(), reader, "gh", c.op, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.rt.Preview(context.Background(), reader, def, op, json.RawMessage(c.in))
		if kelso.CodeOf(err) != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
		if len(e.router.Requests) == 0 {
			t.Errorf("%s: nothing was read", c.name)
		}
		for _, r := range e.sent(t) {
			if r.g.Cls.Kind != manifest.KindRead {
				t.Errorf("%s: sent %s %s", c.name, r.method, r.url)
			}
		}
	}
}

// A held write's Preview or Plan that fails after a declared read permitted only as part of the write (not the
// caller's own outright allow) returns opruntime.UnplannedError, which the pipeline holds like any write: the error
// could tell the caller what the read saw. A read that is the caller's own returns the error as is.
func TestUnplannedAfterAWriteOnlyRead(t *testing.T) {
	after := kit.FieldError("sha", "the head moved")
	for _, own := range []bool{true, false} {
		e := newReadEnv(t, readOpts{opRead: true, opReadAfter: after, screen: &screenCalls{},
			writeReads: func(string) (bool, error) { return true, nil },
			authorize: func(string, int, json.RawMessage) error {
				if own {
					return nil
				}
				return &kelso.Error{Code: problem.PolicyDenied, Rule: "pull-reads-ask"}
			}})
		def, op := e.resolve(t, reader)
		ctx := opruntime.WithWriteTargets(context.Background(), map[string][]string{"owner": {"acme"}, "name": {"api"}})
		_, perr := e.rt.Preview(ctx, reader, def, op, json.RawMessage(mergeIn))
		_, plerr := e.rt.Plan(ctx, reader, def, op, json.RawMessage(mergeIn))
		for step, err := range map[string]error{"preview": perr, "plan": plerr} {
			var u *opruntime.UnplannedError
			if kelso.CodeOf(err) != problem.InvalidInput || errors.As(err, &u) == own {
				t.Fatalf("own %v %s: %v", own, step, err)
			}
		}
	}
}
