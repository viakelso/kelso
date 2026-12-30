package linear_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/pkg/manifest"
)

// TestP2Lint runs pkg/manifest's full lint (the broker's and `kelso connector lint`'s rules) on the manifest,
// including the watches section and the rate group's sources_at_cap arithmetic.
func TestP2Lint(t *testing.T) {
	for _, f := range manifest.Lint(loadManifest(t)) {
		t.Error(f.String())
	}
}

// TestCatalogSnapshot keeps the committed snapshot of the connector's op contracts (testdata/catalog.golden); a
// breaking change fails even while goldens are being updated.
func TestCatalogSnapshot(t *testing.T) {
	next := conformance.Snapshots(linear.Connector(), loadManifest(t))
	if b, err := os.ReadFile(filepath.Join("testdata", "catalog.golden")); err == nil {
		var prev []conformance.Snapshot
		if err := json.Unmarshal(b, &prev); err != nil {
			t.Fatal(err)
		}
		for _, why := range conformance.CompareSnapshots(prev, next) {
			t.Error("breaking change: " + why)
		}
	}
	testkit.GoldenJSON(t, "catalog", next)
}

// TestCatalog pins each op's class in the manifest.
//
// The catalog: ops with their risk, effects and idempotency.
func TestCatalog(t *testing.T) {
	type class struct {
		kind        string
		risk        int
		effects     string
		idempotency string
	}
	want := map[string]class{
		"linear.team.list":             {"read", 1, "", ""},
		"linear.team.get":              {"read", 1, "", ""},
		"linear.state.list":            {"read", 1, "", ""},
		"linear.label.list":            {"read", 1, "", ""},
		"linear.user.list":             {"read", 1, "", ""},
		"linear.issue.list":            {"read", 1, "", ""},
		"linear.issue.get":             {"read", 1, "", ""},
		"linear.issue.children.list":   {"read", 1, "", ""}, // sub-issues (1.9.0)
		"linear.issue.attachment.list": {"read", 1, "", ""}, // links between items (1.10.0)
		"linear.comment.list":          {"read", 1, "", ""},
		"linear.comment.get":           {"read", 1, "", ""},
		"linear.viewer.get":            {"read", 1, "", ""},
		"linear.notification.list":     {"read", 1, "", ""},
		"linear.issue.create":          {"write", 3, "outward", "at_most_once"},
		"linear.comment.create":        {"write", 3, "outward", "at_most_once"},
		"linear.issue.update":          {"write", 3, "outward", "natural"},
		"linear.issue.state.update":    {"write", 2, "", "natural"},
		"linear.issue.assignee.update": {"write", 2, "", "natural"},
		"linear.issue.labels.update":   {"write", 2, "", "natural"},
		"linear.reaction.create":       {"write", 2, "outward", "at_most_once"},
		"linear.issue.uploads":         {"read", 1, "", ""},
		"linear.upload.download":       {"read", 1, "", ""},
		"linear.file.upload":           {"write", 3, "outward", "at_most_once"},
	}
	m := loadManifest(t)
	if len(m.Ops) != len(want) {
		t.Fatalf("%d ops, want %d", len(m.Ops), len(want))
	}
	for _, o := range m.Ops {
		got := class{o.Kind, o.Risk, strings.Join(o.Effects, ","), o.Idempotency}
		if got != want[o.ID] {
			t.Errorf("%s: %+v, want %+v", o.ID, got, want[o.ID])
		}
		if o.Kind == manifest.KindRead && (o.Identity == nil || !strings.HasPrefix(o.Identity.Type, "linear.")) {
			t.Errorf("%s: a read op that returns items declares its identity", o.ID)
		}
		on := "issue"
		if o.ID == "linear.issue.create" {
			on = "team" // the issue doesn't exist yet
		}
		if o.Kind == manifest.KindWrite && !slices.Contains(o.Bind, on) {
			t.Errorf("%s: a write binds its %s", o.ID, on)
		}
	}
}

// gqlBody is a request body as golden files and the fake see it. An upload step's body is recorded as
// text, not a GraphQL request: Upload marks it, and it carries no document.
type gqlBody struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName"`
	Variables     map[string]any `json:"variables"`
	Upload        bool           `json:"-"`
}

func (g *gqlBody) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		*g = gqlBody{Upload: true}
		return nil
	}
	type plain gqlBody
	return json.Unmarshal(b, (*plain)(g))
}

var (
	opHead  = regexp.MustCompile(`^(query|mutation) ([A-Za-z]+)(?:\(| \{)`)
	nameTok = regexp.MustCompile(`\b(query|mutation|subscription)\b`)
)

// TestDocuments checks every request every golden case sent: it is one of the connector's fixed documents (the
// golden files record each body), its operation type and name are what the document says, a read op sends only
// queries, and a write op sends queries and then exactly one mutation, last, whose one root field is the
// document's. Variables never appear in the document text: input reaches Linear only as variables.
func TestDocuments(t *testing.T) {
	m := loadManifest(t)
	kinds := map[string]string{}
	for _, o := range m.Ops {
		kinds[o.ID+"@1"] = o.Kind
	}
	files, err := filepath.Glob(filepath.Join("testdata", "linear", "*.golden"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no golden cases: %v", err)
	}
	sent := map[string]bool{}
	defer func() {
		for name := range linear.Documents {
			if !sent[name] {
				t.Errorf("document %s is in no golden case", name)
			}
		}
	}()
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var rec struct {
			Op       string `json:"op"`
			Requests []struct {
				Body gqlBody `json:"body"`
			} `json:"requests"`
		}
		if err := json.Unmarshal(b, &rec); err != nil {
			t.Fatal(err)
		}
		mutations := 0
		upload := rec.Op == "linear.file.upload@1" // fileUpload, the bytes, then the attach mutation
		for i, r := range rec.Requests {
			d := r.Body
			if d.Upload {
				continue
			}
			if linear.Documents[d.OperationName] != d.Query {
				t.Errorf("%s: request %d: %q is not the fixed document of that name", f, i, d.OperationName)
			}
			sent[d.OperationName] = true
			head := opHead.FindStringSubmatch(d.Query)
			switch {
			case head == nil || head[2] != d.OperationName:
				t.Errorf("%s: request %d: the document's head %q doesn't name %q", f, i, head, d.OperationName)
				continue
			case len(nameTok.FindAllString(d.Query, -1)) != 1:
				t.Errorf("%s: request %d: one operation per document", f, i)
			}
			if head[1] == "mutation" {
				mutations++
				fileUpload := upload && d.OperationName == "FileUpload"
				if kinds[rec.Op] != manifest.KindWrite || (i != len(rec.Requests)-1 && !fileUpload) {
					t.Errorf("%s: request %d: a mutation from %s, or not last", f, i, rec.Op)
				}
				// The selection set opens with the one root field: "mutation X(...) { root(".
				body := d.Query[strings.Index(d.Query, "{")+1:]
				if (strings.Count(d.Query, "input: {") != 1 && !fileUpload) || !strings.Contains(body, "(") {
					t.Errorf("%s: request %d: a mutation writes one root field", f, i)
				}
			}
			for k, v := range d.Variables {
				if s, ok := v.(string); ok && len(s) > 3 && strings.Contains(d.Query, s) {
					t.Errorf("%s: variable %s appears in the document", f, k)
				}
			}
		}
		if kinds[rec.Op] == manifest.KindWrite && mutations > 1 && (!upload || mutations > 2) {
			t.Errorf("%s: %d mutations", f, mutations)
		}
	}
}

// run invokes one op on the fake with a credential and returns the output or error.
func run(t *testing.T, env *fakes.Env, token, variant, opID, input string) (any, error) {
	t.Helper()
	m := loadManifest(t)
	var mo manifest.Op
	for _, o := range m.Ops {
		if o.ID == opID {
			mo = o
		}
	}
	var op kit.AnyOp
	for _, o := range linear.Ops() {
		if o.Definition().ID == opID {
			op = o
		}
	}
	if op == nil || mo.ID == "" {
		t.Fatalf("no op %s", opID)
	}
	b := &conformance.Backend{Client: env.Client(), Credential: token, Variant: variant}
	ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_t", Label: "work", Connector: "linear"}, b, fakes.ScriptEpoch)
	ctx.Ops = linear.Ops()
	return op.Invoke(ctx, json.RawMessage(input))
}

func errClass(err error) string {
	var se *kit.Error
	var ce *kit.CallError
	switch {
	case errors.As(err, &se):
		return string(se.Class)
	case errors.As(err, &ce):
		return string(ce.Code)
	case err == nil:
		return ""
	}
	return "other"
}

// TestRenamedTeamKey: after team ENG's key became CORE, Linear still resolves ENG-1, but no op follows it: a read
// answers not_found and a write writes nothing, so a rule on targets.team CORE can't be bypassed through the old
// identifier. The current identifier works.
//
// An identifier under a renamed team key is not followed.
func TestRenamedTeamKey(t *testing.T) {
	env := fakes.Start(t)
	env.Linear.RenameTeam(fakes.LinearTeamEng, "CORE")
	before := len(env.Linear.Comments(fakes.LinearIssueEng1))
	for _, tc := range []struct{ op, input string }{
		{"linear.issue.get", `{"issue":"ENG-1"}`},
		{"linear.comment.list", `{"issue":"ENG-1"}`},
		{"linear.issue.children.list", `{"issue":"ENG-1"}`},
		{"linear.issue.attachment.list", `{"issue":"ENG-1"}`},
		{"linear.comment.create", `{"issue":"ENG-1","body":"x"}`},
		{"linear.issue.state.update", `{"issue":"ENG-1","state":"` + fakes.LinearStateEngDone + `"}`},
		{"linear.reaction.create", `{"issue":"ENG-1","emoji":"eyes"}`},
	} {
		_, err := run(t, env, fakes.LinearToken, "", tc.op, tc.input)
		var se *kit.Error
		if !errors.As(err, &se) || se.Class != kit.ErrNotFound || !strings.Contains(se.Message, "team key has changed") {
			t.Errorf("%s: %v, want not_found (moved)", tc.op, err)
		}
	}
	if got := len(env.Linear.Comments(fakes.LinearIssueEng1)); got != before {
		t.Fatalf("a comment was written through the old key: %d → %d", before, got)
	}
	if is, _ := env.Linear.Issue(fakes.LinearIssueEng1); is.State != fakes.LinearStateEngTodo || len(env.Linear.Reactions()) != 0 {
		t.Fatal("the issue changed through the old key")
	}
	if _, err := run(t, env, fakes.LinearToken, "", "linear.issue.create", `{"team":"ENG","title":"x"}`); errClass(err) != string(kit.ErrNotFound) {
		t.Errorf("linear.issue.create under the old key: %v, want not_found", err)
	}
	out, err := run(t, env, fakes.LinearToken, "", "linear.issue.get", `{"issue":"CORE-1"}`)
	if err != nil || out.(linear.Issue).Team != "CORE" {
		t.Fatalf("current identifier: %v %v", out, err)
	}
}

// TestCredentials: a personal API key goes in the Authorization header without a scheme, an OAuth token as a
// bearer token; a read-only token is refused on a write (source_forbidden) after the read that resolves the issue;
// an unknown credential is auth_invalid and its value is never in the error.
func TestCredentials(t *testing.T) {
	env := fakes.Start(t)
	if _, err := run(t, env, fakes.LinearAPIKey, "api_key", "linear.issue.get", `{"issue":"ENG-1"}`); err != nil {
		t.Fatal(err)
	}
	reqs := env.Requests(fakes.HostLinear)
	if got := reqs[len(reqs)-1].Header.Get("Authorization"); got != fakes.LinearAPIKey {
		t.Fatal("the API key is not the raw Authorization header")
	}
	if _, err := run(t, env, fakes.LinearToken, "", "linear.issue.get", `{"issue":"ENG-1"}`); err != nil {
		t.Fatal(err)
	}
	reqs = env.Requests(fakes.HostLinear)
	if got := reqs[len(reqs)-1].Header.Get("Authorization"); got != "Bearer "+fakes.LinearToken {
		t.Fatal("the OAuth token is not a bearer token")
	}
	_, err := run(t, env, fakes.LinearReadToken, "", "linear.comment.create", `{"issue":"ENG-1","body":"x"}`)
	if errClass(err) != string(kit.ErrSourceForbidden) || !strings.Contains(err.Error(), "FORBIDDEN") {
		t.Fatalf("read-only token: %v", err)
	}
	bad := fakes.ExpiredToken
	_, err = run(t, env, bad, "", "linear.team.list", `{}`)
	if errClass(err) != string(kit.ErrAuthInvalid) || strings.Contains(err.Error(), bad) {
		t.Fatalf("unknown token: %v", err)
	}
}

// TestRateLimited: Linear's RATELIMITED answer (HTTP 429, as documented) is rate_limited with the wait from
// Retry-After, and the next call goes through. (errors_test covers X-RateLimit-Requests-Reset in epoch
// milliseconds without Retry-After, and a RATELIMITED code under another status.)
func TestRateLimited(t *testing.T) {
	env := fakes.Start(t)
	env.Linear.RateLimit(1)
	_, err := run(t, env, fakes.LinearToken, "", "linear.team.list", `{}`)
	var se *kit.Error
	if !errors.As(err, &se) || se.Class != kit.ErrRateLimited || se.RetryAfter != 90 || se.Status != 429 {
		t.Fatalf("%+v", err)
	}
	if _, err := run(t, env, fakes.LinearToken, "", "linear.team.list", `{}`); err != nil {
		t.Fatal(err)
	}
}

// stub is a kit.Ctx that answers each request from a list, in order, after checking it with kit.Prepare against
// the op's manifest entry; it records the operation names sent.
type stub struct {
	context.Context
	conformance.TestSealer
	m       manifest.Manifest
	op      manifest.Op
	answers []*kit.Response
	sent    []string
}

func newStub(t *testing.T, opID string, answers ...*kit.Response) *stub {
	m := loadManifest(t)
	for _, o := range m.Ops {
		if o.ID == opID {
			return &stub{Context: t.Context(), m: m, op: o, answers: answers}
		}
	}
	t.Fatalf("no op %s", opID)
	return nil
}

func (s *stub) Now() time.Time { return fakes.ScriptEpoch }
func (s *stub) Request(method, path string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, path, opts...)
}
func (s *stub) Connection() kit.Connection {
	return kit.Connection{ID: "con_stub", Connector: "linear"}
}
func (s *stub) Do(req *kit.Request, out any) error {
	resp, err := s.DoRaw(req)
	if err != nil {
		return err
	}
	return kit.DecodeResponse(resp, out, fakes.ScriptEpoch)
}
func (s *stub) DoRaw(req *kit.Request) (*kit.Response, error) {
	p, err := kit.Prepare(s.op, s.m.Headers, s.m.Limits, req)
	if err != nil {
		return nil, err
	}
	var b struct {
		OperationName string `json:"operationName"`
	}
	_ = json.Unmarshal(p.Body, &b)
	s.sent = append(s.sent, b.OperationName)
	if len(s.answers) == 0 {
		return jsonResp(500, `{}`), nil
	}
	r := s.answers[0]
	s.answers = s.answers[1:]
	return r, nil
}

// ReadOp runs a declared read op (kit.OpReader) on the stub's next answers, its requests checked against the read
// op's own manifest entry, as the gateway runs it.
func (s *stub) ReadOp(readOp string, input json.RawMessage) (json.RawMessage, error) {
	ro, err := s.m.DeclaredRead(s.op, readOp)
	if err != nil {
		return nil, &kit.CallError{Code: problem.Internal, Reason: "declared read not in the op's manifest reads"}
	}
	var impl kit.AnyOp
	for _, o := range linear.Ops() {
		if d := o.Definition(); d.ID == ro.ID && d.Version == ro.Version {
			impl = o
		}
	}
	op := s.op
	s.op = ro
	defer func() { s.op = op }()
	out, err := impl.Invoke(s, input)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func jsonResp(status int, body string) *kit.Response {
	return &kit.Response{Status: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(body)}
}

var teamENG = `{"data":{"teams":{"nodes":[{"id":"` + fakes.LinearTeamEng + `","key":"ENG","name":"Engineering"}]}}}`

const refENG1 = `{"data":{"issue":{"id":"` + "00000000-0000-4000-8006-000000000001" + `","identifier":"ENG-1","team":{"key":"ENG"}}}}`

// TestWriteFailures: a mutation that fails without a refusal (5xx, Linear's internal error, an answer without what it
// made) is transient or upstream_error, never a success; the gateway makes it unknown_outcome for an at_most_once
// write.
func TestWriteFailures(t *testing.T) {
	internal := `{"errors":[{"message":"x","extensions":{"code":"INTERNAL_SERVER_ERROR"}}]}`
	for _, tc := range []struct {
		op, input string
		answers   []*kit.Response
		want      string
	}{
		{"linear.comment.create", `{"issue":"ENG-1","body":"x"}`, []*kit.Response{jsonResp(200, refENG1), jsonResp(502, `bad gateway`)}, string(kit.ErrTransient)},
		{"linear.comment.create", `{"issue":"ENG-1","body":"x"}`, []*kit.Response{jsonResp(200, refENG1), jsonResp(200, internal)}, string(kit.ErrTransient)},
		{"linear.reaction.create", `{"issue":"ENG-1","emoji":"eyes"}`, []*kit.Response{jsonResp(200, refENG1), jsonResp(503, `{}`)}, string(kit.ErrTransient)},
		{"linear.comment.create", `{"issue":"ENG-1","body":"x"}`, []*kit.Response{jsonResp(503, `{}`)}, string(kit.ErrTransient)},
		{"linear.issue.create", `{"team":"ENG","title":"x"}`, []*kit.Response{jsonResp(200, teamENG), jsonResp(502, `bad gateway`)}, string(kit.ErrTransient)},
		{"linear.issue.create", `{"team":"ENG","title":"x"}`, []*kit.Response{jsonResp(200, teamENG), jsonResp(200, `<html>`)}, string(problem.UpstreamError)},
		{"linear.issue.create", `{"team":"ENG","title":"x"}`, []*kit.Response{jsonResp(200, teamENG), jsonResp(200, `{"data":{"issueCreate":{"success":true,"issue":null}}}`)}, string(problem.UpstreamError)},
		{"linear.issue.create", `{"team":"ENG","title":"x"}`, []*kit.Response{jsonResp(200, teamENG), jsonResp(200, `{"data":{"issueCreate":{"success":false}}}`)}, string(problem.UpstreamError)},
		{"linear.issue.create", `{"team":"ENG","title":"x"}`, []*kit.Response{jsonResp(503, `{}`)}, string(kit.ErrTransient)},
		{"linear.issue.state.update", `{"issue":"ENG-1","state":"` + fakes.LinearStateEngDone + `"}`, []*kit.Response{jsonResp(200, refENG1), jsonResp(503, `{}`)}, string(kit.ErrTransient)},
		{"linear.comment.create", `{"issue":"ENG-1","body":"x"}`, []*kit.Response{jsonResp(200, refENG1), jsonResp(200, `{"data":{"commentCreate":{"success":false}}}`)}, string(problem.UpstreamError)},
	} {
		s := newStub(t, tc.op, tc.answers...)
		var op kit.AnyOp
		for _, o := range linear.Ops() {
			if o.Definition().ID == tc.op {
				op = o
			}
		}
		_, err := op.Invoke(s, json.RawMessage(tc.input))
		if got := errClass(err); got != tc.want {
			t.Errorf("%s %v: %s (%v), want %s", tc.op, s.sent, got, err, tc.want)
		}
	}
}

// TestPreviewsSendNothing: a write's preview is built from its input alone.
func TestPreviewsSendNothing(t *testing.T) {
	for _, tc := range []struct{ op, input string }{
		{"linear.comment.create", `{"issue":"ENG-1","body":"x"}`},
		{"linear.issue.state.update", `{"issue":"ENG-1","state":"` + fakes.LinearStateEngDone + `"}`},
		{"linear.issue.assignee.update", `{"issue":"ENG-1","unassign":true}`},
		{"linear.issue.labels.update", `{"issue":"ENG-1","add":["` + fakes.LinearLabelBug + `"]}`},
		{"linear.reaction.create", `{"issue":"ENG-1","emoji":"eyes"}`},
	} {
		s := newStub(t, tc.op)
		for _, o := range linear.Ops() {
			if o.Definition().ID == tc.op {
				if _, err := o.RenderPreview(s, json.RawMessage(tc.input)); err != nil {
					t.Errorf("%s: %v", tc.op, err)
				}
			}
		}
		if len(s.sent) != 0 {
			t.Errorf("%s: the preview sent %v", tc.op, s.sent)
		}
	}
}

// TestManifestDocuments: every route of the manifest pins exactly the documents its op sends (the requests of the
// golden cases, which TestDocuments ties to documents.go) and, for a watch's op, the poll query of the manifest's watches section;
// so the broker's document pin passes every request op code makes and refuses anything else.
// readOf returns the op a golden request of op belongs to: a declared read op of op whose route pins the query (a
// write's lookups are declared reads, sent under the read op's grant, 09 Declared reads), else op itself.
func readOf(m manifest.Manifest, op, query string) string {
	h := manifest.DocumentHash(query)
	for _, o := range m.Ops {
		if manifest.OpRef(o) != op {
			continue
		}
		for _, id := range o.Reads {
			ro, err := m.DeclaredRead(o, id)
			if err != nil {
				continue
			}
			for _, rt := range ro.Routes {
				if slices.Contains(rt.Documents, h) {
					return manifest.OpRef(ro)
				}
			}
		}
	}
	return op
}

func TestManifestDocuments(t *testing.T) {
	m := loadManifest(t)
	want := map[string]map[string]bool{}
	add := func(op, query string) {
		if want[op] == nil {
			want[op] = map[string]bool{}
		}
		want[op][manifest.DocumentHash(query)] = true
	}
	files, err := filepath.Glob(filepath.Join("testdata", "linear", "*.golden"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var rec struct {
			Op       string `json:"op"`
			Requests []struct {
				Body gqlBody `json:"body"`
			} `json:"requests"`
		}
		if err := json.Unmarshal(b, &rec); err != nil {
			t.Fatal(err)
		}
		for _, r := range rec.Requests {
			if r.Body.Upload {
				continue
			}
			add(readOf(m, rec.Op, r.Body.Query), r.Body.Query)
		}
	}
	for _, p := range pendingWatches(t) {
		var body struct {
			Query string `json:"query"`
		}
		if err := json.Unmarshal(p.spec.Request.Body, &body); err != nil {
			t.Fatal(err)
		}
		add(p.spec.Op, body.Query)
	}
	for _, o := range m.Ops {
		ref := manifest.OpRef(o)
		for _, rt := range o.Routes {
			if rt.File || rt.Upload {
				// A download's file step is a GET on uploads.linear.app, no document; its golden requests are its
				// metadata step's, a declared read of linear.issue.uploads, checked there. An upload step is a PUT of
				// the file to the storage host, no document either.
				continue
			}
			got := map[string]bool{}
			for _, d := range rt.Documents {
				got[d] = true
			}
			if len(got) == 0 || !maps.Equal(got, want[ref]) {
				t.Errorf("%s %s %s: pins %v, sends %v", ref, rt.Method, rt.Path, slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want[ref])))
			}
		}
	}
	// The identity probe is a POST of one fixed query (probes need no grant; the body is the manifest's own).
	var probe struct {
		Query         string `json:"query"`
		OperationName string `json:"operationName"`
	}
	if p := m.Account.Probe; p.Method != "POST" || p.Path != "/graphql" || json.Unmarshal(p.Body, &probe) != nil ||
		!strings.HasPrefix(probe.Query, "query "+probe.OperationName+" {") {
		t.Errorf("probe %+v", m.Account.Probe)
	}
}

// TestWriteDocumentFields: each mutation writes its input object inline, one scalar variable per field,
// and sets only the fields its op is about. The document pin then fixes what a write can change: a grant for
// linear.issue.labels.update can't carry a title, team or state, because no pinned document has such a field and
// no variable is an input object a caller could fill.
func TestWriteDocumentFields(t *testing.T) {
	want := map[string][]string{
		// A new issue names every field it can set (no state, parent or project).
		"IssueCreate":   {"assigneeId", "description", "labelIds", "teamId", "title"},
		"CommentCreate": {"body", "issueId"},
		"IssueSetState": {"stateId"},
		// The field update names every field it can set, each from its own variable (no team, parent or project).
		"IssueUpdate":      {"assigneeId", "description", "dueDate", "labelIds", "priority", "stateId", "title"},
		"IssueSetAssignee": {"assigneeId"},
		"IssueSetLabels":   {"addedLabelIds", "removedLabelIds"},
		"ReactionCreate":   {"commentId", "emoji", "issueId"},
		// upload.go: fileUpload takes its fields as arguments, size an Int.
		"FileUpload":       {"contentType", "filename", "size"},
		"AttachmentCreate": {"issueId", "title", "url"},
		"UploadComment":    {"body", "issueId"},
	}
	args := regexp.MustCompile(`fileUpload\(([^{}()]*)\)`)
	varDecl := regexp.MustCompile(`\$([A-Za-z]+): ([^,)]+)`)
	inline := regexp.MustCompile(`input: \{([^{}]*)\}`)
	field := regexp.MustCompile(`([A-Za-z]+): \$([A-Za-z]+)`)
	seen := 0
	for name, q := range linear.Documents {
		if !strings.HasPrefix(q, "mutation ") {
			continue
		}
		seen++
		for _, v := range varDecl.FindAllStringSubmatch(q[:strings.Index(q, ")")], -1) {
			typ := strings.Trim(v[2], "[]!")
			scalar := typ == "String" || (name == "FileUpload" && v[1] == "size" && typ == "Int") ||
				(name == "IssueUpdate" && (typ == "Int" || typ == "TimelessDate"))
			if !scalar {
				t.Errorf("%s: variable $%s has type %s; a write takes scalar variables only", name, v[1], v[2])
			}
		}
		m := inline.FindAllStringSubmatch(q, -1)
		if name == "FileUpload" {
			m = args.FindAllStringSubmatch(q, -1)
		}
		if len(m) != 1 {
			t.Errorf("%s: %d inline input objects, want 1", name, len(m))
			continue
		}
		var got []string
		for _, f := range field.FindAllStringSubmatch(m[0][1], -1) {
			got = append(got, f[1])
		}
		if strings.Count(m[0][1], ":") != len(got) {
			t.Errorf("%s: an input field without a variable: %s", name, m[0][1])
		}
		if slices.Sort(got); !slices.Equal(got, want[name]) {
			t.Errorf("%s: input fields %v, want %v", name, got, want[name])
		}
	}
	if seen != len(want) {
		t.Errorf("%d mutations, want %d", seen, len(want))
	}
	// A document that sets another field is not the pinned one: the broker refuses it (pkg/manifest.CheckDocument).
	m := loadManifest(t)
	for _, o := range m.Ops {
		if o.ID != "linear.issue.labels.update" {
			continue
		}
		labels := linear.Documents["IssueSetLabels"]
		widened := strings.Replace(labels, "removedLabelIds: $remove}", "removedLabelIds: $remove, title: $remove}", 1)
		for q, ok := range map[string]bool{labels: true, widened: false,
			strings.Replace(labels, "$add: [String!]", "$add: IssueUpdateInput", 1): false} {
			body, _ := json.Marshal(map[string]any{"query": q, "operationName": "IssueSetLabels"})
			if err := manifest.CheckDocument(o.Routes[0], "application/json", "", "", body); (err == nil) != ok {
				t.Errorf("pin on %q: %v", q, err)
			}
		}
	}
}

// stepFails answers every request to host with status, or cuts it when status is 0.
type stepFails struct {
	base   http.RoundTripper
	host   string
	status int
}

func (s stepFails) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Hostname() != s.host {
		return s.base.RoundTrip(r)
	}
	if s.status == 0 {
		return nil, errors.New("cut")
	}
	return &http.Response{StatusCode: s.status, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

// Until the file is attached or commented nothing shows on the issue, so a failure to send the bytes says so
// (kit.NotDone): the gateway would otherwise make it unknown_outcome and send the caller to look for it.
func TestFailedBytesStepIsNotDone(t *testing.T) {
	m := loadManifest(t)
	mo := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == linear.FileUpload.ID })]
	for _, status := range []int{0, http.StatusServiceUnavailable} {
		env := fakes.Start(t)
		b := &conformance.Backend{Client: &http.Client{Transport: stepFails{env.Client().Transport, fakes.HostLinearStorage, status}},
			Credential: fakes.LinearToken}
		ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_t", Label: "work", Connector: "linear"}, b, fakes.ScriptEpoch)
		ctx.Ops = linear.Ops()
		st := conformance.DefaultStage
		ctx.Staged = &st
		_, err := linear.FileUpload.Invoke(ctx, json.RawMessage(`{"issue":"ENG-1","file":{"stage":"`+conformance.StageID(0)+`"}}`))
		if !kit.IsNotDone(err) {
			t.Errorf("status %d: %v isn't marked as not done", status, err)
		}
	}
}
