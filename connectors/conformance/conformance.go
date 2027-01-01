// Package conformance is the connector conformance kit (09 Conformance kit). Every connector's tests call Run with
// a Suite: its Go side (kit.Connector), its manifest, a backend (an in-process fake from conformance/fakes) and
// golden cases. Run checks:
//
//   - manifest: LintManifest (09 lint rules that need no previous release);
//   - definitions: kit.CheckConnector (Go ops against the manifest, op definitions);
//   - golden: per case, input → summary, targets, args → request(s) → projected output (and preview, error) as a
//     golden file testdata/<connector>/<case>.golden; every op has at least one case; fence coverage: every
//     request lies inside its slot's fence and matches its route template;
//   - read safety: a property test that no read op, for any generated input, builds a request outside its read
//     routes (GET or HEAD, or a POST marked read_post);
//   - secrets: the injected canary credential never appears in outputs, errors or summaries when the service echoes
//     it back in its body (raw and encoded) and in every allow-listed header, at 2xx and error statuses. Run twice:
//     with the broker's leak scan (everything, outputs included, must be clean) and without it (errors must still
//     be clean: op code never quotes a service's body into an error);
//   - targets: canonicalisation is idempotent and every alias canonicalises to its canonical value.
//
// The Ctx the kit runs ops with (Ctx) plays the gateway's op runtime and the broker: it checks requests with
// kit.Prepare, injects the credential as the manifest says, keeps only allow-listed response headers and seals
// cursors deterministically (TestSealer). Breaking and CompareSnapshots compare an op catalog snapshot with the
// previous release's.
//
// # Tests
//
// Where the kit's rules are tested:
//
//   - "defineOperation rejects summaries over unknown or sensitive fields": kit TestCheckOpSummaries;
//   - "consistency: reads risk 1, writes preview and risk ≥ 2, delete destructive, risk 4 irreversible":
//     TestLintManifest here, kit TestCheckConnector;
//   - "summaries trim long values and redact sensitive ones": kit TestDescribe, TestSummaryNeverShowsNestedSensitive;
//   - "route templates match one segment per placeholder": kit TestPreparePathValues, TestMatchTemplate here;
//   - "templated read POSTs: one plain segment, never a slash or dot segment": TestMatchTemplate here;
//   - "isReadPost: never the GraphQL path": TestLintManifest here (read_post on the GraphQL path);
//   - "catalog entries carry JSON Schema and a stable hash": kit TestDefinitionSchemas, TestSchemaGolden, TestLimit;
//   - "the breaking-change check catches what it should and lets additive changes through" and "no breaking change
//     to a published id@version": TestBreaking, TestCompareSnapshots here (the committed snapshot is the catalog's);
//   - static checks "reserved headers are never op-settable": kit TestPrepareRefuses; "read-only POSTs are listed":
//     TestLintManifest, kit TestReadOpCannotSendWrite and the read-safety property here;
//   - errorFor and retryAfterSeconds: kit TestErrorFor.
//
// Not covered here: the GraphQL classifier (the GraphQL tier), service-specific error mapping (each connector's
// tests), and the raw-tier and money dry-run checks.
package conformance

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/issued"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// Suite describes one connector under test.
type Suite struct {
	Connector kit.Connector
	Manifest  manifest.Manifest
	// Backend starts the service fake and returns how to reach it. Run calls it once per subtest that sends
	// requests, so each starts from the fake's fixtures.
	Backend func(t testing.TB) *Backend
	// Connection is the connection ops run on; its ID defaults to "con_conformance", its Label to "work".
	Connection kit.Connection
	// Cases are the golden cases, run in order against one backend.
	Cases []Case
	// Aliases lists, per target name, canonical values and their aliases (09: all aliases of a target
	// canonicalise to the same value).
	Aliases map[string]map[string][]string
	// Now is the time of the run (default testkit.Epoch).
	Now time.Time
}

// Case is one golden case.
type Case struct {
	Name    string // golden file testdata/<connector>/<Name>.golden; unique, [a-z0-9_-]
	Op      string // op id
	Version int    // op version; 0 means the connector's only version of the op
	Input   string // JSON input
	// Pages follows the output's next cursor this many more times (list ops).
	Pages int
	// WantError is the expected error class (kit.ErrorClass) or code (problem.Code); empty means success.
	WantError string
	// Stage is an upload op's staged file; nil uses DefaultStage.
	Stage *StagedFile
	// Stages are the staged files of an op of several (kit.FilesField), with ids StageID(0), StageID(1), …; they
	// take the place of Stage.
	Stages []StagedFile
	// Reads bounds the declared-read requests of the case's Describe, preview and each Run (Ctx.ReadLimit), as the
	// gateway's per-run limit does; 0 sets none.
	Reads int
	// RunOnly runs a write without its preview, as its approved run does once the item changed after the preview:
	// what the preview would refuse, Run's own checks must refuse before anything is written.
	RunOnly bool
	// ByTool runs an op that has both ways by its tool (Ctx.Tools), its declared reads too.
	ByTool bool
}

// Record is what a golden file holds for one case.
type Record struct {
	Op       string              `json:"op"`
	Input    json.RawMessage     `json:"input"`
	Summary  string              `json:"summary,omitempty"`
	Targets  map[string][]string `json:"targets,omitempty"`
	Args     map[string]any      `json:"args,omitempty"`
	Preview  *kit.Preview        `json:"preview,omitempty"`
	Requests []Exchange          `json:"requests"`
	Outputs  []any               `json:"outputs,omitempty"`
	Error    *ErrorRecord        `json:"error,omitempty"`
}

// ErrorRecord is an error as golden files show it.
type ErrorRecord struct {
	Kind       string `json:"kind"` // "service" (*kit.Error), "kit" (*kit.CallError) or "other"
	Class      string `json:"class,omitempty"`
	Status     int    `json:"status,omitempty"`
	RetryAfter int    `json:"retry_after,omitempty"`
	Message    string `json:"message"`
}

func errorRecord(err error) *ErrorRecord {
	var se *kit.Error
	var ce *kit.CallError
	switch {
	case errors.As(err, &se):
		return &ErrorRecord{Kind: "service", Class: string(se.Class), Status: se.Status, RetryAfter: se.RetryAfter, Message: se.Message}
	case errors.As(err, &ce):
		return &ErrorRecord{Kind: "kit", Class: string(ce.Code), Message: ce.Reason}
	default:
		return &ErrorRecord{Kind: "other", Message: err.Error()}
	}
}

// Run runs the conformance kit as subtests of t.
func Run(t *testing.T, s Suite) {
	t.Helper()
	if s.Connection.ID == "" {
		s.Connection.ID = "con_conformance"
	}
	if s.Connection.Label == "" {
		s.Connection.Label = "work"
	}
	if s.Connection.Connector == "" {
		s.Connection.Connector = s.Connector.ID
	}
	if s.Now.IsZero() {
		s.Now = testkit.Epoch
	}
	r := &runner{s: s}
	t.Run("manifest", func(t *testing.T) { report(t, LintManifest(s.Manifest)) })
	t.Run("definitions", func(t *testing.T) { report(t, kit.CheckConnector(s.Connector, s.Manifest)) })
	t.Run("subjects", func(t *testing.T) { report(t, LintSubjects(s.Connector, s.Manifest)) })
	t.Run("golden", r.golden)
	t.Run("read-safety", r.readSafety)
	t.Run("secrets", r.secrets)
	t.Run("targets", r.targets)
}

func report(t *testing.T, problems []string) {
	t.Helper()
	for _, p := range problems {
		t.Error(p)
	}
}

type runner struct {
	s Suite
}

// find returns an op and its manifest entry.
func (r *runner) find(id string, version int) (kit.AnyOp, manifest.Op, bool) {
	for _, op := range r.s.Connector.Ops {
		d := op.Definition()
		if d.ID != id || version != 0 && d.Version != version {
			continue
		}
		for _, mo := range r.s.Manifest.Ops {
			if mo.ID == d.ID && mo.Version == d.Version {
				return op, mo, true
			}
		}
	}
	return nil, manifest.Op{}, false
}

func (r *runner) backend(t testing.TB) *Backend {
	t.Helper()
	if r.s.Backend == nil {
		t.Fatal("conformance: Suite.Backend is required")
	}
	b := r.s.Backend(t)
	if b == nil || b.Client == nil {
		t.Fatal("conformance: Backend has no client")
	}
	if !canary.Contains([]byte(b.Credential)) {
		t.Fatal("conformance: Backend.Credential must be a canary (conformance/testkit/canary)")
	}
	return b
}

func (r *runner) ctx(t testing.TB, mo manifest.Op, b *Backend) *Ctx {
	// A record of minted cursors (pkg/issued), as the gateway keeps per call: screenedCursor screens under it.
	c := NewCtx(issued.WithMinted(t.Context()), r.s.Manifest, mo, r.s.Connection, b, r.s.Now)
	c.Ops = r.s.Connector.Ops
	if manifest.IsUpload(mo) {
		st := DefaultStage
		c.Staged = &st
	}
	return c
}

func (r *runner) golden(t *testing.T) {
	covered := map[string]bool{}
	names := map[string]bool{}
	b := r.backend(t)
	for _, c := range r.s.Cases {
		if names[c.Name] || c.Name == "" || strings.Trim(c.Name, "abcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
			t.Errorf("case name %q is empty, repeated or not [a-z0-9_-]", c.Name)
			continue
		}
		names[c.Name] = true
		t.Run(c.Name, func(t *testing.T) {
			op, mo, ok := r.find(c.Op, c.Version)
			if !ok {
				t.Fatalf("no op %s", c.Op)
			}
			covered[mo.ID+"@"+strconv.Itoa(mo.Version)] = true
			rec := r.runCase(t, op, mo, b, c)
			testkit.GoldenJSON(t, r.s.Connector.ID+"/"+c.Name, rec)
		})
	}
	for _, mo := range r.s.Manifest.Ops {
		if key := mo.ID + "@" + strconv.Itoa(mo.Version); !covered[key] {
			t.Errorf("op %s has no golden case", key)
		}
	}
}

// runCase runs Describe, the preview (writes) and Invoke, following pages.
func (r *runner) runCase(t *testing.T, op kit.AnyOp, mo manifest.Op, b *Backend, c Case) Record {
	t.Helper()
	input := json.RawMessage(c.Input)
	d := op.Definition()
	rec := Record{Op: d.ID + "@" + strconv.Itoa(d.Version), Input: input, Requests: []Exchange{}}
	ctx := r.ctx(t, mo, b)
	ctx.ReadLimit, ctx.Tools = c.Reads, c.ByTool
	if c.Stage != nil {
		ctx.Staged = c.Stage
	}
	for i := range c.Stages {
		ctx.StagedFiles = append(ctx.StagedFiles, &c.Stages[i])
	}
	var runErr error
	desc, err := op.Describe(ctx, input)
	if err != nil {
		runErr = err
	} else {
		rec.Summary, rec.Targets, rec.Args = desc.Summary, desc.Targets, desc.Args
		if mo.Kind == manifest.KindWrite && !c.RunOnly {
			ctx.Previewing = true
			ctx.BeginPreview()
			p, err := op.RenderPreview(ctx, input)
			ctx.Previewing = false
			if err != nil {
				runErr = err
			} else {
				rec.Preview = &p
			}
		}
	}
	for page := 0; runErr == nil && page <= c.Pages; page++ {
		ctx.BeginRun()
		out, err := op.Invoke(ctx, input)
		if err != nil {
			runErr = err
			break
		}
		rec.Outputs = append(rec.Outputs, out)
		next := nextOf(t, out)
		if next == "" {
			break
		}
		r.screenedCursor(ctx, t, mo, out, next)
		input = withCursor(t, json.RawMessage(c.Input), next)
	}
	rec.Requests = append(rec.Requests, ctx.Sent...)
	for _, v := range ctx.Violations {
		t.Errorf("request outside the fence, its route or the request cap: %s", v)
	}
	if runErr != nil {
		rec.Error = errorRecord(runErr)
	}
	switch {
	case c.WantError == "" && runErr != nil:
		t.Errorf("unexpected error: %v", runErr)
	case c.WantError != "" && (runErr == nil || rec.Error.Class != c.WantError):
		t.Errorf("error = %v, want %s", runErr, c.WantError)
	}
	return rec
}

// everyDetector masks every detector kind in every free-text field, on top of the default rules: the harshest
// screening a connection can configure without path rules.
var everyDetector = func() []screen.DataRule {
	rules := filter.DefaultRules()
	for _, k := range []string{screen.KindEmail, screen.KindPhone, screen.KindCard, screen.KindIBAN,
		screen.KindNationalID, screen.KindIP, screen.KindURLToken} {
		rules = append(rules, screen.DataRule{Name: "mask-" + k, Match: screen.Match{Detector: &screen.DetectorMatch{Kind: k}},
			Action: screen.ActionMask})
	}
	return rules
}()

// screenedCursor checks that a page's cursor survives the content filter: the page has the shape the screening
// layers recognise and the cursor is on the call's record of minted cursors (pkg/issued), and the filter, with the op's field map and every detector on, returns next
// byte for byte with no screening entry, so the caller can send it back. (The gateway's injection layer and
// delimiters skip it by the same shape and record; gateway/internal/taint tests every first-party op against them.)
func (r *runner) screenedCursor(ctx context.Context, t *testing.T, mo manifest.Op, out any, next string) {
	t.Helper()
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if !issued.Paths(ctx, doc)[issued.CursorField] {
		t.Errorf("%s: page with next %q isn't a sealed page minted in this call (pkg/issued.Paths): the screening layers would "+
			"treat the cursor as text", mo.ID, next)
		return
	}
	var fm screen.FieldMap
	if mo.Content != nil {
		fm = *mo.Content
	}
	conn := screen.Connection{ID: r.s.Connection.ID, Label: r.s.Connection.Label, Connector: r.s.Connection.Connector,
		Mode: "enforce", Rules: everyDetector, Locks: filter.DefaultLocks(r.s.Manifest.Defaults, r.s.Connection.Label)}
	got, sc := filter.New().FilterResponse(ctx, conn, screen.Op{ID: mo.ID, Version: mo.Version}, fm, b)
	var p struct {
		Next string `json:"next"`
	}
	if err := json.Unmarshal(got.JSON, &p); err != nil || p.Next != next {
		t.Errorf("%s: the content filter changed the cursor: %q, want %q (%v)", mo.ID, p.Next, next, err)
	}
	for _, f := range sc.Fields {
		if f.Path == issued.CursorField {
			t.Errorf("%s: the cursor has a screening entry: %+v", mo.ID, f)
		}
	}
}

func nextOf(t *testing.T, out any) string {
	t.Helper()
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Next string `json:"next"`
	}
	_ = json.Unmarshal(b, &p)
	return p.Next
}

func withCursor(t *testing.T, input json.RawMessage, cursor string) json.RawMessage {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(input, &m); err != nil {
		t.Fatal(err)
	}
	m["cursor"] = cursor
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// readSafety is the property: no read op, for any generated input, builds a request that is not one of its read
// routes, and nothing sent leaves the fence or its route template. rapid draws 100 inputs per read op by default
// (-rapid.checks or RAPID_CHECKS for more).
func (r *runner) readSafety(t *testing.T) {
	b := r.backend(t)
	for _, op := range r.s.Connector.Ops {
		d := op.Definition()
		_, mo, ok := r.find(d.ID, d.Version)
		if !ok || mo.Kind != manifest.KindRead {
			continue
		}
		var schema map[string]any
		if err := json.Unmarshal(d.InputSchema, &schema); err != nil {
			t.Errorf("%s: input schema: %v", d.ID, err)
			continue
		}
		var seeds []map[string]any
		for _, c := range r.s.Cases {
			var m map[string]any
			if c.Op == d.ID && json.Unmarshal([]byte(c.Input), &m) == nil {
				seeds = append(seeds, m)
			}
		}
		t.Run(d.ID, func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				input := r.draw(rt, schema, seeds)
				raw, err := json.Marshal(input)
				if err != nil {
					rt.Skip("unmarshalable draw")
				}
				if v := readCheck(op, mo, r.ctx(t, mo, b), raw); v != "" {
					rt.Fatal(v)
				}
			})
		})
	}
}

// draw mutates a seed input (a golden case's) or draws a fresh one from the schema.
func (r *runner) draw(rt *rapid.T, schema map[string]any, seeds []map[string]any) any {
	if len(seeds) == 0 || rapid.Bool().Draw(rt, "fresh") {
		return genInput(rt, schema, "input", 0)
	}
	seed := rapid.SampledFrom(seeds).Draw(rt, "seed")
	out := make(map[string]any, len(seed))
	for k, v := range seed {
		out[k] = v
	}
	props, _ := schema["properties"].(map[string]any)
	names := make([]string, 0, len(props))
	for k := range props {
		names = append(names, k)
	}
	slices.Sort(names)
	if len(names) > 0 {
		k := rapid.SampledFrom(names).Draw(rt, "mutate")
		ps, _ := props[k].(map[string]any)
		out[k] = genInput(rt, ps, "input."+k, 1)
	}
	return out
}

// readCheck runs Describe and Invoke of a read op on one input and describes the first request that is not one of
// the op's read routes, or that left the fence; "" when there is none.
func readCheck(op kit.AnyOp, mo manifest.Op, ctx *Ctx, raw []byte) string {
	_, _ = op.Describe(ctx, raw)
	_, _ = op.Invoke(ctx, raw)
	for _, q := range ctx.Asked {
		if !readRoute(mo, q) && !declaredReadRoute(ctx.Manifest, mo, q) {
			return fmt.Sprintf("read op %s built %s %s (slot %q) for input %s", mo.ID, q.Method, q.PathTemplate, q.Slot, raw)
		}
	}
	if len(ctx.Violations) > 0 {
		return fmt.Sprintf("read op %s sent %v for input %s", mo.ID, ctx.Violations, raw)
	}
	return ""
}

// declaredReadRoute reports whether q is a read route of a read op that mo declares in its reads: the metadata step
// of a download op, which the gateway sends as that read op's declared read (kit.Read, kit.ReadOp).
func declaredReadRoute(m manifest.Manifest, mo manifest.Op, q *kit.Request) bool {
	for _, id := range mo.Reads {
		if ro, err := m.DeclaredRead(mo, id); err == nil && ro.Kind == manifest.KindRead && readRoute(ro, q) {
			return true
		}
	}
	return false
}

func readRoute(mo manifest.Op, q *kit.Request) bool {
	m := strings.ToUpper(q.Method)
	slot := q.Slot
	if slot == "" {
		slot = "default"
	}
	for _, rt := range mo.Routes {
		if rt.Path != q.PathTemplate || rt.Method != m || slotName(rt.Slot) != slot {
			continue
		}
		if m == "GET" || m == "HEAD" || m == "POST" && rt.ReadPost {
			return true
		}
	}
	return false
}

// echoStatuses are the statuses the secrets test answers with.
var echoStatuses = []int{http.StatusOK, http.StatusCreated, http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden,
	http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity, http.StatusTooManyRequests,
	http.StatusInternalServerError, http.StatusServiceUnavailable}

// secrets runs every case against a service that echoes the credential (from the request it received) in its
// error bodies and headers, and checks that no canary reaches an error, a summary, a preview or an output of a
// failed call. Echo at status 200 checks errors only: a 2xx body is content, and the broker's leak scan, not the
// connector, removes a credential from content.
func (r *runner) secrets(t *testing.T) {
	b := r.backend(t)
	for _, c := range r.s.Cases {
		op, mo, ok := r.find(c.Op, c.Version)
		if !ok {
			continue
		}
		for _, status := range echoStatuses {
			for _, scan := range []bool{true, false} {
				ctx := r.ctx(t, mo, b)
				ctx.NoLeakScan, ctx.Tools = !scan, c.ByTool
				what := fmt.Sprintf("%s at status %d (leak scan %v)", c.Name, status, scan)
				buf := exposure(op, mo, ctx, json.RawMessage(c.Input), status, scan)
				canary.AssertAbsent(t, what, buf)
			}
		}
	}
}

// exposure runs a case against a service that echoes the credential at status and returns everything a caller or
// a log could see: errors (as text, formatted and recorded), the description, the preview and, when withOutput is
// set, the output. With the leak scan on, nothing may leak at any status, 2xx included (09 Conformance: secrets in
// errors). With it off, errors must still be clean: op code must not quote a service's body into an error.
//
// A preview built from a 2xx answer is display of service content (a pull request's title shown to the approver,
// escaped), like an output: without the leak scan it is checked only when withOutput is set. At an error status a
// preview must be as clean as an error, whatever withOutput says.
func exposure(op kit.AnyOp, mo manifest.Op, ctx *Ctx, input json.RawMessage, status int, withOutput bool) []byte {
	ctx.respond = echo(status, ctx.Manifest)
	d, derr := op.Describe(ctx, input)
	var p kit.Preview
	var perr error
	if mo.Kind == manifest.KindWrite {
		ctx.Previewing = true
		p, perr = op.RenderPreview(ctx, input)
		ctx.Previewing = false
	}
	out, err := op.Invoke(ctx, input)
	var buf bytes.Buffer
	for _, e := range []error{derr, perr, err} {
		if e != nil {
			fmt.Fprintf(&buf, "%v\n%+v\n%s\n", e, e, errorRecord(e).Message)
		}
	}
	_ = json.NewEncoder(&buf).Encode(d)
	if withOutput || status < 200 || status > 299 {
		_ = json.NewEncoder(&buf).Encode(p)
	}
	if withOutput {
		_ = json.NewEncoder(&buf).Encode(out)
	}
	return buf.Bytes()
}

// echo answers every request with status, a body that repeats the credential the request carried in raw and
// encoded forms, and the credential in every response header the manifest allows.
func echo(status int, m manifest.Manifest) responder {
	return func(req *http.Request) *http.Response {
		cred := req.Header.Get("Authorization")
		for _, vs := range req.URL.Query() {
			for _, v := range vs {
				if canary.Contains([]byte(v)) {
					cred = v
				}
			}
		}
		for _, vs := range req.Header {
			for _, v := range vs {
				if canary.Contains([]byte(v)) {
					cred = v
				}
			}
		}
		token := cred
		if i := strings.LastIndexByte(cred, ' '); i >= 0 {
			token = cred[i+1:]
		}
		body, _ := json.Marshal(map[string]any{
			"ok":                false,
			"message":           "Bad credentials: " + token,
			"error":             token,
			"error_description": "the header was " + cred,
			"errors":            []any{map[string]any{"message": token}, token},
			"errorMessages":     []string{token},
			"b64":               base64.StdEncoding.EncodeToString([]byte(token)),
			"hex":               hex.EncodeToString([]byte(token)),
			"url":               url.QueryEscape(token),
			// fields a 2xx output might carry through
			"id": 1, "number": 1, "login": token, "name": token, "title": token, "body": token, "html_url": token,
			"items": []any{}, "next": token,
		})
		h := http.Header{"Content-Type": {"application/json"}, "X-Echo": {cred}, "Retry-After": {"1"}}
		if m.Headers != nil {
			for _, k := range m.Headers.Response {
				h.Set(k, cred)
			}
		}
		return &http.Response{StatusCode: status, Header: h, Body: ioNopCloser(body), Request: req}
	}
}

// targets checks canonicalisation: every alias canonicalises to its canonical value, and canonicalising a
// canonical value returns it unchanged (idempotence), with lookups through a Ctx on the backend.
func (r *runner) targets(t *testing.T) {
	if len(r.s.Aliases) == 0 {
		return
	}
	b := r.backend(t)
	found := map[string]bool{}
	for _, op := range r.s.Connector.Ops {
		d := op.Definition()
		_, mo, ok := r.find(d.ID, d.Version)
		if !ok {
			continue
		}
		for name, canon := range kit.Canonicalizers(op) {
			sets, ok := r.s.Aliases[name]
			if !ok {
				continue
			}
			found[name] = true
			for _, want := range sortedKeys(sets) {
				for _, v := range append([]string{want}, sets[want]...) {
					ctx := r.ctx(t, mo, b)
					got, err := canon(ctx, v)
					if err != nil || got != want {
						t.Errorf("%s: target %s: %q canonicalises to %q (%v), want %q", d.ID, name, v, got, err, want)
						continue
					}
					again, err := canon(ctx, got)
					if err != nil || again != got {
						t.Errorf("%s: target %s: not idempotent on %q: %q (%v)", d.ID, name, got, again, err)
					}
				}
			}
		}
	}
	for name := range r.s.Aliases {
		if !found[name] {
			t.Errorf("Aliases names target %s, which no op canonicalises", name)
		}
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func ioNopCloser(b []byte) io.ReadCloser { return io.NopCloser(bytes.NewReader(b)) }
