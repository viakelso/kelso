package pipeline_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// ownerPatterns is a fixed PatternSource.
type ownerPatterns struct {
	list []manifest.Pattern
	err  error
}

func (o *ownerPatterns) Patterns(context.Context, core.WorkspaceID, core.ConnectionRef, bool) ([]manifest.Pattern, error) {
	return o.list, o.err
}

func (w *world) raw(tier core.Tier, in reach.Input, scopes ...string) (pipeline.CallResponse, error) {
	if scopes == nil {
		scopes = []string{core.ScopeOpsWrite, core.ScopeHTTPRaw, core.ScopeGraphQLRaw}
	}
	return w.p.CallRaw(context.Background(), pipeline.RawCallRequest{Principal: w.principal(scopes...),
		Connection: "work-github", Tier: tier, Input: in})
}

func (w *world) grantOf(i int) grant.Grant {
	w.t.Helper()
	ks := grant.Keyset{V: 1, Wsp: string(w.wsp), Keys: []grant.KeysetKey{{Kid: w.signer.kid, Alg: grant.AlgEd25519, Pub: w.pub}}}
	g, err := grant.Verify(w.router.Requests[i].Exec.GetGrant(), ks)
	if err != nil {
		w.t.Fatal(err)
	}
	return g
}

func okJSON(body string) func(core.ExecRequest) (core.ExecResult, error) {
	return func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200, Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "application/json"}}}},
			Body: []byte(body)}, nil
	}
}

func lastCallEntry(t *testing.T, w *world) map[string]any {
	t.Helper()
	es := w.audit.Entries()
	for i := len(es) - 1; i >= 0; i-- {
		if es[i].Kind == core.AuditCall {
			return es[i].Fields
		}
	}
	t.Fatal("no call entry")
	return nil
}

func TestRawReadRunsEveryStepAndSignsRawGrant(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okJSON(`{"number":1,"title":"t"}`)
	resp, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api/issues/1"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != pipeline.StatusOK || !inOrder(w.stepsOf(resp.Call)) || len(w.stepsOf(resp.Call)) != len(pipeline.Order)-1 {
		t.Fatalf("status %s steps %v", resp.Status, w.stepsOf(resp.Call))
	}
	var out struct {
		Status int            `json:"status"`
		Body   map[string]any `json:"body"`
	}
	if err := json.Unmarshal(resp.Output, &out); err != nil || out.Status != 200 || out.Body["title"] != "t" {
		t.Fatalf("output %s", resp.Output)
	}
	g := w.grantOf(0)
	if g.Act.Op != "http.raw" || g.Cls.Kind != "read" {
		t.Fatalf("grant act %+v cls %+v", g.Act, g.Cls)
	}
	if u := w.router.Requests[0].Exec.GetHttp().GetUrl(); u != "https://api.github.com/repos/acme/api/issues/1" {
		t.Fatalf("url %s", u)
	}
	f := lastCallEntry(t, w)
	cls, _ := f["class"].(map[string]any)
	if f["tier"] != "http" || f["op"] != "http.raw" || cls["by"] != "op" || cls["id"] != "github.issue.get@1" {
		t.Fatalf("audit %v", f)
	}
}

func TestRawWriteIsHeldThenRunsOnce(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okJSON(`{"number":2}`)
	ctx := context.Background()
	in := reach.Input{Method: "POST", Path: "/repos/acme/api/issues", Body: []byte(`{"title":"secret plan"}`),
		ContentType: "application/json"}
	resp, err := w.raw(core.TierHTTP, in)
	if err != nil || resp.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("call: %+v %v", resp, err)
	}
	if len(w.router.Requests) != 0 {
		t.Fatal("a held request was sent")
	}
	a, err := w.approvals.Get(ctx, w.wsp, resp.Approval.ID)
	if err != nil || a.Tier != core.TierHTTP || !strings.Contains(a.Preview.Text, "secret plan") {
		t.Fatalf("approval %+v %v", a, err)
	}
	other := w.principal()
	other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(ctx, other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.p.ExecuteApproved(ctx, w.wsp, resp.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if len(w.router.Requests) != 1 {
		t.Fatalf("sent %d", len(w.router.Requests))
	}
	g := w.grantOf(0)
	if g.Act.Op != "http.raw" || g.Cls.Kind != "write" || !strings.Contains(strings.Join(effectStrings(g.Cls.Eff), ","), "outward") {
		t.Fatalf("grant %+v %+v", g.Act, g.Cls)
	}
	if string(w.router.Requests[0].Body) != `{"title":"secret plan"}` {
		t.Fatalf("body %s", w.router.Requests[0].Body)
	}
	f := lastCallEntry(t, w)
	b, _ := json.Marshal(f)
	if strings.Contains(string(b), "secret plan") {
		t.Fatalf("the audit entry holds the body: %s", b)
	}
}

// TestApprovedRawRunsOnlyTheApprovedRequest: an approved raw request runs only while it is the exact request the
// approver approved (the statement's rh); one built differently now is a conflict and nothing is sent.
func TestApprovedRawRunsOnlyTheApprovedRequest(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okJSON(`{"number":2}`)
	ctx := context.Background()
	in := reach.Input{Method: "POST", Path: "/repos/acme/api/issues", Body: []byte(`{"title":"x"}`),
		ContentType: "application/json"}
	resp, err := w.raw(core.TierHTTP, in)
	if err != nil || resp.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("call: %+v %v", resp, err)
	}
	other := w.principal()
	other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(ctx, other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	editClaim = func(c *core.Claimed) { c.RH = make([]byte, 32) } // the approver approved another request
	defer func() { editClaim = nil }()
	_, err = w.p.ExecuteApproved(ctx, w.wsp, resp.Approval.ID)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.Conflict {
		t.Fatalf("err = %v, want conflict", err)
	}
	if len(w.router.Requests) != 0 {
		t.Fatal("a request other than the approved one was sent")
	}
}

// TestRawOffSendsNothing: with raw requests off for the connector, a raw read, a dry run and a request approved
// before the switch was set are refused, and nothing is sent.
func TestRawOffSendsNothing(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okJSON(`{"number":2}`)
	ctx := context.Background()
	held, err := w.raw(core.TierHTTP, reach.Input{Method: "POST", Path: "/repos/acme/api/issues",
		Body: []byte(`{"title":"x"}`), ContentType: "application/json"})
	if err != nil || held.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("call: %+v %v", held, err)
	}
	other := w.principal()
	other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(ctx, other, core.DecisionInput{IDs: []core.ApprovalID{held.Approval.ID},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	w.cat.UseRawOff([]string{"github"})
	if _, err := w.p.ExecuteApproved(ctx, w.wsp, held.Approval.ID); kelso.CodeOf(err) != problem.PolicyDenied {
		t.Errorf("the approved request: %v, want policy_denied", err)
	}
	if _, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/user"}); kelso.CodeOf(err) != problem.PolicyDenied {
		t.Errorf("a raw read: %v, want policy_denied", err)
	}
	if _, err := w.raw(core.TierGraphQL, reach.Input{GraphQL: "{ viewer { id } }"}); kelso.CodeOf(err) != problem.PolicyDenied {
		t.Errorf("a GraphQL query: %v, want policy_denied", err)
	}
	if _, err := w.p.CallRaw(ctx, pipeline.RawCallRequest{Principal: w.principal(core.ScopeHTTPRaw), Connection: "work-github",
		Tier: core.TierHTTP, Input: reach.Input{Method: "GET", Path: "/user"}, DryRun: true}); kelso.CodeOf(err) != problem.PolicyDenied {
		t.Errorf("a dry run: %v, want policy_denied", err)
	}
	if n := len(w.router.Requests); n != 0 {
		t.Fatalf("%d requests were sent", n)
	}
}

// TestRawRefusedWhenPatternsFail: a request isn't classified without the owner's patterns when reading them fails
// (a GET a write pattern names would be a read); no active policy (not_found) has no patterns.
func TestRawRefusedWhenPatternsFail(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okJSON(`{}`)
	w.patterns.err = errors.New("policy store unavailable")
	if _, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api/issues/1"}); err == nil {
		t.Fatal("classified without the owner's patterns")
	}
	if len(w.router.Requests) != 0 {
		t.Fatal("a request was sent")
	}
	w.patterns.err = kelso.New(problem.NotFound, "policy")
	if resp, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api/issues/1"}); err != nil ||
		resp.Status != pipeline.StatusOK {
		t.Fatalf("no policy: %+v %v", resp, err)
	}
}

func effectStrings(es []grant.Effect) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = string(e)
	}
	return out
}

func TestRawNeedsTheTierScope(t *testing.T) {
	w := newWorld(t)
	_, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/user"}, core.ScopeOpsRead, core.ScopeGraphQLRaw)
	if kelso.CodeOf(err) != problem.InsufficientScope {
		t.Fatalf("err %v", err)
	}
	_, err = w.raw(core.TierGraphQL, reach.Input{GraphQL: "{ viewer { id } }"}, core.ScopeOpsRead, core.ScopeHTTPRaw)
	if kelso.CodeOf(err) != problem.InsufficientScope {
		t.Fatalf("err %v", err)
	}
	if len(w.router.Requests) != 0 {
		t.Fatal("sent")
	}
}

// A login without ops:write only reads through the raw doors, however loose the policy is: a request that isn't
// recognised as a read is refused before it is sent, a dry run and one that would only be held too.
func TestRawWriteNeedsTheWriteScope(t *testing.T) {
	post := reach.Input{Method: "POST", Path: "/repos/acme/api/issues", Body: []byte(`{"title":"t"}`), ContentType: "application/json"}
	mutation := reach.Input{GraphQL: "mutation { addStar(input: {}) { clientMutationId } }"}
	beside := reach.Input{GraphQL: "query A { viewer { login } } mutation B { addStar(input: {}) { clientMutationId } }", OperationName: "A"}
	for name, c := range map[string]struct {
		tier core.Tier
		in   reach.Input
	}{
		"a route's write": {core.TierHTTP, post},
		"an unknown write": {core.TierHTTP, reach.Input{Method: "POST", Path: "/repos/acme/api/dispatches", Body: []byte(`{}`),
			ContentType: "application/json"}},
		"a mutation":              {core.TierGraphQL, mutation},
		"a query with a mutation": {core.TierGraphQL, beside}, // the broker counts the document as a write
	} {
		for _, loose := range []bool{true, false} {
			w := newWorld(t)
			w.router.Func = okJSON(`{"number":1,"data":{}}`)
			if loose {
				w.policy.Func = allowAll
			}
			resp, err := w.raw(c.tier, c.in, core.ScopeOpsRead, core.ScopeHTTPRaw, core.ScopeGraphQLRaw)
			if kelso.CodeOf(err) != problem.InsufficientScope || resp.Approval != nil || len(w.router.Requests) != 0 {
				t.Errorf("%s, everything allowed %v: %q %v, %d requests sent", name, loose, resp.Status, err, len(w.router.Requests))
			}
			if _, err = w.raw(c.tier, c.in, core.ScopeOpsWrite, core.ScopeHTTPRaw, core.ScopeGraphQLRaw); err != nil {
				t.Errorf("%s with ops:write, everything allowed %v: %v", name, loose, err)
			}
		}
	}
}

func TestRawRefusalsNeverSend(t *testing.T) {
	w := newWorld(t)
	for _, in := range []reach.Input{
		{Method: "DELETE", Path: "/repos/acme/api"}, // typed_only
		{Method: "GET", Path: "/gists"},             // outside the raw prefixes
		{Method: "GET", Path: "/user", Header: map[string][]string{"Authorization": {"x"}}},
	} {
		if _, err := w.raw(core.TierHTTP, in); kelso.CodeOf(err) != problem.InvalidInput {
			t.Fatalf("%v: err %v", in, err)
		}
	}
	if len(w.router.Requests) != 0 {
		t.Fatal("sent")
	}
}

// A pinned query is signed as a read, and so is another query the broker reads as queries only
// (manifest.QueryOnly); a document the broker can't tell is a read (a mutation beside the query) is signed as a
// write, which the broker would refuse under a read-only ceiling.
func TestRawGraphQLGrantKinds(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okJSON(`{"data":{"viewer":{"login":"a"}}}`)
	if _, err := w.raw(core.TierGraphQL, reach.Input{GraphQL: "query Viewer { viewer { login } }"}); err != nil {
		t.Fatal(err)
	}
	if g := w.grantOf(0); g.Act.Op != "graphql.raw" || g.Cls.Kind != "read" {
		t.Fatalf("pinned: %+v %+v", g.Act, g.Cls)
	}
	if _, err := w.raw(core.TierGraphQL, reach.Input{GraphQL: "{ viewer { login email } }"}); err != nil {
		t.Fatal(err)
	}
	if g := w.grantOf(1); g.Act.Op != "graphql.raw" || g.Cls.Kind != "read" {
		t.Fatalf("unpinned: %+v %+v", g.Act, g.Cls)
	}
	f := lastCallEntry(t, w)
	if _, err := w.raw(core.TierGraphQL, reach.Input{GraphQL: "query A { viewer { login } } mutation B { addStar(input: {}) { clientMutationId } }",
		OperationName: "A"}); err != nil {
		t.Fatal(err)
	}
	if g := w.grantOf(2); g.Act.Op != "graphql.raw" || g.Cls.Kind != "write" {
		t.Fatalf("query beside a mutation: %+v %+v", g.Act, g.Cls)
	}
	gq, _ := f["graphql"].(map[string]any)
	if f["tier"] != "graphql" || gq["type"] != "query" {
		t.Fatalf("audit %v", f)
	}
	// The call id can contain the needle; query text belongs only in the GraphQL metadata.
	b, _ := json.Marshal(gq)
	if strings.Contains(string(b), "email") {
		t.Fatalf("the audit entry holds the query text: %s", b)
	}
}

// The owner's pattern classifies a request no op route does.
func TestRawOwnerPatternClassifies(t *testing.T) {
	w := newWorld(t)
	if err := json.Unmarshal([]byte(`[{"id":"own.dispatch","match":{"http":{"methods":["POST"],"path":"/repos/*/*/dispatches"}},"as":"outward"}]`),
		&w.patterns.list); err != nil {
		t.Fatal(err)
	}
	var seen core.Descriptor
	w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
		seen = d
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"t"}}
	}
	_, err := w.raw(core.TierHTTP, reach.Input{Method: "POST", Path: "/repos/acme/api/dispatches", Body: []byte(`{}`),
		ContentType: "application/json"})
	if kelso.CodeOf(err) != problem.PolicyDenied {
		t.Fatalf("err %v", err)
	}
	if seen.Op == nil || seen.Op.ID != "own.dispatch" || seen.Op.ClassifiedBy != "pattern" || seen.Op.Risk != 3 ||
		seen.Tier != core.TierHTTP || seen.HTTP == nil || seen.HTTP.Path != "/repos/acme/api/dispatches" {
		t.Fatalf("descriptor %+v %+v", seen.Op, seen.HTTP)
	}
}

// TestRawSharedRouteCarriesEveryOp: github.issue.close, github.issue.reopen and github.issue.update share the issue's
// PATCH route, and the body of a raw PATCH picks none (a close and a title edit look alike to the manifest): the
// descriptor names all three as candidates, which policy decides the request as, and the audit says so.
func TestRawSharedRouteCarriesEveryOp(t *testing.T) {
	for name, body := range map[string]string{"close": `{"state":"closed"}`, "edit": `{"title":"x"}`} {
		w := newWorld(t)
		var seen core.Descriptor
		w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
			seen = d
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"t"}}
		}
		_, err := w.raw(core.TierHTTP, reach.Input{Method: "PATCH", Path: "/repos/acme/api/Issues/3", Body: []byte(body),
			ContentType: "application/json"})
		if kelso.CodeOf(err) != problem.PolicyDenied {
			t.Fatalf("%s: err %v", name, err)
		}
		if seen.Op == nil || seen.Op.Kind != "write" || !slices.Contains(seen.Op.Effects, "outward") ||
			!slices.Equal(seen.Op.Candidates, []string{"github.issue.close@1", "github.issue.reopen@1", "github.issue.update@1"}) {
			t.Fatalf("%s: descriptor %+v", name, seen.Op)
		}
		es := w.audit.Entries()
		f := es[len(es)-1].Fields
		cls, _ := f["class"].(map[string]any)
		if eff, _ := cls["effects"].([]string); !slices.Contains(eff, "outward") || cls["flow"] == nil {
			t.Fatalf("%s: audit class without its effects and flow: %v", name, cls)
		}
		if c, _ := cls["candidates"].([]string); len(c) != 3 {
			t.Fatalf("%s: audit class %v", name, cls)
		}
	}
}

// TestRawSummaryNamesTheRoute: a raw request's summary is its method and the route's path template, not a "[redacted]"
// long path; an unknown request keeps its path, a segment that looks like a key redacted alone.
func TestRawSummaryNamesTheRoute(t *testing.T) {
	w := newWorld(t)
	resp, err := w.raw(core.TierHTTP, reach.Input{Method: "POST", Path: "/repos/kelso-test/widgets/issues/3/comments",
		Body: []byte(`{"body":"hi"}`), ContentType: "application/json"})
	if err != nil || resp.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("call: %+v %v", resp, err)
	}
	a, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil || a.Summary != "POST /repos/{owner}/{name}/issues/{number}/comments" {
		t.Fatalf("summary %q %v", a.Summary, err)
	}
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"t"}}
	}
	key := strings.Repeat("a1B2", 10)
	resp, err = w.raw(core.TierHTTP, reach.Input{Method: "POST", Path: "/repos/kelso-test/widgets/things/" + key,
		Body: []byte(`{}`), ContentType: "application/json"})
	if err != nil || resp.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("unknown: %+v %v", resp, err)
	}
	a, err = w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil || a.Summary != "POST /repos/kelso-test/widgets/things/[redacted]" {
		t.Fatalf("unknown summary %q %v", a.Summary, err)
	}
	// A value the detectors find only with the words around it is redacted, as in the whole path.
	resp, err = w.raw(core.TierHTTP, reach.Input{Method: "POST", Path: "/repos/kelso-test/widgets/reset-password/token/AbC123xYz789QwE456",
		Body: []byte(`{}`), ContentType: "application/json"})
	if err != nil || resp.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("token: %+v %v", resp, err)
	}
	a, err = w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil || strings.Contains(a.Summary, "AbC123xYz789QwE456") || !strings.HasPrefix(a.Summary, "POST /repos/kelso-test/widgets/") {
		t.Fatalf("token summary %q %v", a.Summary, err)
	}
}

// TestRawNonJSONBodies: a text body of another media type comes back as text, screened like any output; a binary body
// never goes out without the files rules letting it (none are wired here): withheld says why.
func TestRawNonJSONBodies(t *testing.T) {
	w := newWorld(t)
	reply := func(ct string, body []byte) func(core.ExecRequest) (core.ExecResult, error) {
		return func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
				Http: &brokerv1.HttpResponse{Status: 200, Headers: []*brokerv1.Header{{Name: "Content-Type", Value: ct}}}},
				Body: body}, nil
		}
	}
	w.router.Func = reply("application/vnd.github.raw", []byte("# sandbox\n\ntext of the file\n"))
	resp, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api/contents/README.md",
		Header: map[string][]string{"Accept": {"application/vnd.github.raw"}}})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Output, &out); err != nil || out["body"] != "# sandbox\n\ntext of the file\n" {
		t.Fatalf("text: %s %v", resp.Output, err)
	}
	w.router.Func = reply("image/png", []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"))
	resp, err = w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api/contents/logo.png"})
	if err != nil {
		t.Fatal(err)
	}
	out = nil
	if err := json.Unmarshal(resp.Output, &out); err != nil || out["body"] != nil || out["body_base64"] != nil ||
		out["withheld"] != "file_type_refused" || out["bytes"] != float64(16) {
		t.Fatalf("binary: %s %v", resp.Output, err)
	}
}

// TestRawBinaryBodyUnscreened: a binary body the files rules let out goes as body_base64 and is listed unscreened,
// so the read taints the session as an unscreened binary file does; text the sniff decodes is the body, as text.
func TestRawBinaryBodyUnscreened(t *testing.T) {
	w := newWorld(t)
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200, Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "image/png"}}}},
			Body: png}, nil
	}
	w.binary = func([]byte) (string, bool, error) { return "", false, nil }
	resp, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api/contents/logo.png"})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Output, &out); err != nil || out["body_base64"] == nil || out["withheld"] != nil ||
		!slices.Contains(resp.Screening.Unscreened, "body_base64") {
		t.Fatalf("binary: %s %+v %v", resp.Output, resp.Screening, err)
	}
	w.binary = func([]byte) (string, bool, error) { return "decoded text", true, nil }
	resp, err = w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api/contents/logo.png"})
	if err != nil {
		t.Fatal(err)
	}
	out = nil
	if err := json.Unmarshal(resp.Output, &out); err != nil || out["body"] != "decoded text" || out["body_base64"] != nil ||
		out["bytes"] != nil || len(resp.Screening.Unscreened) != 0 {
		t.Fatalf("text: %s %+v %v", resp.Output, resp.Screening, err)
	}
}

// TestRawBinaryBodyWithheldUnderLock: a binary body the files rules let out, under a never_pass lock the content
// filter can't screen it for, is reported as the files rules' withholdings are: no body_base64, and withheld names
// withheld_by_filter.
func TestRawBinaryBodyWithheldUnderLock(t *testing.T) {
	w := newWorld(t)
	real := filter.New()
	w.filter.Func = func(conn screen.Connection, op screen.Op, fm screen.FieldMap, out []byte) (screen.FilteredOutput, screen.Screening) {
		conn.Mode = "enforce"
		conn.Locks = []screen.Lock{{Connection: conn.ID, NeverPass: []string{screen.KindOTP}}}
		return real.FilterResponse(context.Background(), conn, op, fm, out)
	}
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200, Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "image/png"}}}},
			Body: png}, nil
	}
	w.binary = func([]byte) (string, bool, error) { return "", false, nil }
	resp, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api/contents/logo.png"})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Output, &out); err != nil || out["body_base64"] != nil || out["withheld"] != "withheld_by_filter" ||
		out["bytes"] != float64(len(png)) {
		t.Fatalf("output %s %v", resp.Output, err)
	}
}

// A raw GraphQL response is screened at every depth: a sign-in code and a token in fields nested under the root
// (an issue's comments, a repository's settings) are removed like a top-level field's, short strings included.
func TestRawGraphQLNestedScreened(t *testing.T) {
	w := newWorld(t)
	real := filter.New()
	w.filter.Func = func(conn screen.Connection, op screen.Op, fm screen.FieldMap, out []byte) (screen.FilteredOutput, screen.Screening) {
		return real.FilterResponse(context.Background(), conn, op, fm, out)
	}
	token := "ghp_" + strings.Repeat("A1b2C3d4", 4) + "zz9Q"
	w.router.Func = okJSON(`{"data":{"viewer":{"repositories":{"nodes":[{"name":"api","issues":{"nodes":[{"comments":{"nodes":[` +
		`{"body":"Your verification code is 482913"},{"body":"` + token + `"}]}}]}}]}}}}`)
	resp, err := w.raw(core.TierGraphQL, reach.Input{GraphQL: "query Viewer { viewer { login } }"})
	if err != nil {
		t.Fatal(err)
	}
	out := string(resp.Output)
	if strings.Contains(out, "482913") || strings.Contains(out, token) || !strings.Contains(out, `"name":"api"`) {
		t.Fatalf("output %s", out)
	}
}

// TestRawBinaryRequestBodyExact: a request body that isn't UTF-8 text reaches the broker byte for byte, and the
// grant's request hash is over those bytes; the approver sees that the body is binary.
func TestRawBinaryRequestBodyExact(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okJSON(`{"number":2}`)
	ctx := context.Background()
	png := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0x0d, 0xff, 0xfe, 0x80}
	resp, err := w.raw(core.TierHTTP, reach.Input{Method: "POST", Path: "/repos/acme/api/issues", Body: png, ContentType: "image/png"})
	if err != nil || resp.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("call: %+v %v", resp, err)
	}
	a, err := w.approvals.Get(ctx, w.wsp, resp.Approval.ID)
	sum := sha256.Sum256(png)
	if err != nil || !strings.Contains(a.Preview.Text, fmt.Sprintf("[binary body: image/png, %d bytes, sha256 %x]", len(png), sum)) {
		t.Fatalf("approval %+v %v", a, err)
	}
	other := w.principal()
	other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(ctx, other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.p.ExecuteApproved(ctx, w.wsp, resp.Approval.ID); err != nil {
		t.Fatal(err)
	}
	req := w.router.Requests[0]
	if !bytes.Equal(req.Body, png) {
		t.Fatalf("body %x", req.Body)
	}
	h := req.Exec.GetHttp()
	hdr := http.Header{}
	for _, x := range h.GetHeaders() {
		hdr.Add(x.GetName(), x.GetValue())
	}
	if hdr.Get("Content-Type") != "image/png" {
		t.Fatalf("headers %v", hdr)
	}
	want, err := grant.RequestHash(h.GetMethod(), h.GetUrl(), hdr, png)
	if err != nil || !bytes.Equal(w.grantOf(0).Act.RH, want) {
		t.Fatalf("rh %x, want %x (%v)", w.grantOf(0).Act.RH, want, err)
	}
}
