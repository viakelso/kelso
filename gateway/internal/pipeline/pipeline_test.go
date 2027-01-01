package pipeline_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

var repoIn = map[string]any{"owner": "acme", "name": "api"}

func okRepo(req core.ExecRequest) (core.ExecResult, error) {
	body := []byte(`{"full_name":"acme/api","name":"api","owner":{"login":"acme"},"private":false,"default_branch":"main"}`)
	return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
		Http: &brokerv1.HttpResponse{Status: 200, BodySize: uint64(len(body))}}, Body: body}, nil
}

// isSubsequence reports whether steps appear in pipeline.Order's order, each at most once.
func inOrder(steps []pipeline.Step) bool {
	last := -1
	for _, s := range steps {
		i := slices.Index(pipeline.Order, s)
		if i <= last {
			return false
		}
		last = i
	}
	return true
}

func TestAllowedReadRunsEveryStepInOrder(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okRepo
	resp, err := w.call("github.repo.get", repoIn)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != pipeline.StatusOK || !strings.Contains(string(resp.Output), `"full_name":"acme/api"`) {
		t.Fatalf("response %+v %s", resp, resp.Output)
	}
	want := []pipeline.Step{"authenticate", "resolve", "describe", "outbound", "decide", "execute", "shape", "screen",
		"wrap", "log", "emit"}
	if got := w.stepsOf(resp.Call); !slices.Equal(got, want) {
		t.Fatalf("steps %v, want %v", got, want)
	}
	es := w.audit.Entries()
	if len(es) != 1 || es[0].Kind != core.AuditCall || es[0].Event != "call.completed" {
		t.Fatalf("audit %+v", es)
	}
	f := es[0].Fields
	for _, k := range []string{"call", "chain", "connection", "op", "summary", "decision", "grant", "broker", "result", "screening"} {
		if _, ok := f[k]; !ok {
			t.Errorf("call entry lacks %q: %v", k, f)
		}
	}
	if f["op"] != "github.repo.get@1" || f["call"] != string(resp.Call) || f["access"] != "fam_root" {
		t.Errorf("entry %v", f)
	}
}

func TestGrantBindsTheSentRequest(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okRepo
	resp, err := w.call("github.repo.get", repoIn)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.router.Requests) != 1 {
		t.Fatalf("broker saw %d requests", len(w.router.Requests))
	}
	req := w.router.Requests[0]
	ks := grant.Keyset{V: 1, Wsp: string(w.wsp), Keys: []grant.KeysetKey{{Kid: w.signer.kid, Alg: grant.AlgEd25519, Pub: w.pub}}}
	g, err := grant.Verify(req.Exec.GetGrant(), ks)
	if err != nil {
		t.Fatal(err)
	}
	h := req.Exec.GetHttp()
	header := http.Header{}
	for _, kv := range h.GetHeaders() {
		header.Add(kv.GetName(), kv.GetValue())
	}
	rh, err := grant.RequestHash(h.GetMethod(), h.GetUrl(), header, req.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(g.Act.RH, rh) {
		t.Fatal("grant rh does not match the request the broker received")
	}
	if !bytes.Equal(g.Act.DH, resp.DH[:]) || g.Aud != string(w.router.Broker) || g.Wsp != string(w.wsp) ||
		g.Call != string(resp.Call) || g.Con != string(w.conn.Ref.ID) || g.Act.Op != "github.repo.get@1" ||
		g.Cls.Kind != "read" || g.Chain.Root != string(w.user) || g.Exp-g.Iat > grant.MaxLifetimeSeconds {
		t.Fatalf("grant %+v", g)
	}
	if h.GetUrl() != "https://api.github.com/repos/acme/api" || h.GetMethod() != "GET" || h.GetCredentialSlot() != "default" {
		t.Fatalf("request %v %v", h.GetMethod(), h.GetUrl())
	}
}

func TestWriteIsHeldWithBindingAndRH(t *testing.T) {
	w := newWorld(t)
	body := canary.GitHubPAT("preview") // a secret in the written text must not reach the preview
	resp, err := w.call("github.issue.comment.create", map[string]any{"owner": "acme", "name": "api", "number": 7,
		"body": "LGTM " + body})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != pipeline.StatusApprovalRequired || resp.Approval == nil {
		t.Fatalf("status %v", resp.Status)
	}
	if len(w.router.Requests) != 0 {
		t.Fatal("a held call reached the broker")
	}
	got := w.stepsOf(resp.Call)
	if !slices.Equal(got, []pipeline.Step{"authenticate", "resolve", "describe", "outbound", "decide", "approve"}) {
		t.Fatalf("steps %v", got)
	}
	a, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a.Bind["owner"] != "acme" || a.Bind["name"] != "api" || a.Bind["number"] != "7" {
		t.Fatalf("bind %v", a.Bind)
	}
	if !strings.Contains(a.Preview.After, "LGTM") {
		t.Fatalf("preview %+v", a.Preview)
	}
}

// The fake filter drops canaries the way the real one drops secrets, so the test checks the preview went through it.
func TestPreviewGoesThroughTheFilter(t *testing.T) {
	w := newWorld(t)
	w.filter.Func = func(_ screen.Connection, _ screen.Op, _ screen.FieldMap, out []byte) (screen.FilteredOutput, screen.Screening) {
		return screen.FilteredOutput{JSON: []byte(strings.ReplaceAll(string(out), "KELSOCANARY", "[kelso:secret]"))},
			screen.Screening{Pipeline: "test"}
	}
	resp, err := w.call("github.issue.comment.create", map[string]any{"owner": "acme", "name": "api", "number": 7,
		"body": "see " + canary.GitHubPAT("preview")})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if strings.Contains(a.Preview.After, "KELSOCANARY") {
		t.Fatal("the preview kept a secret the filter removes")
	}
}

func TestRefusalsAreTypedAndLogged(t *testing.T) {
	cases := []struct {
		name string
		op   string
		in   any
		prep func(w *world)
		code problem.Code
		step pipeline.Step
	}{
		{"unknown op", "github.nope.get", repoIn, nil, problem.NotFound, pipeline.StepResolve},
		{"bad op ref", "github.repo.get@x", repoIn, nil, problem.InvalidInput, pipeline.StepResolve},
		{"invalid input", "github.repo.get", map[string]any{"owner": "ACME!"}, nil, problem.InvalidInput, pipeline.StepDescribe},
		{"deny", "github.repo.get", repoIn, func(w *world) {
			w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
				return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-github"}, DenyCode: "policy_denied"}
			}
		}, problem.PolicyDenied, pipeline.StepDecide},
		{"floor deny", "github.repo.get", repoIn, func(w *world) {
			w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
				return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"floor.unknown_write"}, DenyCode: "floor_denied"}
			}
		}, problem.FloorDenied, pipeline.StepDecide},
		{"policy unreadable, database busy", "github.repo.get", repoIn, func(w *world) {
			w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
				return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"policy.unavailable"}, DenyCode: "transient"}
			}
		}, problem.Transient, pipeline.StepDecide},
		{"broker refuses", "github.repo.get", repoIn, func(w *world) {
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
					Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalCeilingDenied}}, nil
			}
		}, problem.BrokerRefused, pipeline.StepExecute},
		{"unknown outcome", "github.repo.get", repoIn, func(w *world) {
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
					Status: brokerv1.ExecResult_UNKNOWN_OUTCOME}}, nil
			}
		}, problem.UnknownOutcome, pipeline.StepExecute},
		{"no broker", "github.repo.get", repoIn, func(w *world) { w.router.Broker = "" }, problem.BrokerUnavailable, pipeline.StepExecute},
		{"service 404", "github.repo.get", repoIn, func(w *world) {
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
					Http: &brokerv1.HttpResponse{Status: 404}}, Body: []byte(`{"message":"Not Found"}`)}, nil
			}
		}, problem.NotFound, pipeline.StepExecute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			if tc.prep != nil {
				tc.prep(w)
			}
			_, err := w.call(tc.op, tc.in)
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != tc.code {
				t.Fatalf("error %v, want %s", err, tc.code)
			}
			if ke.Call == "" {
				t.Fatal("refusal without a call id")
			}
			if tc.code == problem.Transient && ke.RetryAfter != core.BusyRetryAfter {
				t.Fatalf("retry after %s", ke.RetryAfter)
			}
			es := w.audit.Entries()
			if len(es) != 1 {
				t.Fatalf("%d audit entries", len(es))
			}
			ref, _ := es[0].Fields["refusal"].(map[string]any)
			if ref["code"] != string(tc.code) || ref["step"] != string(tc.step) || es[0].Fields["call"] != ke.Call {
				t.Fatalf("entry %+v", es[0])
			}
			// The log names the place that refused, for those a limit refused and no other.
			layer := map[string]any{"deny": "workspace", "floor deny": "protection", "broker refuses": "broker"}[tc.name]
			if ref["layer"] != layer {
				t.Fatalf("the entry says %v refused, want %v", ref["layer"], layer)
			}
			last := w.stepsOf(core.CallID(ke.Call))
			if got := last[len(last)-1]; got != tc.step && (tc.step != pipeline.StepExecute || got != pipeline.StepLog) {
				t.Fatalf("stopped at %v, want %s", last, tc.step)
			}
		})
	}
}

// A refused call is logged also when its caller hung up before the entry was written.
func TestRefusalIsLoggedWhenTheCallerIsGone(t *testing.T) {
	w := newWorld(t)
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		leave()
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-github"}, DenyCode: "policy_denied"}
	}
	in, err := json.Marshal(repoIn)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.p.Call(ctx, pipeline.CallRequest{Principal: w.principal(), Connection: "work-github", Op: "github.repo.get", Input: in})
	if es := w.audit.Entries(); kelso.CodeOf(err) != problem.PolicyDenied || len(es) != 1 || es[0].Event != "call.refused" || es[0].Fields["access"] != "fam_root" {
		t.Fatalf("%v, entries %+v", err, es)
	}
}

// A call that failed before anything was sent is logged as a refusal, though it reached the execution: it doesn't wait
// for, or take, the turns of the entries of calls that ran.
func TestAFailureBeforeSendingTakesNoTurnOfWhatRan(t *testing.T) {
	w := newWorld(t)
	w.router.Broker = ""
	free, held := make(chan struct{}), make(chan struct{})
	var writes sync.WaitGroup
	for range 2 { // all turns of what ran
		writes.Go(func() {
			_ = audit.Ran(context.Background(), w.wsp, core.AuditCall, func(context.Context) error {
				held <- struct{}{}
				<-free
				return nil
			})
		})
		<-held
	}
	defer writes.Wait()
	defer close(free)
	done := make(chan error, 1)
	go func() {
		_, err := w.call("github.repo.get", repoIn)
		done <- err
	}()
	select {
	case err := <-done:
		if es := w.audit.Entries(); kelso.CodeOf(err) != problem.BrokerUnavailable || len(es) != 1 || es[0].Event != "call.refused" {
			t.Fatalf("%v, entries %+v", err, es)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the refusal waits for the entries of calls that ran")
	}
}

func TestScopeIsCheckedForTheOpKind(t *testing.T) {
	w := newWorld(t)
	b, _ := json.Marshal(map[string]any{"owner": "acme", "name": "api", "number": 1, "body": "x"})
	_, err := w.p.Call(context.Background(), pipeline.CallRequest{Principal: w.principal(core.ScopeOpsRead),
		Connection: "work-github", Op: "github.issue.comment.create", Input: b})
	if kelso.CodeOf(err) != problem.InsufficientScope {
		t.Fatalf("err %v", err)
	}
}

// An op kind other than read and write (which manifest lint rejects today) needs ops:write: the pipeline fails
// closed, as MCP does.
func TestUnknownOpKindNeedsWrite(t *testing.T) {
	w := newWorldWith(t, nil, func(m *manifest.Manifest) {
		for i := range m.Ops {
			if m.Ops[i].ID == "github.repo.get" {
				m.Ops[i].Kind = "admin"
			}
		}
	})
	b, _ := json.Marshal(map[string]any{"owner": "acme", "name": "api"})
	_, err := w.p.Call(context.Background(), pipeline.CallRequest{Principal: w.principal(core.ScopeOpsRead),
		Connection: "work-github", Op: "github.repo.get", Input: b})
	if kelso.CodeOf(err) != problem.InsufficientScope {
		t.Fatalf("err %v", err)
	}
}

func TestDryRunCreatesNoApproval(t *testing.T) {
	w := newWorld(t)
	b, _ := json.Marshal(map[string]any{"owner": "acme", "name": "api", "number": 1, "body": "x"})
	resp, err := w.p.Call(context.Background(), pipeline.CallRequest{Principal: w.principal(),
		Connection: "work-github", Op: "github.issue.comment.create", Input: b, DryRun: true})
	if err != nil || resp.Status != pipeline.StatusDryRun || resp.Decision.Outcome != core.OutcomeAsk {
		t.Fatalf("resp %+v err %v", resp, err)
	}
	if list, _, _ := w.approvals.List(context.Background(), w.principal(), core.ApprovalFilter{}); len(list) != 0 {
		t.Fatal("dry run created an approval")
	}
	// The write's repo_id lookup (a declared read of github.repo.get) is its own entry, before the call's.
	if es := w.audit.Entries(); len(es) != 2 || es[0].Event != "call.read" || es[1].Event != "call.dry_run" {
		t.Fatalf("audit %+v", es)
	}
}

func TestApprovedCallExecutesOnce(t *testing.T) {
	w := newWorld(t)
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		body := []byte(`{"id":1,"body":"LGTM","user":{"login":"acme"},"html_url":"https://github.com/acme/api/issues/7#c1","created_at":"2026-01-01T00:00:00Z"}`)
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 201}}, Body: body}, nil
	}
	resp, err := w.call("github.issue.comment.create", map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"})
	if err != nil {
		t.Fatal(err)
	}
	id := resp.Approval.ID
	other := w.principal()
	other.ID = "usr_approver"
	other.Chain.IDs = []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(context.Background(), other, core.DecisionInput{IDs: []core.ApprovalID{id},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	done, err := w.p.ExecuteApproved(ctx, w.wsp, id)
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != pipeline.StatusOK || len(w.router.Requests) != 1 {
		t.Fatalf("status %v requests %d", done.Status, len(w.router.Requests))
	}
	if _, err := w.p.ExecuteApproved(ctx, w.wsp, id); kelso.CodeOf(err) != problem.ApprovalClosed {
		t.Fatalf("second execution: %v", err)
	}
	if len(w.router.Requests) != 1 {
		t.Fatal("executed twice")
	}
	a, _ := w.approvals.Get(ctx, w.wsp, id)
	if a.Status != core.ApprovalExecuted {
		t.Fatalf("status %v", a.Status)
	}
	got, _, ok := w.results.Take(w.wsp, id)
	if !ok || got.Call != resp.Call {
		t.Fatalf("result %+v %v", got, ok)
	}
	// the grant of an approved call carries the held call's id and dh
	ks := grant.Keyset{V: 1, Wsp: string(w.wsp), Keys: []grant.KeysetKey{{Kid: w.signer.kid, Alg: grant.AlgEd25519, Pub: w.pub}}}
	g, err := grant.Verify(w.router.Requests[0].Exec.GetGrant(), ks)
	if err != nil || g.Call != string(resp.Call) || !bytes.Equal(g.Act.DH, resp.DH[:]) || g.Cls.Kind != "write" {
		t.Fatalf("grant %+v err %v", g, err)
	}
}

// Property: whatever the policy decides and wherever the call fails, the stages that ran are in the fixed order,
// steps 1–6 always precede any broker request, and every call leaves exactly one audit entry.
func TestStepOrderProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		w := newWorld(t)
		outcome := rapid.SampledFrom([]core.Outcome{core.OutcomeAllow, core.OutcomeAsk, core.OutcomeAskJudge, core.OutcomeDeny}).Draw(rt, "outcome")
		brokerFails := rapid.Bool().Draw(rt, "brokerFails")
		op := rapid.SampledFrom([]string{"github.repo.get", "github.issue.comment.create", "github.issue.get"}).Draw(rt, "op")
		badInput := rapid.Bool().Draw(rt, "badInput")
		w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
			return core.Decision{Outcome: outcome, Rules: []string{"r"}, ExpiresIn: 3600e9}
		}
		var sentAfter []pipeline.Step
		w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			sentAfter = w.allSteps()[0]
			if brokerFails {
				return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "")
			}
			return okRepo(req)
		}
		in := map[string]any{"owner": "acme", "name": "api", "number": 3, "body": "hi"}
		if badInput {
			in["owner"] = "Not Valid!"
		}
		_, _ = w.call(op, in)
		all := w.allSteps()
		if len(all) != 1 {
			rt.Fatalf("%d calls recorded", len(all))
		}
		if !inOrder(all[0]) || all[0][0] != pipeline.StepAuthenticate {
			rt.Fatalf("steps out of order: %v", all[0])
		}
		if sentAfter != nil && !slices.Contains(sentAfter, pipeline.StepDecide) {
			rt.Fatalf("a request was sent before the decision: %v", sentAfter)
		}
		if sentAfter != nil && outcome != core.OutcomeAllow {
			rt.Fatalf("a %s outcome reached the broker", outcome)
		}
		// Declared reads (a write's repo_id lookup) are entries of their own: one per write with a valid input, sent
		// (call.read) when policy allows the requester's github.repo.get, refused (call.read_refused) when not. Besides
		// them, the call leaves exactly one entry.
		calls, sent, refused := 0, 0, 0
		for _, e := range w.audit.Entries() {
			switch e.Event {
			case "call.read":
				sent++
			case "call.read_refused":
				refused++
			default:
				calls++
			}
		}
		if calls != 1 {
			rt.Fatalf("%d audit entries", calls)
		}
		wantReads := 0
		if op == "github.issue.comment.create" && !badInput {
			wantReads = 1
		}
		if sent+refused != wantReads || sent != w.repos.lookupCount() || (wantReads == 1 && (outcome == core.OutcomeAllow) != (sent == 1)) {
			rt.Fatalf("%d read entries, %d refused, %d lookups", sent, refused, w.repos.lookupCount())
		}
	})
}
