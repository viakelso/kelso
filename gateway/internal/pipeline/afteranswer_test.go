package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/screen"
)

// goneSession is a taint tracker whose reader session is gone by the time an answer is screened.
type goneSession struct{ core.TaintTracker }

func (goneSession) Observe(context.Context, core.Principal, core.SessionID, *screen.Screening) (core.Taint, error) {
	return "", kelso.New(problem.NotFound, "work session")
}

var commentIn = map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"}

func okComment(req core.ExecRequest) (core.ExecResult, error) {
	body := []byte(`{"id":1,"body":"LGTM","user":{"login":"acme"},"html_url":"https://github.com/acme/api/issues/7#c1","created_at":"2026-01-01T00:00:00Z"}`)
	return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
		Http: &brokerv1.HttpResponse{Status: 201, BodySize: uint64(len(body))}}, Body: body}, nil
}

func allowAll(core.Descriptor, core.DecisionContext) core.Decision {
	return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"allow-all"}}
}

// with is the world's pipeline with its configuration altered.
func (w *world) with(alter func(*pipeline.Config)) *pipeline.Pipeline {
	w.t.Helper()
	cfg := pipeline.Config{Consents: fakes.NoConsents, Catalog: w.cat, Runtime: w.rt, Planner: w.rt, Policy: w.policy, Approvals: w.approvals,
		Filter: w.filter, FieldMaps: w.cat, Audit: w.audit, Results: w.results,
		Tx: func(_ context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) }}
	alter(&cfg)
	p, err := pipeline.New(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

func (w *world) callOn(p *pipeline.Pipeline, op string, input map[string]any) (pipeline.CallResponse, error) {
	w.t.Helper()
	b, err := json.Marshal(input)
	if err != nil {
		w.t.Fatal(err)
	}
	return p.Call(context.Background(), pipeline.CallRequest{Principal: w.principal(), Connection: "work-github",
		Op: op, Input: b})
}

// A step that fails after the service answered never makes its own code the call's result: a write the service
// confirmed would read as one whose target doesn't exist, and be sent again.
func TestFailureAfterTheAnswerIsNotTheResult(t *testing.T) {
	for name, tc := range map[string]struct {
		op     string
		in     map[string]any
		answer func(core.ExecRequest) (core.ExecResult, error)
		http   int
		code   problem.Code
	}{
		"write": {"github.issue.comment.create", commentIn, okComment, 201, problem.UnknownOutcome},
		"read":  {"github.repo.get", repoIn, okRepo, 200, problem.Internal},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.policy.Func = allowAll
			w.router.Func = tc.answer
			var told []pipeline.Step
			p := w.with(func(c *pipeline.Config) {
				c.Taints = goneSession{&fakes.Taints{}}
				c.OnLateError = func(_ core.CallID, s pipeline.Step, err error) {
					if kelso.CodeOf(err) != problem.NotFound {
						t.Errorf("told %v", err)
					}
					told = append(told, s)
				}
			})
			_, err := w.callOn(p, tc.op, tc.in)
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != tc.code || !ke.Sent || ke.Call == "" {
				t.Fatalf("got %+v, want %s", err, tc.code)
			}
			if len(w.router.Requests) != 1 {
				t.Fatalf("%d requests", len(w.router.Requests))
			}
			if len(told) != 1 || told[0] != pipeline.StepScreen {
				t.Fatalf("the operator was told of %v", told)
			}
			es := w.audit.Entries() // the write's lookup of its repository is logged before it
			e := es[len(es)-1]
			if e.Event != "call.failed" || e.Fields["grant"] == nil {
				t.Fatalf("audit %+v", es)
			}
			// "failed" with the answer's status: reconciliation takes the call as answered, as the receipt says.
			res, _ := e.Fields["result"].(map[string]any)
			ref, _ := e.Fields["refusal"].(map[string]any)
			if res["status"] != "failed" || res["http"] != tc.http || ref["code"] != string(tc.code) ||
				ref["step"] != "screen" || ref["cause"] != "not_found" {
				t.Fatalf("result %v refusal %v", res, ref)
			}
		})
	}
}

// An approved write that can't be shown ends its approval as unknown, not as failed: an approver would take failed
// for "nothing happened" and approve it again.
func TestFailureAfterTheAnswerEndsTheApprovalUnknown(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okComment
	p := w.with(func(c *pipeline.Config) { c.Taints = goneSession{&fakes.Taints{}} })
	resp, err := w.callOn(p, "github.issue.comment.create", commentIn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	other := w.principal()
	other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(ctx, other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	request, answered := core.HoldAnswers(ctx, 1) // of the approver, who doesn't wait for the call's answer
	defer answered()
	if _, err := p.ExecuteApproved(request, w.wsp, resp.Approval.ID); kelso.CodeOf(err) != problem.UnknownOutcome {
		t.Fatalf("execute: %v", err)
	}
	if len(w.router.Requests) == 0 || w.router.Held() != 0 {
		t.Fatalf("%d calls, %d answers held by the approver's request", len(w.router.Requests), w.router.Held())
	}
	if a, _ := w.approvals.Get(ctx, w.wsp, resp.Approval.ID); a.Status != core.ApprovalUnknown {
		t.Fatalf("approval %s", a.Status)
	}
}

// A write whose log transaction fails ran all the same: internal would tell the caller to try again.
func TestUnloggedWriteIsUnknown(t *testing.T) {
	w := newWorld(t)
	w.policy.Func = allowAll
	w.router.Func = okComment
	told := 0
	p := w.with(func(c *pipeline.Config) {
		c.Writes = &recordedWrites{err: errors.New("store down")}
		c.OnLateError = func(core.CallID, pipeline.Step, error) { told++ }
	})
	_, err := w.callOn(p, "github.issue.comment.create", commentIn)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.UnknownOutcome || !ke.Sent || told != 1 {
		t.Fatalf("got %+v, told %d", err, told)
	}
}

// The service's own not_found is the answer and stays, for a write as for a read.
func TestServiceNotFoundStays(t *testing.T) {
	for op, in := range map[string]map[string]any{"github.issue.comment.create": commentIn, "github.repo.get": repoIn} {
		w := newWorld(t)
		w.policy.Func = allowAll
		w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
				Http: &brokerv1.HttpResponse{Status: http.StatusNotFound}}, Body: []byte(`{"message":"Not Found"}`)}, nil
		}
		_, err := w.callOn(w.with(func(*pipeline.Config) {}), op, in)
		if kelso.CodeOf(err) != problem.NotFound || !pipeline.Gone(err) {
			t.Fatalf("%s: %v", op, err)
		}
	}
}

// A raw write the service refused did nothing: when its answer can't be shown, the caller isn't sent to look for an
// effect. A 408 and a 5xx refuse nothing.
func TestRefusedRawWriteIsNotUnknown(t *testing.T) {
	for status, want := range map[uint32]problem.Code{
		http.StatusUnprocessableEntity: problem.Internal, http.StatusRequestTimeout: problem.UnknownOutcome,
		http.StatusBadGateway: problem.UnknownOutcome, http.StatusCreated: problem.UnknownOutcome,
	} {
		w := newWorld(t)
		w.policy.Func = allowAll
		w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
				Http: &brokerv1.HttpResponse{Status: status, Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "application/json"}}}},
				Body: []byte(`{"message":"m"}`)}, nil
		}
		p := w.with(func(c *pipeline.Config) {
			c.RawConnections, c.RawClassifier, c.Patterns = w.cat, w.rt, w.patterns
			c.Taints = goneSession{&fakes.Taints{}}
		})
		_, err := p.CallRaw(context.Background(), pipeline.RawCallRequest{Principal: w.principal(core.ScopeOpsWrite, core.ScopeHTTPRaw),
			Connection: "work-github", Tier: core.TierHTTP, Input: reach.Input{Method: "POST", Path: "/repos/acme/api/issues",
				Body: []byte(`{"title":"t"}`), ContentType: "application/json"}})
		if kelso.CodeOf(err) != want || len(w.router.Requests) != 1 {
			t.Errorf("%d: %v after %d requests, want %s", status, err, len(w.router.Requests), want)
		}
	}
}

// An approved call that ran, waited for from another session of the requester that can't take its result: a write is
// unknown_outcome there too, since any other code invites a second one.
func TestResultAnotherSessionCannotTake(t *testing.T) {
	for op, tc := range map[string]struct {
		in     map[string]any
		answer func(core.ExecRequest) (core.ExecResult, error)
		want   problem.Code
	}{
		"github.issue.comment.create": {commentIn, okComment, problem.UnknownOutcome},
		"github.repo.get":             {repoIn, okRepo, problem.Internal},
	} {
		t.Run(op, func(t *testing.T) {
			w := newWorld(t)
			w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
				if d.Op == nil || d.Op.ID != op {
					return allowAll(d, dc) // the write's own lookup
				}
				if dc.Approved {
					return core.Decision{Outcome: core.OutcomeAllow}
				}
				return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
			}
			w.router.Func = tc.answer
			taints := &endedSession{TaintTracker: &fakes.Taints{}}
			p := w.with(func(c *pipeline.Config) { c.Taints = taints })
			resp, err := w.callOn(p, op, tc.in)
			if err != nil || resp.Approval == nil {
				t.Fatalf("not held: %+v %v", resp, err)
			}
			ctx := context.Background()
			other := w.principal()
			other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
			if _, err := w.approvals.Decide(ctx, other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
				Verdict: "approve", Evidence: []byte{1}}); err != nil {
				t.Fatal(err)
			}
			if _, err := p.ExecuteApproved(ctx, w.wsp, resp.Approval.ID); err != nil {
				t.Fatal(err)
			}
			a, err := w.approvals.Get(ctx, w.wsp, resp.Approval.ID)
			if err != nil || a.Status != core.ApprovalExecuted {
				t.Fatalf("approval %s %v", a.Status, err)
			}
			reader := w.principal()
			reader.Session = "ses_ended"
			taints.ended = true
			res, ok := w.results.Look(ctx, w.wsp, reader, a)
			err = res.Err
			var ke *kelso.Error
			if !ok || !errors.As(err, &ke) || ke.Code != tc.want || ke.ReachedService() != kelso.ReachedUnknown {
				t.Fatalf("%v %+v, want %s", ok, err, tc.want)
			}
		})
	}
}

// endedSession is a taint tracker whose sessions can't be raised once ended is set.
type endedSession struct {
	core.TaintTracker
	ended bool
}

func (e *endedSession) Observe(ctx context.Context, p core.Principal, s core.SessionID, sc *screen.Screening) (core.Taint, error) {
	if e.ended {
		return "", kelso.New(problem.NotFound, "work session")
	}
	return e.TaintTracker.Observe(ctx, p, s, sc)
}
