package pipeline_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
)

// A refused write says "no" only when no request of it was sent. A wrong "no" is a write done twice.
func TestRefusedCallSaysWhetherTheServiceWasReached(t *testing.T) {
	allow, deny := core.OutcomeAllow, core.OutcomeDeny
	answer := func(st brokerv1.ExecResult_Status, http uint32) func(core.ExecRequest) (core.ExecResult, error) {
		return func(req core.ExecRequest) (core.ExecResult, error) {
			r := &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: st}
			if http != 0 {
				r.Http = &brokerv1.HttpResponse{Status: http}
			}
			return core.ExecResult{Result: r, Body: []byte(`{"message":"x"}`)}, nil
		}
	}
	for name, tc := range map[string]struct {
		outcome core.Outcome
		answer  func(core.ExecRequest) (core.ExecResult, error)
		code    problem.Code
		want    kelso.Reached
	}{
		"denied": {deny, nil, problem.PolicyDenied, "no"},
		"no broker": {allow, func(core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "")
		}, problem.BrokerUnavailable, "no"},
		"timeout": {allow, func(core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{}, context.DeadlineExceeded
		}, problem.UnknownOutcome, "unknown"},
		"broker failed":       {allow, answer(brokerv1.ExecResult_FAILED, 0), problem.Transient, "unknown"},
		"the service refused": {allow, answer(brokerv1.ExecResult_OK, 404), problem.NotFound, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
				if d.Op.Kind == "read" {
					return core.Decision{Outcome: allow}
				}
				return core.Decision{Outcome: tc.outcome, Rules: []string{"r"}}
			}
			w.router.Func = tc.answer
			_, err := w.call("github.issue.comment.create", map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "x"})
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != tc.code || ke.ReachedService() != tc.want {
				t.Fatalf("%+v, want %s and %s", err, tc.code, tc.want)
			}
		})
	}
}

// wakes is the approval service whose Finish wakes a waiter that reads the result at once.
type wakes struct {
	core.ApprovalService
	read func()
}

func (w wakes) Finish(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) error {
	err := w.ApprovalService.Finish(ctx, wsp, id, r)
	w.read()
	return err
}

func (w wakes) FinishIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) (func(context.Context), error) {
	after, err := w.ApprovalService.FinishIn(ctx, q, wsp, id, r)
	return func(ctx context.Context) { after(ctx); w.read() }, err
}

// The result of an approved kelso.* op that ran and failed says "unknown" from the moment its waiter can read it: kelso
// doesn't follow what the op did. An op with transactions of its own may have committed one before the database was too
// busy for the next, so neither a wait nor a code that means "try again" comes with it.
func TestFailedInternalOpIsUnknownToItsWaiter(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		code problem.Code
	}{
		"refused":       {kelso.New(problem.Conflict, "halfway"), problem.Conflict},
		"busy database": {fmt.Errorf("store: begin: %w", store.ErrBusy), problem.Internal},
		"told to wait":  {&kelso.Error{Code: problem.RateLimited, RetryAfter: time.Second}, problem.RateLimited},
	} {
		t.Run(name, func(t *testing.T) { failedInternalOp(t, tc.err, tc.code) })
	}
}

func failedInternalOp(t *testing.T, opErr error, code problem.Code) {
	t.Helper()
	w := newWorld(t)
	p := w.principal()
	ap, err := w.approvals.Hold(context.Background(), core.HoldRequest{Origin: core.OfNoService(), Call: "call_internal",
		Descriptor: core.Descriptor{Workspace: w.wsp, Tier: core.TierOp, Principal: p, Connection: w.conn.Ref,
			Op: &core.OpRef{ID: "kelso.demo.run", Version: 1, Kind: "write"}},
		Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"r"}}, Input: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	var read kelso.Reached
	w.p = w.with(func(c *pipeline.Config) {
		c.InternalOps = core.InternalOps{"kelso.demo.run@1": fakes.InternalOp(func(core.Approval) ([]byte, error) {
			return nil, opErr
		})}
		c.Approvals = wakes{w.approvals, func() {
			_, rerr, ok := w.results.Take(w.wsp, ap.ID)
			var ke *kelso.Error
			if !ok || !errors.As(rerr, &ke) {
				t.Errorf("the waiter finds %v, %v", rerr, ok)
				return
			}
			read = ke.ReachedService()
			if a := core.AnswerOf(rerr); a.Code != code || a.RetryAfter != 0 {
				t.Errorf("the waiter is told %s, retry after %s", a.Code, a.RetryAfter)
			}
		}}
	})
	if _, err := w.approveAndExecute(ap.ID); kelso.CodeOf(err) != code {
		t.Fatalf("executed: %v", err)
	}
	if read != kelso.ReachedUnknown {
		t.Fatalf("the waiter reads %q", read)
	}
}
