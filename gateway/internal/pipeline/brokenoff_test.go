package pipeline_test

import (
	"encoding/json"
	"errors"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tlog"
)

// commentTwice is the comment op as a write of two requests, whose error end alters (nil: as it is).
func commentTwice(end func(error) error) kit.AnyOp {
	op := github.IssueCommentCreate
	once := op.Run
	op.Run = func(ctx kit.Ctx, in github.IssueCommentCreateIn) (github.Comment, error) {
		if _, err := once(ctx, in); err != nil {
			return github.Comment{}, err
		}
		c, err := once(ctx, in)
		if err != nil && end != nil {
			err = end(err)
		}
		return c, err
	}
	return &op
}

// A write whose first request the service answered and whose second one kelso or its broker then stopped may have
// taken effect: the caller must not read a definite failure, whatever stopped it, and write again. The service's own
// refusal and an op's word that nothing was done stay.
func TestWriteBrokenOffBetweenItsRequests(t *testing.T) {
	refuse := func(st brokerv1.ExecResult_Status, code string) func(core.ExecRequest) (core.ExecResult, error) {
		return func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: st, Refusal: code,
				RetryAfterMs: 60000}}, nil
		}
	}
	for name, tc := range map[string]struct {
		second func(core.ExecRequest) (core.ExecResult, error) // nil: signing the second request fails
		end    func(error) error
		code   problem.Code
		cause  problem.Code
		last   string // the outcome reconciliation expects of the last grant's receipt
	}{
		"signing fails": {nil, nil, problem.UnknownOutcome, problem.Internal, "ok"},
		"no broker": {func(core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "")
		}, nil, problem.UnknownOutcome, problem.BrokerUnavailable, "ok"},
		"the broker refuses": {refuse(brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied), nil,
			problem.UnknownOutcome, problem.BrokerRefused, "refused"},
		"the broker's rate": {refuse(brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited), nil,
			problem.UnknownOutcome, problem.RateLimited, "refused"},
		"the broker fails": {refuse(brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError), nil,
			problem.UnknownOutcome, problem.Transient, "failed"},
		"the op hides the cause": {nil, func(error) error {
			return &kit.CallError{Code: problem.Conflict, Reason: "the second comment"}
		}, problem.UnknownOutcome, problem.Conflict, "ok"},
		"the op found nothing done": {nil, kit.NotDone, problem.Internal, "", "ok"},
		"the service refuses": {func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
				Http: &brokerv1.HttpResponse{Status: 422}}, Body: []byte(`{}`)}, nil
		}, nil, problem.InvalidInput, "", "ok"},
	} {
		for _, approved := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", approved"}[approved], func(t *testing.T) {
				w := newWorldOps(t, nil, []kit.AnyOp{commentTwice(tc.end)})
				if !approved {
					w.policy.Func = allowAll
				}
				n := 0
				w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
					if n++; n > 1 {
						return tc.second(req)
					}
					w.signer.broken.Store(tc.second == nil)
					return okComment(req)
				}
				resp, err := w.call("github.issue.comment.create", commentIn)
				if approved {
					if err != nil {
						t.Fatal(err)
					}
					_, err = w.approveAndExecute(resp.Approval.ID)
				}
				var ke *kelso.Error
				if !errors.As(err, &ke) || ke.Code != tc.code || !ke.Sent {
					t.Fatalf("got %+v, want %s", err, tc.code)
				}
				if tc.code == problem.UnknownOutcome && ke.RetryAfter != 0 {
					t.Errorf("retry after %v: an unknown outcome invites no retry", ke.RetryAfter)
				}
				if approved {
					want := core.ApprovalFailed
					if tc.code == problem.UnknownOutcome {
						want = core.ApprovalUnknown
					}
					if a, _ := w.approvals.Get(t.Context(), w.wsp, resp.Approval.ID); a.Status != want {
						t.Errorf("approval %s, want %s", a.Status, want)
					}
				}
				var last core.AuditEntry
				for _, e := range w.audit.Entries() {
					if e.Event == "call.failed" {
						last = e
					}
				}
				ref, _ := last.Fields["refusal"].(map[string]any)
				if cause, _ := ref["cause"].(string); cause != string(tc.cause) {
					t.Errorf("refusal %v, want cause %q", ref, tc.cause)
				}
				b, _ := json.Marshal(last.Fields)
				ce, ok := tlog.ParseCallEntry(b)
				if !ok {
					t.Fatalf("entry %s", b)
				}
				if cs := ce.Calls(1); len(cs) == 0 || cs[len(cs)-1].Outcome != tc.last {
					t.Errorf("the entry says %+v of its last grant, want %s: %s", cs, tc.last, b)
				}
			})
		}
	}
}
