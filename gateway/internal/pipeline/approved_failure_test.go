package pipeline_test

import (
	"context"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/grant"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// An approved call that fails at execution keeps its error code and a value-free reason on the approval, so approvals
// show and wait can say why, not only "failed".
func TestApprovedCallFailureKeepsReason(t *testing.T) {
	w := newWorld(t)
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
			Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalCeilingDenied}}, nil
	}
	resp, err := w.call("github.issue.comment.create", map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"})
	if err != nil {
		t.Fatal(err)
	}
	id := resp.Approval.ID
	other := w.principal()
	other.ID = "usr_approver"
	other.Chain.IDs = []core.PrincipalID{"usr_approver"}
	ctx := context.Background()
	if _, err := w.approvals.Decide(ctx, other, core.DecisionInput{IDs: []core.ApprovalID{id},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.p.ExecuteApproved(ctx, w.wsp, id); err == nil {
		t.Fatal("executed")
	}
	a, _ := w.approvals.Get(ctx, w.wsp, id)
	if a.Status != core.ApprovalFailed || a.Result == nil {
		t.Fatalf("approval %+v", a)
	}
	if a.Result.Code != string(problem.BrokerRefused) || !strings.Contains(a.Result.Summary, grant.RefusalCeilingDenied) {
		t.Fatalf("result %+v: want broker_refused with the refusal in the summary", a.Result)
	}
}
