package approvals_test

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
)

// A file handle fetch under its approval is re-decided as the execution is: the approval answers the fetch's ask only
// while every asking rule is one it answered and the approvals still meet the approver rule.
func TestFileFetchHolds(t *testing.T) {
	t.Parallel()
	approvers := core.ApproverSpec{Roles: []string{"approver"}}
	w := newWorld(t)
	c := w.comment("ship it")
	c.spec = approvers
	a := w.hold(c)
	ask := func(spec core.ApproverSpec, rules ...string) core.Decision {
		return core.Decision{Outcome: core.OutcomeAsk, Rules: rules, Approvers: spec}
	}
	// Pending: not yet a handle's approval.
	wantCode(t, w.svc.FileFetchHolds(w.ctx, w.agent, a.ID, ask(approvers, "writes")), problem.PolicyDenied)
	if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
		t.Fatal(err)
	}
	w.policy.Func = asks(approvers, false)
	if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		dec  core.Decision
		want problem.Code
	}{
		{"same rule", ask(approvers, "writes"), ""},
		{"a rule that asks only now", ask(approvers, "writes", "tainted-session"), problem.PolicyDenied},
		{"narrowed to another user", ask(core.ApproverSpec{Users: []core.UserID{w.ownerID}}, "writes"), problem.PolicyDenied},
		{"two people now", ask(core.ApproverSpec{Roles: []string{"approver"}, Min: 2}, "writes"), problem.PolicyDenied},
		{"not an ask", core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"writes"}}, problem.PolicyDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantCode(t, w.svc.FileFetchHolds(w.ctx, w.agent, a.ID, tc.dec), tc.want)
		})
	}
	wantCode(t, w.svc.FileFetchHolds(w.ctx, w.agent, "apr_00000000000000000000000000", ask(approvers, "writes")), problem.NotFound)
	for name, p := range map[string]core.Principal{
		"stopped since": {Workspace: w.wsp, ManagedEpoch: 1},
		"lowered since": {Workspace: w.wsp, ManagedNarrowings: 1},
	} {
		if err := w.svc.FileFetchHolds(w.ctx, p, a.ID, ask(approvers, "writes")); code(err) != problem.PolicyDenied {
			t.Errorf("%s: %v", name, err)
		}
	}
}
