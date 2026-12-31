package approvals

import (
	"context"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// FileFetchHolds is the approval side of a file handle fetch's re-decision (25 Approvals): the handle's approval
// satisfies the fetch's ask only as it would satisfy the execution's (execute.go). The approval is executing or
// executed (its call ran and created the handle), every rule that asks now is one the approval answered (a rule that
// asks only now, say because the session's taint rose, is a new question), and the approvals given still satisfy the
// current approver rule (approvalsHold: roles, the two-person rule, active approvers). It isn't from before the latest stop or
// lowered ceiling, which p, the caller of the fetch, knows. The caller then decides again
// with DecisionContext{Approved: true} and requires allow.
//
// The rule check covers every rule in dec.Rules, which lists every matched rule, not only those that made the
// outcome ask (policy/engine.go). So a new rule that merely matches also refuses the fetch, even when it doesn't
// ask. That fails closed on purpose: the approver saw a decision without it.
//
// A failed check is policy_denied naming the rule; anything else is an internal or not_found error.
func (s *Service) FileFetchHolds(ctx context.Context, p core.Principal, id core.ApprovalID, dec core.Decision) error {
	rec, _, err := s.load(ctx, p.Workspace, id)
	if err != nil {
		return err
	}
	if st := rec.status(); st != core.ApprovalExecuting && st != core.ApprovalExecuted {
		return kelso.New(problem.PolicyDenied, "the approval is "+string(st))
	}
	if _, what := rec.outdated(p); what != "" {
		return kelso.New(problem.PolicyDenied, what+" since the approval")
	}
	if dec.Outcome != core.OutcomeAsk {
		return kelso.New(problem.PolicyDenied, "the decision is "+string(dec.Outcome))
	}
	for _, r := range dec.Rules {
		if !slices.Contains(rec.row.Rules, r) {
			ke := kelso.New(problem.PolicyDenied, "rule "+r+" asks now and the approval did not answer it")
			ke.Rule = r
			return ke
		}
	}
	if err := s.approvalsHold(ctx, rec, dec); err != nil {
		if kelso.CodeOf(err) != problem.PolicyDenied {
			return err
		}
		ke := kelso.New(problem.PolicyDenied, "the approvals no longer satisfy the approver rule ("+
			strings.Join(dec.Rules, ", ")+")")
		if len(dec.Rules) > 0 {
			ke.Rule = dec.Rules[0]
		}
		return ke
	}
	return nil
}
