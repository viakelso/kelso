package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Team approvals (08 Team mode).

// EventReassigned is appended when the leave procedure changes who may decide a pending approval: the user who left
// and how many may decide now.
const EventReassigned = "approval.reassigned"

var _ core.ApprovalReassigner = (*Service)(nil)

// ruleOp reports whether op is held under the two-person rule (Config.RuleOps).
func (s *Service) ruleOp(op string) bool { return slices.Contains(s.cfg.RuleOps, op) }

// resolveFor resolves the users who may decide a call held now: the resolver's users, without the requester's own
// user for a change under the two-person rule (a requester deciding through another of their clients is still the
// requester). Fewer users than the quorum is no_eligible_approver.
func (s *Service) resolveFor(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, op string, chain core.Chain,
	spec core.ApproverSpec) ([]core.UserID, error) {
	users, err := s.cfg.Approvers.Resolve(ctx, wsp, con, spec)
	if err != nil {
		return nil, err
	}
	return eligibleOf(users, s.ruleOp(op), chain, spec)
}

// eligibleOf drops the requester's user from a two-person rule's users and checks the quorum can be met.
func eligibleOf(users []core.UserID, twoPerson bool, chain core.Chain, spec core.ApproverSpec) ([]core.UserID, error) {
	if twoPerson {
		root := core.UserID(chain.Root())
		users = slices.DeleteFunc(slices.Clone(users), func(u core.UserID) bool { return u == root })
	}
	if len(users) == 0 || len(users) < max(1, spec.Min) {
		return nil, errNoApprover("nobody the rule names may decide this call")
	}
	return users, nil
}

// counts reports whether user u's approve decision counts toward rec's quorum: with resolved approvers only while u is
// one of them, so the approval of a member who left no longer counts (ReassignFor); without a resolver every approving
// user counts (the re-decision at claim re-checks them).
func (r record) counts(u string) bool {
	return r.ctx.Rule == nil || slices.Contains(r.spec.Users, core.UserID(u))
}

// approvals counts the distinct users whose approve decisions count toward the quorum: several passkeys or links of
// one user count once.
func (r record) approvals(decs []store.ApprovalDecision) int {
	seen := map[string]bool{}
	for _, d := range decs {
		if d.Verdict == VerdictApprove && r.counts(d.ByPrincipal) {
			seen[d.ByPrincipal] = true
		}
	}
	return len(seen)
}

// pendingReason says why a pending approval isn't approved yet beyond waiting for its first decision: a change under
// the two-person rule waits for a second owner or admin, and an approval with some but not all of its quorum waits
// for more people. The viewer's own reason (Confirmer.Eligible) is added by View.
func (r record) pendingReason(decs []store.ApprovalDecision) core.PendingReason {
	if r.status() != core.ApprovalPending {
		return ""
	}
	n := r.approvals(decs)
	switch {
	case r.ctx.TwoPerson && n < int(r.row.Quorum):
		return core.PendingSecondPersonRequired
	case n > 0 && n < int(r.row.Quorum):
		return core.PendingQuorumIncomplete
	}
	return ""
}

// ReassignFor implements core.ApprovalReassigner for the leave procedure (14 Members leaving): every pending
// approval user may decide is resolved again from its rule, without user, so members who meet the rule now are
// asked and user neither decides nor counts toward its quorum any more. An approval nobody left can meet is cancelled
// with no_eligible_approver. Approvals held without a resolver keep the eligibility by role, which already refuses an
// inactive user.
func (s *Service) ReassignFor(ctx context.Context, wsp core.WorkspaceID, user core.UserID) error {
	if s.cfg.Approvers == nil {
		return nil
	}
	var pending []string
	if err := s.tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		pending, err = q.ApprovalPendingIDs(ctx, string(wsp))
		if err != nil {
			return internal("pending", err)
		}
		return nil
	}); err != nil {
		return err
	}
	// Each approval on its own: one that fails doesn't keep the others from being reassigned (and it fails closed at
	// its claim, where the re-decision re-checks its approvers).
	var errs []error
	for _, id := range pending {
		if err := s.reassign(ctx, wsp, core.ApprovalID(id), user); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// reassign re-resolves one pending approval without user (ReassignFor).
func (s *Service) reassign(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, user core.UserID) error {
	now := s.now()
	changed, cancelled := false, false
	var aud core.Audience
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ApprovalGetForUpdate(ctx, string(wsp), string(id))
		if err != nil {
			return internal("lock approval", err)
		}
		if len(rows) == 0 {
			return nil
		}
		rec, err := decodeRecord(rows[0])
		if err != nil {
			return internal("decode", err)
		}
		if rec.status() != core.ApprovalPending || rec.due(now) || rec.ctx.Rule == nil || !slices.Contains(rec.spec.Users, user) {
			return nil
		}
		aud = rec.audience()
		users, err := resolve(ctx, q, wsp, rec.connection(), *rec.ctx.Rule)
		if err == nil {
			users = slices.DeleteFunc(users, func(u core.UserID) bool { return u == user })
			users, err = eligibleOf(users, rec.ctx.TwoPerson, rec.chain(), *rec.ctx.Rule)
		}
		switch {
		case kelso.CodeOf(err) == problem.NoEligibleApprover:
			cancelled = true
			if err := s.end(ctx, q, rec, core.ApprovalCancelled, string(problem.NoEligibleApprover),
				"nobody the rule names may decide it after a member left", now); err != nil {
				return err
			}
			return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditApproval, Event: EventCancelled,
				Time: now, Fields: rec.logged(map[string]any{"approval": string(id), "by": "system", "reason": string(problem.NoEligibleApprover),
					"left": string(user), "op": rec.row.Op, "connection": string(rec.connection()), "call": rec.row.CallID})})
		case err != nil:
			return err
		}
		spec := rec.spec
		spec.Users = users
		specJ, err := json.Marshal(spec)
		if err != nil {
			return internal("encode approvers", err)
		}
		if n, err := q.ApprovalSetApprovers(ctx, specJ, string(wsp), string(id)); err != nil || n != 1 {
			return internal("set approvers", errorOr(err, "no row"))
		}
		changed = true
		return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditApproval, Event: EventReassigned,
			Time: now, Fields: rec.logged(map[string]any{"approval": string(id), "left": string(user), "approvers": len(users),
				"op": rec.row.Op, "connection": string(rec.connection())})})
	})
	if err != nil {
		return err
	}
	if changed || cancelled {
		s.notify(id)
	}
	if cancelled {
		s.emit(ctx, wsp, aud, SystemCancelled, id, map[string]any{"by": "system"})
	}
	return nil
}

// viewerReason is the pending reason of an approval the viewer may decide but can't confirm yet in the workspace's
// method (Confirmer.Eligible: a floor action without the passkey floor_passkey asks for).
func (s *Service) viewerReason(ctx context.Context, d Decider, a *core.Approval) {
	if s.cfg.Confirmer == nil || a.Status != core.ApprovalPending {
		return
	}
	ok, why, err := s.cfg.Confirmer.Eligible(ctx, a.Workspace, d.User, core.ConfirmApproval, string(a.ID))
	if err == nil && !ok && why != "" {
		a.PendingReason = why
	}
}

// stillResolved checks, for an approval whose approvers were resolved when it was held, that the decider would be
// resolved for it now too: a member demoted or disabled since doesn't approve it (not_found, as for anyone else who may
// not decide it). The claim's re-decision checks the approvals again; this keeps a status of approved from showing for
// approvals it would fail. Decide calls it before the decision's transaction, so it takes no second connection under
// the approval's lock.
func (s *Service) stillResolved(ctx context.Context, dec Decider, id core.ApprovalID) error {
	if s.cfg.Approvers == nil {
		return nil
	}
	rec, _, err := s.load(ctx, dec.Principal.Workspace, id)
	if err != nil {
		return err
	}
	return s.resolvedNow(ctx, nil, dec, rec)
}

// resolvedNow is stillResolved for rec; with q (a decision inside the caller's transaction, DecideUpstream) the
// approval service's own resolver resolves in it.
func (s *Service) resolvedNow(ctx context.Context, q *store.Queries, dec Decider, rec record) error {
	if s.cfg.Approvers == nil || rec.ctx.Rule == nil {
		return nil
	}
	con, op, rule := core.ConnectionID(rec.connection()), rec.row.Op, *rec.ctx.Rule
	var users []core.UserID
	var err error
	if _, own := s.cfg.Approvers.(*Resolver); own && q != nil {
		if users, err = resolve(ctx, q, rec.workspace(), con, rule); err == nil {
			users, err = eligibleOf(users, s.ruleOp(op), rec.chain(), rule)
		}
	} else {
		users, err = s.resolveFor(ctx, rec.workspace(), con, op, rec.chain(), rule)
	}
	var ke *kelso.Error
	switch {
	case kelso.CodeOf(err) == problem.NoEligibleApprover || err == nil && !slices.Contains(users, dec.User):
		return kelso.New(problem.NotFound, "approval")
	case err != nil && !errors.As(err, &ke):
		return internal("resolve approvers", err)
	}
	return err
}
