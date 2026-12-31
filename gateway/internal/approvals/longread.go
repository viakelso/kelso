package approvals

import (
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// CoversPage implements core.ApprovalService (39 Rules, filters, taint and approvals).
func (s *Service) CoversPage(ctx context.Context, id core.ApprovalID, d core.Descriptor, asked core.Decision,
	keepTaint bool) (core.Decision, bool, error) {
	if asked.Outcome != core.OutcomeAsk {
		return asked, false, nil
	}
	rec, _, err := s.read(ctx, d.Workspace, id)
	if kelso.CodeOf(err) == problem.NotFound {
		return asked, false, nil
	}
	if err != nil {
		return asked, false, err
	}
	if !rec.ctx.LongRead || rec.ctx.ReadEnded || rec.status() != core.ApprovalExecuted || rec.row.DecidedAt == nil ||
		!s.now().Before(rec.row.DecidedAt.Add(core.LongReadLasts)) || !rec.sameRequester(d) {
		return asked, false, nil
	}
	if err := s.approvalsHold(ctx, rec, asked); err != nil {
		if kelso.CodeOf(err) == problem.PolicyDenied {
			return asked, false, nil // the rule wants other approvers now: they are asked
		}
		return asked, false, err
	}
	dec := s.cfg.Policy.Decide(ctx, d, core.DecisionContext{Approved: true, Latest: true, KeepTaint: keepTaint})
	return dec, dec.Outcome == core.OutcomeAllow, nil
}

// sameRequester reports whether d asks for what rec's requester asked: the same op on the same connection and
// known account, by the same chain in the same session, with nothing stopped since.
func (r record) sameRequester(d core.Descriptor) bool {
	p := d.Principal
	return d.Connection.ID == r.connection() && r.ctx.ReadAccount != "" &&
		d.Connection.AccountKey == r.ctx.ReadAccount && opName(d) == r.row.Op && r.row.SessionID != nil == (d.Session.ID != "") &&
		deref(r.row.SessionID) == string(d.Session.ID) && string(p.Family) == r.row.FamilyID && sameChain(p.Chain, r.chain()) &&
		core.AppID(p.App) == r.ctx.App && p.WebSession == r.ctx.WebSession && p.ManagedEpoch == r.row.ManagedEpoch
}

// EndRead implements core.ApprovalService.
func (s *Service) EndRead(ctx context.Context, q *store.Queries, id core.ApprovalID, p core.Principal) error {
	if ids.Check(ids.PrefixApproval, string(id)) != nil {
		return nil
	}
	if err := q.ApprovalEndRead(ctx, string(p.Workspace), string(id), principalStrings(p.Chain.IDs)); err != nil {
		return internal("end read", err)
	}
	return nil
}
