package approvals

import (
	"context"
	"strings"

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
	same := false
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
	if err := s.tx(ctx, d.Workspace, func(q *store.Queries) (err error) {
		same, err = rec.sameSession(ctx, q, d)
		return err
	}); err != nil || !same {
		return asked, false, err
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
// known account, by the same chain and login, with nothing stopped since. Its session is sameSession's.
func (r record) sameRequester(d core.Descriptor) bool {
	p := d.Principal
	return d.Connection.ID == r.connection() && r.ctx.ReadAccount != "" &&
		d.Connection.AccountKey == r.ctx.ReadAccount && opName(d) == r.row.Op && string(p.Family) == r.row.FamilyID && sameChain(p.Chain, r.chain()) &&
		core.AppID(p.App) == r.ctx.App && p.WebSession == r.ctx.WebSession && p.ManagedEpoch == r.row.ManagedEpoch
}

// sameSession reports whether d comes from the session that rec was held in, or from one that it went on in: an access whose
// sessions follow each other keeps its approvals (05 Going on with a session). Not so for kelso's own operations, which act on
// what belongs to one session, nor in a managed workspace, whose approvals end with the session.
func (r record) sameSession(ctx context.Context, q *store.Queries, d core.Descriptor) (bool, error) {
	held, now := deref(r.row.SessionID), string(d.Session.ID)
	if held == now || held == "" || now == "" || d.Principal.Ceiling != nil || strings.HasPrefix(r.row.Op, core.InternalOpPrefix) {
		return held == now, nil
	}
	ok, err := q.SessionWentOnIn(ctx, now, string(d.Workspace), held)
	if err != nil {
		return false, internal("session", err)
	}
	return ok, nil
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
