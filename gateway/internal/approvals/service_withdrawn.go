package approvals

import (
	"context"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/appuse"
)

// QuestionsWait reports whether the workspace has service questions open. Much of what withdraws one leaves no entry in the
// workspace's log, so whoever sweeps comes back while there are any.
func (s *Service) QuestionsWait(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
	ids, err := s.openQuestions(ctx, wsp, "", 1)
	return len(ids) > 0, err
}

func (s *Service) openQuestions(ctx context.Context, wsp core.WorkspaceID, after string, limit int32) (ids []string, err error) {
	err = s.tx(ctx, wsp, func(q *store.Queries) (err error) {
		ids, err = q.ServiceQuestionsOpen(ctx, string(wsp), s.now(), after, limit)
		return err
	})
	if err != nil {
		return nil, internal("open service questions", err)
	}
	return ids, nil
}

// cancelWithdrawn cancels the service questions whose answer could never be sent: the requester's access ended, or the agreement to
// this use of the account was withdrawn. The recovery job then ends their calls and frees their place at the broker.
func (s *Service) cancelWithdrawn(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	total := 0
	err := s.withdrawing.Each(ctx, wsp, func(ctx context.Context, after string) ([]string, error) {
		return s.openQuestions(ctx, wsp, after, sweepBatch)
	}, func(ctx context.Context, id string) error {
		rec, _, err := s.load(ctx, wsp, core.ApprovalID(id))
		if err != nil {
			return err
		}
		code, why, err := s.withdrawn(ctx, rec)
		if err != nil || code == "" {
			return err
		}
		err = s.cancelIn(ctx, wsp, rec.id(), "system", "", code, why, core.ApprovalPending, core.ApprovalApproved)
		if kelso.CodeOf(err) == problem.ApprovalClosed { // it ended or runs meanwhile
			return nil
		}
		if err == nil {
			total++
		}
		return err
	})
	return total, err
}

// withdrawn is why the question of rec is over, "" while it isn't. A right, a role or a rule may be given back before the deadline, so
// they only count when the answer is sent.
func (s *Service) withdrawn(ctx context.Context, rec record) (code, why string, err error) {
	switch {
	case rec.row.FamilyID == "":
		_, err = s.userRequester(ctx, rec, s.now())
	case s.cfg.Standing != nil:
		_, err = s.cfg.Standing(ctx, rec.workspace(), core.FamilyID(rec.row.FamilyID))
	}
	switch got := kelso.CodeOf(err); {
	case err == nil, errors.Is(err, core.ErrNothingAllowed):
	case errors.Is(err, kelso.New(problem.UserDisabled, "")): // also as the cause of an access that reaches nothing
		return CodeAccessEnded, "the user the call was made for is disabled", nil
	case got == problem.UserUnknown:
		return CodeAccessEnded, "the user the call was made for was removed", nil
	case problem.TokenRefused(got), got == problem.WorkspaceDeleted: // a workspace that is suspended or stopped may come back
		return CodeAccessEnded, "the access of the one who made the call was removed or has ended", nil
	case got == problem.Internal || got == problem.Transient:
		return "", "", err
	}
	err = s.tx(ctx, rec.workspace(), func(q *store.Queries) error { return consents.Kept(ctx, q, rec.workspace(), rec.origin()) })
	if no := (*kelso.Error)(nil); errors.As(err, &no) && no.Code == problem.UseNotPermitted {
		if no.Reason == string(appuse.NotAuthorizedForConsumer) {
			return CodeConsentGone, "the agreement to this use of the connection's account was withdrawn", nil
		}
		return "", "", nil
	}
	return "", "", err
}
