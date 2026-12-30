package confirm_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// leaving makes w's calls use a context that ends right before the next decision or spend commits or rolls back, until
// back is called.
func (w *world) leaving() (back func()) {
	was := w.ctx
	ctx, cancel := context.WithCancel(was)
	w.ctx, w.leave = ctx, cancel
	return func() {
		if ctx.Err() == nil {
			w.t.Error("nothing was decided or spent while the caller left")
		}
		cancel()
		w.ctx, w.leave = was, nil
	}
}

// Whoever is refused can't keep it out of the log by hanging up between the rollback and the entry: confirm.failed is
// written for a refused approval decision, for its passkey half and for a refused step-up.
func TestRefusalIsLoggedWhenTheCallerIsGone(t *testing.T) {
	t.Run("upstream decision", func(t *testing.T) {
		w := upstreamWorld(t, opts{})
		a := w.hold("x")
		first, second := w.statement(a.ID), w.statement(a.ID)
		w.clock.Advance(time.Second)
		if err := w.callback(w.confirmAs(w.owner, first.ChallengeID, strong("owner"))); err != nil {
			t.Fatal(err)
		}
		w.clock.Advance(time.Second)
		q := w.confirmAs(w.owner, second.ChallengeID, strong("owner"))
		back := w.leaving()
		err := w.callback(q)
		back()
		w.wantFailure(err, problem.ApprovalClosed, audit.ConfirmFailedApproval)
	})
	t.Run("passkey half", func(t *testing.T) {
		w, key := floorWorld(t)
		a := w.holdFloor("delete it")
		first, second := w.statement(a.ID), w.statement(a.ID)
		for _, id := range []string{first.ChallengeID, second.ChallengeID} {
			if err := w.upstreamHalf(w.owner, id, "owner"); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.passkeyHalf(w.owner, key, first.ChallengeID, first.Challenge[:]); err != nil {
			t.Fatal(err)
		}
		back := w.leaving()
		err := w.passkeyHalf(w.owner, key, second.ChallengeID, second.Challenge[:])
		back()
		w.wantFailure(err, problem.ApprovalClosed, audit.ConfirmFailedFloor)
	})
	t.Run("step-up", func(t *testing.T) {
		w := upstreamWorld(t, opts{})
		ch := w.stepUpChallenge(w.owner, "a")
		_, h := w.stepUpRequest("a")
		back := w.leaving()
		err := w.spendStepUp(w.owner, h, ch.ID)
		back()
		w.wantFailure(err, problem.StepUpRequired, audit.ConfirmFailedUnconfirmed)
	})
}

// A step-up that was spent stays spent when its caller goes away, before the change it was for or while its reuse is
// refused.
func TestSpentStepUpStaysSpentWhenTheCallerIsGone(t *testing.T) {
	w := upstreamWorld(t, opts{})
	ch := w.stepUpChallenge(w.owner, "a")
	_, h := w.stepUpRequest("a")
	if err := w.callback(w.confirmAs(w.owner, string(ch.ID), strong("owner"))); err != nil {
		t.Fatal(err)
	}
	was := w.ctx
	ctx, cancel := context.WithCancel(was)
	w.ctx = ctx
	if err := w.spendStepUp(w.owner, h, ch.ID); err != nil {
		t.Fatal(err)
	}
	cancel()
	w.ctx = was
	back := w.leaving()
	err := w.spendStepUp(w.owner, h, ch.ID)
	back()
	w.wantFailure(err, problem.StepUpRequired, audit.ConfirmFailedReplay)
	w.wantFailure(w.spendStepUp(w.owner, h, ch.ID), problem.StepUpRequired, audit.ConfirmFailedReplay)
}

// A decision whose transaction can't commit takes back all of it: the approval is undecided, and the challenge and the
// provider's token, spent before the failure, count again. Once it commits they are spent for good.
func TestUncommittedDecisionSpendsNothing(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a := w.hold("x")
	st := w.statement(a.ID)
	res, err := w.up.CompleteRequest(w.ctx, w.confirmAs(w.owner, st.ChallengeID, strong("owner")), w.binder)
	if err != nil {
		t.Fatal(err)
	}
	complete := func() error {
		_, err := w.conf.Complete(w.ctx, res, core.ClientInfo{})
		return err
	}
	back := w.leaving()
	err = complete()
	back()
	if err == nil || w.status(a.ID) != core.ApprovalPending || w.confirmStatus(w.owner, st.ChallengeID) != core.ConfirmStatusPending {
		t.Fatalf("the caller left before the commit: %v, approval %s", err, w.status(a.ID))
	}
	if err := complete(); err != nil || w.status(a.ID) != core.ApprovalApproved {
		t.Fatalf("again: %v, approval %s", err, w.status(a.ID))
	}
	if err := complete(); kelso.CodeOf(err) != problem.UpstreamAuthFailed {
		t.Fatalf("a third time: %v", err)
	}
}
