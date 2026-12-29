package confirm_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/evidence"
)

// An approval confirmed upstream: the statement's challenge comes from the Confirmer in the upstream method, the
// callback decides it, and the approval.decided entry carries the upstream evidence and the challenge.
func TestUpstreamApprovalIsDecidedAtTheCallback(t *testing.T) {
	w := newWorld(t, opts{})
	w.setMethod(core.ConfirmUpstream, false)
	a := w.hold("ship it")
	sts, err := w.apr.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(time.Second)
	if err := w.callback(w.confirmAs(w.owner, sts.ChallengeID, strong("owner"))); err != nil {
		t.Fatalf("callback: %v", err)
	}
	if st := w.status(a.ID); st != core.ApprovalApproved {
		t.Fatalf("status %s", st)
	}
	// The decided approval is handed to the executor, as a passkey decision is (the approved call runs).
	if len(w.ran) != 1 || w.ran[0] != a.ID {
		t.Fatalf("executed %v, want [%s]", w.ran, a.ID)
	}
	var entry *core.AuditEntry
	for _, e := range w.audit.Entries() {
		if e.Event == audit.EventApprovalDecided {
			entry = &e
		}
	}
	if entry == nil || entry.Fields["challenge"] != sts.ChallengeID || entry.Fields["challenge_created_at"] == "" {
		t.Fatalf("approval.decided %+v", entry)
	}
	set, err := evidence.DecodeDecisionEvidence(entry.Fields["evidence"].([]byte))
	if err != nil || len(set) != 1 || set[0].Upstream == nil || set[0].Upstream.Sub != "owner" ||
		set[0].Upstream.CID != sts.ChallengeID || set[0].Upstream.Who != string(w.ownerID) {
		t.Fatalf("evidence %+v %v", set, err)
	}
}

// An ID token whose nonce was derived for statement A can't approve statement B, a batch, or a step-up: a result the
// relying party accepted for A's round trip, handed to the callback as if it were for another challenge, is refused
// (nonce) and decides nothing.
func TestUpstreamNonceBindsTheStatement(t *testing.T) {
	w := newWorld(t, opts{})
	w.setMethod(core.ConfirmUpstream, false)
	a, b, c := w.hold("first"), w.hold("second"), w.hold("third")
	stA := w.statement(a.ID)
	stB := w.statement(b.ID)
	batch := w.statement(b.ID, c.ID)
	step := w.stepUpChallenge(w.owner, "a")
	w.clock.Advance(time.Second) // after the owner's sign-in, which set the link's last auth_time
	resA, err := w.up.CompleteRequest(w.ctx, w.confirmAs(w.owner, stA.ChallengeID, strong("owner")), w.binder)
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{stB.ChallengeID, batch.ChallengeID, string(step.ID)} {
		forged := resA
		forged.Challenge = core.ConfirmChallengeID(other)
		_, err := w.conf.Complete(w.ctx, forged, core.ClientInfo{})
		w.wantFailure(err, problem.UpstreamAuthFailed, audit.ConfirmFailedNonce)
	}
	for _, id := range []core.ApprovalID{a.ID, b.ID, c.ID} {
		if st := w.status(id); st != core.ApprovalPending {
			t.Fatalf("%s is %s", id, st)
		}
	}
	if st := w.confirmStatus(w.owner, string(step.ID)); st != core.ConfirmStatusPending {
		t.Fatalf("step-up %s", st)
	}
	// A itself still confirms with its own result.
	if _, err := w.conf.Complete(w.ctx, resA, core.ClientInfo{}); err != nil {
		t.Fatal(err)
	}
	if st := w.status(a.ID); st != core.ApprovalApproved {
		t.Fatalf("a is %s", st)
	}
}
