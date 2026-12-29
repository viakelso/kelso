package approvals_test

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
)

// The approver resolver: the users it names when the call is held are the deciders, whatever the spec's roles say; with
// no eligible user the call isn't held.
func TestApproverResolverHook(t *testing.T) {
	w := newWorld(t)
	m := &fakes.Membership{Owners: map[core.ConnectionID]core.UserID{w.con: w.aliceID}}
	w.svc = w.service(approvals.Config{Approvers: &fakes.ApproverResolver{Membership: m}})
	c := w.comment("hello")
	c.spec = core.ApproverSpec{Roles: []string{"owner"}}
	a := w.hold(c)
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("the owner role decided a personal connection's approval: %v", err)
	}
	if got, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("the connection's owner: %+v %v", got, err)
	}
	w.svc = w.service(approvals.Config{Approvers: &fakes.ApproverResolver{}})
	c.spec = core.ApproverSpec{}
	if _, err := w.svc.Hold(w.ctx, w.holdRequest(c)); kelso.CodeOf(err) != problem.NoEligibleApprover {
		t.Fatalf("no eligible approver: %v", err)
	}
}

// The passkey directory: evidence is verified with the key the directory returns for the workspace, and a passkey it
// doesn't return for this workspace is refused.
func TestPasskeyDirectoryHook(t *testing.T) {
	w := newWorld(t)
	w.svc = w.service(approvals.Config{Directory: &fakes.PasskeyDirectory{}})
	a := w.hold(w.comment("hello"))
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err == nil {
		t.Fatal("a passkey the directory doesn't reach decided")
	}
}

// The passkey approval challenge lives in confirm_challenges (purpose approval, method passkey, the statement's
// challenge as its bound value, for the user and principal that built it); a challenge whose method is no longer the
// passkey (a method switch) doesn't confirm, and a spent one confirms nothing else.
func TestApprovalChallengeIsAConfirmChallenge(t *testing.T) {
	w := newWorld(t)
	a := w.hold(w.comment("hello"))
	in, sts, err := w.sign(w.owner, w.ownerKey, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	var ch store.ConfirmChallenge
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		var err error
		ch, err = q.ConfirmGet(w.ctx, string(w.wsp), sts.ChallengeID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if ch.Purpose != "approval" || ch.Method != "passkey" || ch.Reference != string(a.ID) ||
		!bytes.Equal(ch.BoundHash, sts.Challenge[:]) || !bytes.Equal(ch.Challenge, sts.Challenge[:]) ||
		ch.UserID == nil || *ch.UserID != string(w.ownerID) || ch.PrincipalID == nil || *ch.PrincipalID != string(w.owner.ID) {
		t.Fatalf("challenge row: %+v", ch)
	}
	w.exec(fmt.Sprintf(`UPDATE confirm_challenges SET method = 'upstream' WHERE workspace_id = '%s' AND id = '%s'`, w.wsp, sts.ChallengeID))
	if _, err := w.svc.Decide(w.ctx, w.owner, in); kelso.CodeOf(err) != problem.ApprovalClosed {
		t.Fatalf("a challenge of another method confirmed: %v", err)
	}
	w.exec(fmt.Sprintf(`UPDATE confirm_challenges SET method = 'passkey' WHERE workspace_id = '%s' AND id = '%s'`, w.wsp, sts.ChallengeID))
	if got, err := w.svc.Decide(w.ctx, w.owner, in); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("approve: %+v %v", got, err)
	}
	if _, err := w.svc.Decide(w.ctx, w.owner, in); kelso.CodeOf(err) != problem.ApprovalClosed {
		t.Fatalf("a spent challenge confirmed again: %v", err)
	}
}

// The confirmer: a statement's challenge comes from it, and the decision spends it there, so a challenge it hasn't
// confirmed doesn't approve.
func TestConfirmerHook(t *testing.T) {
	w := newWorld(t)
	f := &fakes.Confirmer{Clock: w.clock}
	w.svc = w.service(approvals.Config{Confirmer: f})
	a := w.hold(w.comment("hello"))
	in, sts, err := w.sign(w.owner, w.ownerKey, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sts.ChallengeID, string(ids.PrefixConfirmChallenge)) {
		t.Fatalf("challenge id %q", sts.ChallengeID)
	}
	if _, err := w.svc.Decide(w.ctx, w.owner, in); err == nil {
		t.Fatal("a challenge the confirmer didn't confirm approved")
	}
	f.Confirm(core.ConfirmChallengeID(sts.ChallengeID), core.ConfirmEvidence{Kind: evidence.KindWebAuthn, User: w.ownerID})
	if got, err := w.svc.Decide(w.ctx, w.owner, in); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("approve after confirmation: %+v %v", got, err)
	}
}

// verifierFunc is an EvidenceVerifier from a function.
type verifierFunc func(p core.Principal, st, challenge []byte, set evidence.DecisionEvidence) ([]core.ConfirmEvidence, error)

func (f verifierFunc) Verify(_ context.Context, p core.Principal, st, challenge []byte, set evidence.DecisionEvidence) ([]core.ConfirmEvidence, error) {
	return f(p, st, challenge, set)
}

// The evidence verifier: a decision's evidence set goes through it, with the statement and its challenge; what it
// refuses doesn't approve and leaves the challenge unspent.
func TestEvidenceVerifierHook(t *testing.T) {
	w := newWorld(t)
	var seen evidence.DecisionEvidence
	refuse := true
	w.svc = w.service(approvals.Config{Verifier: verifierFunc(func(p core.Principal, st, challenge []byte, set evidence.DecisionEvidence) ([]core.ConfirmEvidence, error) {
		seen = set
		if p.ID != w.owner.ID || !bytes.Equal(challenge, evidence.Challenge(st)) {
			return nil, kelso.New(problem.Internal, "wrong arguments")
		}
		if refuse {
			return nil, kelso.New(problem.FloorPasskeyRequired, "")
		}
		return []core.ConfirmEvidence{{Kind: evidence.KindWebAuthn, User: w.ownerID}}, nil
	})})
	a := w.hold(w.comment("hello"))
	in, _, err := w.sign(w.owner, w.ownerKey, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Decide(w.ctx, w.owner, in); kelso.CodeOf(err) != problem.FloorPasskeyRequired {
		t.Fatalf("the verifier's refusal: %v", err)
	}
	if len(seen) != 1 || seen[0].Kind() != evidence.KindWebAuthn {
		t.Fatalf("evidence set %+v", seen)
	}
	refuse = false
	if got, err := w.svc.Decide(w.ctx, w.owner, in); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("approve: %+v %v", got, err)
	}
}
