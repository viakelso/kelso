package fakes

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/keywrap"
)

func TestKeyWrapper(t *testing.T) {
	ctx := context.Background()
	k := NewKeyWrapper()
	ref, err := k.Current(ctx, "wsp_a", keywrap.PurposeData)
	if err != nil {
		t.Fatal(err)
	}
	w, err := k.Wrap(ctx, ref, []byte("dek"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Unwrap(ctx, w, []byte("other")); !errors.Is(err, keywrap.ErrUnwrap) {
		t.Fatalf("unwrap with other aad: %v", err)
	}
	if got, err := k.Unwrap(ctx, w, []byte("aad")); err != nil || string(got) != "dek" {
		t.Fatalf("unwrap: %q %v", got, err)
	}
	sref, _ := k.Current(ctx, "wsp_a", keywrap.PurposeGrantSign)
	sig, _ := k.Sign(ctx, sref, []byte("m"))
	pub, _ := k.Public(ctx, sref)
	if !ed25519.Verify(pub.(ed25519.PublicKey), []byte("m"), sig) {
		t.Fatal("signature does not verify")
	}
	_ = k.Disable(ctx, "wsp_a")
	if _, err := k.Unwrap(ctx, w, []byte("aad")); !errors.Is(err, keywrap.ErrDisabled) {
		t.Fatalf("disabled workspace: %v", err)
	}
}

func TestApprovalExactlyOnce(t *testing.T) {
	ctx := context.Background()
	s := &ApprovalService{Clock: NewClock(time.Unix(1_800_000_000, 0))}
	owner := core.Principal{Workspace: "wsp_a", ID: "usr_owner", Chain: core.Chain{IDs: []core.PrincipalID{"usr_owner"}}}
	agent := core.Principal{Workspace: "wsp_a", ID: "agt_x", Chain: core.Chain{IDs: []core.PrincipalID{"usr_owner", "agt_x"}}}
	d := core.Descriptor{Workspace: "wsp_a", Principal: agent, Op: &core.OpRef{ID: "github.pull.merge", Kind: "write"}}
	a, err := s.Hold(ctx, core.HoldRequest{Origin: core.OfNoService(), Descriptor: d, DH: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := s.Hold(ctx, core.HoldRequest{Origin: core.OfNoService(), Descriptor: d, DH: [32]byte{1}}); again.ID != a.ID {
		t.Fatal("identical pending request did not join")
	}
	if _, err := s.Decide(ctx, owner, core.DecisionInput{IDs: []core.ApprovalID{a.ID}, Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Claim(ctx, "wsp_a", a.ID); err == nil {
				wins.Add(1)
			} else if kelso.CodeOf(err) != problem.ApprovalClosed {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("claimed %d times", wins.Load())
	}
}

func TestPasskeyServiceStepUpHandOff(t *testing.T) {
	ctx := context.Background()
	clock := NewClock(time.Unix(1_800_000_000, 0))
	owner := core.Principal{Workspace: "wsp_a", ID: "usr_owner", Chain: core.Chain{IDs: []core.PrincipalID{"usr_owner"}}}
	cli := core.Principal{Workspace: "wsp_a", ID: "dev_cli", Chain: core.Chain{IDs: []core.PrincipalID{"usr_owner", "dev_cli"}}}
	browser := owner
	browser.WebSession = "wss_x"
	s := &PasskeyService{Clock: clock, Code: "ABCD2345", Principal: owner}
	if _, err := s.EnrolOptions(ctx, core.EnrolRequest{Code: "WRONG"}, core.ClientInfo{}); err == nil {
		t.Fatal("wrong code accepted")
	}
	agent := core.Principal{Workspace: "wsp_a", ID: "agt_x", Chain: core.Chain{IDs: []core.PrincipalID{"usr_owner", "dev_cli", "agt_x"}}}
	if _, err := s.StepUpOptions(ctx, agent, core.StepUpRequest{Method: "DELETE", Route: "/v1/me/passkeys/{passkey}"}, [32]byte{1}); err == nil {
		t.Fatal("an agent opened a step-up")
	}
	o, err := s.StepUpOptions(ctx, cli, core.StepUpRequest{Method: "DELETE", Route: "/v1/me/passkeys/{passkey}"}, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	if h, err := s.StepUpHandOff(ctx, browser, o.ChallengeID); err != nil || h.RequestedBy.Via != "cli" || h.Request.Route == "" {
		t.Fatalf("hand-off %+v %v", h, err)
	}
	if _, err := s.StepUpStatus(ctx, owner, o.ChallengeID); err == nil {
		t.Fatal("status for another principal")
	}
	if st, _ := s.StepUpStatus(ctx, cli, o.ChallengeID); st.Status != core.StepUpPending {
		t.Fatalf("status %+v", st)
	}
	if _, err := s.StepUpHandOff(ctx, cli, o.ChallengeID); err == nil {
		t.Fatal("hand-off without a web session")
	}
	if err := s.CompleteStepUpHandOff(ctx, browser, core.StepUpAssertion{ChallengeID: o.ChallengeID, Signature: []byte{1}}, core.ClientInfo{}); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.StepUpStatus(ctx, cli, o.ChallengeID); st.Status != core.StepUpCompleted || st.Assertion == nil {
		t.Fatalf("status %+v", st)
	}
	if err := s.RemovePasskey(ctx, owner, "pk_x", core.StepUp{Assertion: *st(s, cli, o.ChallengeID).Assertion}); err == nil {
		t.Fatal("someone else's step-up spent")
	}
	clock.Advance(core.StepUpTTL)
	if st, _ := s.StepUpStatus(ctx, cli, o.ChallengeID); st.Status != core.StepUpExpired {
		t.Fatalf("status %+v", st)
	}
}

func st(s *PasskeyService, p core.Principal, id string) core.StepUpStatus {
	v, _ := s.StepUpStatus(context.Background(), p, id)
	return v
}
