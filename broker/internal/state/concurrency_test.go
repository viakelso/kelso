package state_test

import (
	"context"
	"errors"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// A probe in flight (a slow upstream) blocks neither NARROW (the emergency brake), nor reports, nor operator
// commands; and the commit after it re-checks what changed meanwhile.
func TestProbeDoesNotHoldStateLock(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a1, a2 := canary.GitHubPAT("slow-1"), canary.GitHubPAT("slow-2")
	e.prober.set(a1, "1001")
	e.prober.set(a2, "1001")
	e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap()))
	e.prober.mu.Lock()
	e.prober.hold, e.prober.entered, e.prober.release = true, make(chan struct{}), make(chan struct{})
	e.prober.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: conA, Slot: "default", Kind: store.KindToken, Secret: []byte(a1)})
		done <- err
	}()
	<-e.prober.entered
	// While the probe waits: disable the connection, report, and let another commit land first.
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		rec, _, _ := e.st.Record(conA)
		rec.Status = brokerlocal.StatusDisabled
		expectOutcome(t, e.narrow(rec), brokerlocal.OutcomeApplied, "")
		if _, err := e.st.Report(); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("NARROW waited for a probe in flight")
	}
	e.prober.mu.Lock()
	e.prober.hold = false
	e.prober.mu.Unlock()
	if _, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: conA, Slot: "default", Kind: store.KindToken, Secret: []byte(a2)}); err != nil {
		t.Fatal(err)
	}
	close(e.prober.release)
	// The slow commit read version 0 before its probe; the slot is at 1 now, so it must not overwrite it.
	if err := <-done; !errors.Is(err, store.ErrVersionConflict) {
		t.Fatalf("slow commit: %v", err)
	}
	c, err := e.store.Credential(ctx, conA, "default")
	if err != nil || string(c.SecretUnsent()) != a2 || c.Version != 1 {
		t.Fatalf("credential %v %v", c, err)
	}
}

// A caller that read a version (an OAuth refresh) commits only over that version.
func TestCommitExpectedVersion(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a1 := canary.GitHubPAT("exp-1")
	e.prober.set(a1, "1001")
	e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap()))
	v := uint32(3)
	if _, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: conA, Slot: "default", Kind: store.KindToken,
		Secret: []byte(a1), Expect: &v}); !errors.Is(err, store.ErrVersionConflict) {
		t.Fatalf("stale expect: %v", err)
	}
	v = 0
	if res, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: conA, Slot: "default", Kind: store.KindToken,
		Secret: []byte(a1), Expect: &v}); err != nil || res.Version != 1 {
		t.Fatalf("expect 0: %v %v", res, err)
	}
}

// Resending refused proposals doesn't grow the change log one entry each.
func TestRefusalFloodIsCoalesced(t *testing.T) {
	e := newEnv(t)
	e.create(e.githubRecord(conA, wide()))
	before, _ := e.st.ChangeLog(0)
	for range 500 {
		expectOutcome(t, e.create(e.githubRecord(conA, wide())), brokerlocal.OutcomeRefused, brokerlocal.CodeConnectionExists)
	}
	for i := range 500 { // distinct ids, all refused: bounded by the refusal budget
		id := []byte(conA)
		for j, k := len(id)-1, i; k > 0; j, k = j-1, k/26 {
			id[j] = byte('a' + k%26)
		}
		rec := e.githubRecord(string(id), wide())
		rec.Connector = "nope"
		o := e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: "flood", Kind: state.KindCreate,
			ConnectionId: string(id), Object: marshal(t, rec)})
		if o.GetStatus() != brokerlocal.OutcomeRefused {
			t.Fatalf("outcome %v", o)
		}
	}
	after, _ := e.st.ChangeLog(0)
	if grew := len(after) - len(before); grew < 1 || grew > state.RefusalLogBurst+1 {
		t.Fatalf("the change log grew by %d entries", grew)
	}
	if e.st.SuppressedRefusals() == 0 {
		t.Fatal("no refusal counted as suppressed")
	}
	if _, _, err := e.st.VerifyChangeLog(idPub); err != nil {
		t.Fatal(err)
	}
}

// Check refuses the app slot and slots the connection doesn't have, without probing.
func TestCheckSlots(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.create(e.githubRecord(conA, brokerlocal.DefaultCreationCap()))
	calls := e.prober.calls
	for slot, code := range map[string]string{brokerlocal.SlotApp: grant.RefusalLocalOnly, "nope": grant.RefusalRequestMismatch,
		"default": grant.RefusalChangeRequired} {
		g := grant.Grant{Con: conA, Act: grant.Action{K: grant.ActionCredential, Op: state.OpCheck, Slot: slot}}
		if _, err := e.st.ExecCredential(ctx, g, &brokerv1.CredentialAction{Op: state.OpCheck, Slot: slot}); grant.RefusalCode(err) != code {
			t.Fatalf("check %s: %v", slot, err)
		}
	}
	if e.prober.calls != calls {
		t.Fatal("a refused check probed")
	}
}
