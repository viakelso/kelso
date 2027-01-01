package outbound_test

import (
	"crypto/ed25519"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/pkg/grant"
)

// Signed cleanup needs neither its lost begin answer, a current app permission, nor a surviving connection record.
func TestStagingUnknownDropNeedsNoSignInAuthority(t *testing.T) {
	for _, when := range []string{"before begin", "lost begin", "connection removed"} {
		t.Run(when, func(t *testing.T) {
			w := stagingWorld(t)
			a := stageAction(w.personal(), "cse_unknown_drop")
			var generation uint64
			if when != "before begin" {
				generation = stagedResult(t, w.stagingCall(a), "begun").Generation
			}
			if when == "connection removed" {
				must(t, w.state.LocalDeleteConnection(w.ctx, a.Staging.Connection))
			}
			w.allow(fakes.GitHubClient.ID, false)
			before := w.tokenRequests()
			drop := nextStageAction(a, grant.OpStagingDrop)
			out := stagedResult(t, w.stagingCall(drop), "dropped")
			if out.Generation == 0 || generation != 0 && generation != out.Generation || out.Oauth != nil || out.Account != nil {
				t.Fatal("cleanup changed the attempt or disclosed sign-in data")
			}
			for range 2 {
				again := stagedResult(t, w.stagingCall(drop), "dropped")
				late := stagedResult(t, w.stagingCall(a), "dropped")
				if again.Generation != out.Generation || late.Generation != out.Generation || late.Oauth != nil || late.Account != nil {
					t.Fatal("repeat or late begin revived the cancelled attempt")
				}
			}
			if w.tokenRequests() != before {
				t.Fatal("cleanup contacted the service")
			}
		})
	}
}

// Either begin wins first and is then dropped, or drop fences it before a flow exists; both orders settle one generation.
func TestStagingUnknownDropAndBeginAtTheSameTime(t *testing.T) {
	w := stagingWorld(t)
	a := stageAction(w.personal(), "cse_simultaneous_drop")
	begin, drop := w.stagingRequest(a), w.stagingRequest(nextStageAction(a, grant.OpStagingDrop))
	start := make(chan struct{})
	done := make(chan *brokerv1.ExecResult, 2)
	for _, r := range []*brokerv1.ExecRequest{begin, drop} {
		go func() { <-start; done <- w.exec.Exec(w.ctx, r, nil).Frame }()
	}
	close(start)
	one, two := <-done, <-done
	if one.Status != brokerv1.ExecResult_OK || two.Status != brokerv1.ExecResult_OK || one.Staging == nil || two.Staging == nil || one.Staging.Generation != two.Staging.Generation {
		t.Fatal("simultaneous orders did not settle one attempt")
	}
	again := stagedResult(t, w.stagingCall(a), "dropped")
	if again.Oauth != nil || again.Account != nil {
		t.Fatal("late begin retained sign-in authority")
	}
}

// Once a temporary cancellation is pruned, the old signed begin is expired; the inner allocation gate checks it too.
func TestStagingUnknownDropExpiryCannotReviveBegin(t *testing.T) {
	clock := testkit.NewClock(time.Now())
	w := stagingWorldClock(t, clock.Now)
	rl, err := receipts.New(w.st, w.brokerSigner, receipts.Options{})
	must(t, err)
	ks := grant.Keyset{V: 1, Wsp: workspace, Seq: 1, Iat: uint64(clock.Now().Add(-time.Hour).Unix()), Keys: []grant.KeysetKey{{Kid: w.gk.Kid, Alg: grant.AlgEd25519, Pub: w.gk.Priv.Public().(ed25519.PublicKey)}}}
	w.exec, err = verify.New(verify.Config{BrokerID: w.brokerID, Workspace: workspace, Boot: clock.Now().Add(-time.Minute), Now: clock.Now, Keys: verify.StaticKeys(ks), State: w.state, Limiter: ceiling.NewLimiter(clock.Now, 32), Outbound: w.out, Scanner: leakscan.Scanner{}, Credentials: w.oauth, Receipts: rl})
	must(t, err)
	a := stageAction(w.personal(), "cse_expiring_drop")
	old := w.stagingRequest(a, func(g *grant.Grant) {
		g.Iat = uint64(clock.Now().Unix()) + grant.ClockSkewSeconds
		g.Exp = g.Iat + grant.MaxLifetimeSeconds
	})
	inner := w.stagingUnsigned(a)
	inner.Iat += grant.ClockSkewSeconds
	inner.Exp += grant.ClockSkewSeconds
	stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingDrop)), "dropped")
	clock.Advance(store.UnknownStageRetention)
	must(t, w.st.ExpireStaged(w.ctx))
	refused := w.exec.Exec(w.ctx, old, nil).Frame
	if refused.Status != brokerv1.ExecResult_REFUSED || refused.Refusal != grant.RefusalGrantExpired {
		t.Fatalf("old signed begin after cancellation expiry: status %s, refusal %s", refused.Status, refused.Refusal)
	}
	if _, err := w.oauth.ExecStaging(w.ctx, inner, a); grant.RefusalCode(err) != grant.RefusalGrantExpired {
		t.Fatal("begin allocation did not recheck its signed deadline")
	}
	must(t, w.st.View(func(tx *store.Tx) error {
		_, ok, err := tx.StageOutcome(a.Staging.Session)
		if err == nil && ok {
			t.Fatal("expired begin allocated a fresh attempt")
		}
		return err
	}))
}

// Sealed preparation must not mint a new entry target after its signed begin expires, either.
func TestSealedStagingBeginRechecksItsGrantTime(t *testing.T) {
	clock := testkit.NewClock(time.Now())
	w, _ := sealedWorld(t, clock.Now)
	a := inputAction(t, w, "cse_sealed_expired_begin")
	old := w.stagingUnsigned(a)
	clock.Advance(store.UnknownStageRetention)
	if _, err := w.oauth.ExecStaging(w.ctx, old, a); grant.RefusalCode(err) != grant.RefusalGrantExpired {
		t.Fatal("expired sealed preparation was admitted")
	}
	must(t, w.st.View(func(tx *store.Tx) error {
		_, ok, err := tx.StageOutcome(a.Staging.Session)
		if err == nil && ok {
			t.Fatal("expired sealed begin allocated an entry target")
		}
		return err
	}))
}
