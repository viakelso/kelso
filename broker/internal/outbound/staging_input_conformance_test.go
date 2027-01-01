package outbound_test

import (
	"errors"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/pool"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
)

func TestSealedStagingSessionConformance(t *testing.T) {
	pool.RunSealedStaging(t, func(t *testing.T) pool.InputTarget {
		clock := testkit.NewClock(time.Now())
		w, key := sealedWorld(t, clock.Now)
		a := inputAction(t, w, "cse_conformance_input")
		begun := map[string]*brokerv1.StagingResult{}
		submits := map[string]*brokerv1.CredentialAction{}
		decision := func(r *brokerv1.StagingResult, err error) pool.InputDecision {
			t.Helper()
			must(t, err)
			canary.AssertAbsent(t, "input result", []byte(r.String()))
			return pool.InputDecision{Generation: r.Generation, Deadline: r.DeadlineMs, Status: r.Status, Code: r.Code, TriesLeft: r.GetInput().GetTriesLeft(), Number: r.GetInput().GetNumber()}
		}
		return pool.InputTarget{
			Prepare: func(id string) pool.InputDecision {
				a.StagingInput.TryId = id
				r, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(a), a)
				if err == nil {
					begun[id] = r
				}
				return decision(r, err)
			},
			Submit: func(id string, valid bool) pool.InputDecision {
				if submits[id] == nil {
					secret := canary.New("mistyped")
					if valid {
						secret = fakes.TelegramBotToken
					}
					submits[id] = sealInput(t, w, key, a, begun[id], secret)
				}
				r := submits[id]
				return decision(w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(r), r))
			},
			Restart: func() { reopenSealed(t, w, key, clock.Now) },
			Advance: func(d time.Duration) { clock.Advance(d) },
			Live: func() bool {
				c, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
				if err == nil {
					c.Secret.Clear()
					return true
				}
				if !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrRetired) {
					t.Fatal(err)
				}
				return false
			},
		}
	})
}
