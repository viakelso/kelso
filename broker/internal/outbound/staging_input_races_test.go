package outbound_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/pkg/grant"
)

func TestSealedStagingLateProbeCannotUndoRetirement(t *testing.T) {
	for _, retire := range []string{"drop", "destroy", "deadline", "newer sign-in"} {
		t.Run(retire, func(t *testing.T) {
			clock := testkit.NewClock(time.Now())
			w, key := sealedWorld(t, clock.Now)
			a := inputAction(t, w, "cse_in_flight_input")
			begin := stagedResult(t, w.stagingCall(a), "begun")
			submit := sealInput(t, w, key, a, begin, fakes.TelegramBotToken)
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			w.env.Inject(fakes.HostTelegram, fakes.Fault{Status: 200, Body: fmt.Sprintf(`{"ok":true,"result":{"id":%d,"username":"test_bot","is_bot":true}}`, fakes.TelegramBotID), Started: started, Release: release})
			type answer struct {
				r   *brokerv1.StagingResult
				err error
			}
			done := make(chan answer, 1)
			go func() {
				r, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(submit), submit)
				done <- answer{r, err}
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("probe did not reach the fake")
			}
			switch retire {
			case "drop":
				drop := inputNext(submit, grant.OpStagingDrop)
				_, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(drop), drop)
				must(t, err)
			case "destroy":
				r := w.credential(t, a.Staging.Connection, usrA, &brokerv1.CredentialAction{Op: state.OpDestroy, Slot: "default", Generation: begin.Generation}, nil)
				if r.Status != brokerv1.ExecResult_OK {
					t.Fatalf("destroy: %s", r.Refusal)
				}
			case "deadline":
				clock.Advance(state.InputSessionTTL)
			case "newer sign-in":
				next := proto.Clone(a).(*brokerv1.CredentialAction)
				next.Staging.Session, next.StagingInput.TryId = "cse_newer_input", "new"
				begun := stagedResult(t, w.stagingCall(next), "begun")
				stagedResult(t, w.stagingCall(sealInput(t, w, key, next, begun, fakes.TelegramBotToken)), "staged")
			}
			unblock()
			select {
			case got := <-done:
				must(t, got.err)
				if got.r.Status == "staged" || got.r.Status == "activated" {
					t.Fatalf("late probe revived input: %s", got.r)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("late probe did not finish")
			}
			if err := w.st.View(func(tx *store.Tx) error {
				if len(tx.Credentials(a.Staging.Connection)) != 0 {
					t.Fatal("retired input became live")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
