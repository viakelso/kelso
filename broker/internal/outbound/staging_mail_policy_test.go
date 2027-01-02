package outbound_test

import (
	"context"
	"errors"
	"google.golang.org/protobuf/proto"
	"maps"
	"net"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/pkg/grant"
)

func TestMailWithdrawalBlocksActivationAndCachedSessionUse(t *testing.T) {
	for _, when := range []string{"staged", "active"} {
		t.Run(when, func(t *testing.T) {
			w := stagedMailWorld(t, false, nil)
			a := w.action(t, "cse_mail_withdraw", true)
			begin := stagedResult(t, w.stagingCall(a), "begun")
			submit := sealInput(t, w.hostWorld, w.key, a, begin, w.srv.Password)
			stagedResult(t, w.stagingCall(submit), "staged")
			activate := inputNext(submit, grant.OpStagingActivate)
			if when == "active" {
				stagedResult(t, w.stagingCall(activate), "activated")
				must(t, w.list(t, a.Staging.Connection))
			}
			w.admission(t, nil)
			n := w.dials.Load()
			if when == "staged" {
				if got := w.stagingCall(activate); got.Refusal != "destination_not_admitted" {
					t.Fatalf("activation: %s", got.Refusal)
				}
			} else if err := w.list(t, a.Staging.Connection); err == nil {
				t.Fatal("a cached IMAP session ignored withdrawal")
			}
			if w.dials.Load() != n {
				t.Fatal("withdrawn admission made a connection")
			}
		})
	}
}

func TestMailReconnectPreservesTheOldCredentialAndCanonicalSettings(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(map[bool]string{true: "explicit", false: "same account"}[explicit], func(t *testing.T) {
			w := stagedMailWorld(t, false, nil)
			a := w.action(t, "cse_mail_original", false)
			begin := stagedResult(t, w.stagingCall(a), "begun")
			submit := sealInput(t, w.hostWorld, w.key, a, begin, w.srv.Password)
			stagedResult(t, w.stagingCall(submit), "staged")
			stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
			rec, _, err := w.state.Record(a.Staging.Connection)
			must(t, err)
			rec.Config = maps.Clone(rec.Config)
			rec.Config["from"] = "owner@example.test"
			rec.Config["folders"] = "INBOX"
			_, err = w.state.LocalEditConnection(w.ctx, rec.ID, state.LocalEdit{Config: rec.Config})
			must(t, err)
			old, err := w.st.Credential(w.ctx, rec.ID, "default")
			must(t, err)
			defer old.Secret.Clear()
			next := w.action(t, "cse_mail_reconnect", false)
			if explicit {
				next.StagingBegin.Reconnect = rec.ID
			}
			entry := stagedResult(t, w.stagingCall(next), "begun")
			if entry.Input.SameAccountUnverified != explicit {
				t.Fatal("explicit non-steady reconnect warning missing")
			}
			if explicit {
				changed := w.action(t, "cse_mail_wrong_server", false)
				changed.StagingBegin.Reconnect = rec.ID
				delete(changed.StagingInput.Config, "smtp_host")
				delete(changed.StagingInput.Config, "smtp_port")
				delete(changed.StagingInput.Config, "smtp_tls")
				if got := w.stagingCall(changed); got.Refusal != grant.RefusalBindingMismatch {
					t.Fatalf("reconnect moved a server: %s", got.Refusal)
				}
				changed = w.action(t, "cse_mail_wrong_sender", false)
				changed.StagingBegin.Reconnect = rec.ID
				changed.StagingInput.Config["from"] = "other@example.test"
				if got := w.stagingCall(changed); got.Refusal != grant.RefusalBindingMismatch {
					t.Fatalf("reconnect moved the sender: %s", got.Refusal)
				}
			}
			newer := sealInput(t, w.hostWorld, w.key, next, entry, w.srv.Password)
			stagedResult(t, w.stagingCall(newer), "staged")
			still, err := w.st.Credential(w.ctx, rec.ID, "default")
			must(t, err)
			still.Secret.Clear()
			if old.Fingerprint != still.Fingerprint || old.Generation != still.Generation {
				t.Fatal("stage replaced the working password")
			}
			must(t, w.list(t, rec.ID))
			active := stagedResult(t, w.stagingCall(inputNext(newer, grant.OpStagingActivate)), "activated")
			if !active.Reconnected || active.Connection != rec.ID {
				t.Fatalf("canonical connection lost: %s", active)
			}
			credential, err := w.st.Credential(w.ctx, rec.ID, "default")
			must(t, err)
			credential.Secret.Clear()
			if credential.Generation != entry.Generation {
				t.Fatal("activation did not install the new generation")
			}
			after, _, err := w.state.Record(rec.ID)
			must(t, err)
			if after.Config["from"] != "owner@example.test" || after.Config["folders"] != "INBOX" || after.Owner != usrA {
				t.Fatal("reconnect replaced canonical settings or owner")
			}
			must(t, w.list(t, rec.ID))
		})
	}
}

func TestMailOtherOwnerIsRefusedAtStageAndActivation(t *testing.T) {
	for _, when := range []string{"stage", "activate"} {
		t.Run(when, func(t *testing.T) {
			w := stagedMailWorld(t, false, nil)
			a := w.action(t, "cse_mail_owner", true)
			begin := stagedResult(t, w.stagingCall(a), "begun")
			submit := sealInput(t, w.hostWorld, w.key, a, begin, w.srv.Password)
			if when == "activate" {
				stagedResult(t, w.stagingCall(submit), "staged")
			}
			other := w.actionOwner(t, "cse_mail_other", true, "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb")
			entry := stagedResult(t, w.stagingCall(other), "begun")
			sealed := sealInput(t, w.hostWorld, w.key, other, entry, w.srv.Password)
			stagedResult(t, w.stagingCall(sealed), "staged")
			stagedResult(t, w.stagingCall(inputNext(sealed, grant.OpStagingActivate)), "activated")
			action := submit
			if when == "activate" {
				action = inputNext(submit, grant.OpStagingActivate)
			}
			r := stagedResult(t, w.stagingCall(action), "dropped")
			if r.Code != "already_connected" || r.Account != nil {
				t.Fatalf("other owner: %s", r)
			}
			if _, err := w.st.Credential(w.ctx, a.Staging.Connection, "default"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("other owner's password became live: %v", err)
			}
		})
	}
}

func TestMailLateProbeCannotUndoRetirement(t *testing.T) {
	for _, retire := range []string{"drop", "destroy", "deadline", "newer"} {
		t.Run(retire, func(t *testing.T) {
			clock := testkit.NewClock(time.Now())
			w := stagedMailWorld(t, false, clock.Now)
			a := w.action(t, "cse_mail_racing", true)
			begin := stagedResult(t, w.stagingCall(a), "begun")
			submit := sealInput(t, w.hostWorld, w.key, a, begin, w.srv.Password)
			entered, resume := make(chan struct{}), make(chan struct{})
			var once atomic.Bool
			original := w.dialer.Dial
			w.dialer.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if once.CompareAndSwap(false, true) {
					close(entered)
					select {
					case <-resume:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return original(ctx, network, addr)
			}
			ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
			defer cancel()
			type answer struct {
				result *brokerv1.StagingResult
				err    error
			}
			done := make(chan answer, 1)
			go func() { r, err := w.oauth.ExecStaging(ctx, w.stagingUnsigned(submit), submit); done <- answer{r, err} }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("mail probe never began")
			}
			switch retire {
			case "drop":
				r := inputNext(submit, grant.OpStagingDrop)
				_, err := w.oauth.ExecStaging(ctx, w.stagingUnsigned(r), r)
				must(t, err)
			case "destroy":
				must(t, w.st.Update(func(tx *store.Tx) error {
					_, err := tx.RetireUpTo(a.Staging.Connection, "default", begin.Generation)
					return err
				}))
				must(t, w.st.DestroyRetired(ctx))
			case "deadline":
				clock.Advance(30 * time.Minute)
				must(t, w.st.ExpireStaged(ctx))
			case "newer":
				next := proto.Clone(a).(*brokerv1.CredentialAction)
				next.Staging.Session = "cse_mail_newer"
				next.StagingInput.TryId = "newer"
				b, err := w.oauth.ExecStaging(ctx, w.stagingUnsigned(next), next)
				must(t, err)
				r := sealInput(t, w.hostWorld, w.key, next, b, w.srv.Password)
				_, err = w.oauth.ExecStaging(ctx, w.stagingUnsigned(r), r)
				must(t, err)
			}
			close(resume)
			select {
			case got := <-done:
				must(t, got.err)
				if got.result.Status == "staged" || got.result.Account != nil {
					t.Fatalf("late mail revived: %s", got.result)
				}
			case <-ctx.Done():
				t.Fatal("mail probe did not end")
			}
			if _, err := w.st.Credential(w.ctx, a.Staging.Connection, "default"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("retired password became live: %v", err)
			}
		})
	}
}

func TestMailReconnectDoesNotOverwriteChangedCanonicalLogin(t *testing.T) {
	w := stagedMailWorld(t, false, nil)
	a := w.action(t, "cse_mail_pin", true)
	begin := stagedResult(t, w.stagingCall(a), "begun")
	submit := sealInput(t, w.hostWorld, w.key, a, begin, w.srv.Password)
	stagedResult(t, w.stagingCall(submit), "staged")
	stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
	next := w.action(t, "cse_mail_changed_pin", true)
	next.StagingBegin.Reconnect = a.Staging.Connection
	entry := stagedResult(t, w.stagingCall(next), "begun")
	sealed := sealInput(t, w.hostWorld, w.key, next, entry, w.srv.Password)
	stagedResult(t, w.stagingCall(sealed), "staged")
	rec, _, err := w.state.Record(a.Staging.Connection)
	must(t, err)
	rec.Config = maps.Clone(rec.Config)
	rec.Config["login"] = "operator-changed@example.test"
	_, err = w.state.LocalEditConnection(w.ctx, rec.ID, state.LocalEdit{Config: rec.Config})
	must(t, err)
	if got := w.stagingCall(inputNext(sealed, grant.OpStagingActivate)); got.Refusal != grant.RefusalBindingMismatch {
		t.Fatalf("changed canonical login: %s", got.Refusal)
	}
	after, _, err := w.state.Record(rec.ID)
	must(t, err)
	if after.Config["login"] != rec.Config["login"] {
		t.Fatal("activation overwrote the operator's new login")
	}
}
