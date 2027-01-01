package outbound_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
)

func sealedWorld(t *testing.T, now func() time.Time, opts ...option) (*hostWorld, *ecdh.PrivateKey) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, err)
	w := newHostWorldSealing(t, now, key, opts...)
	_, err = w.state.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "test-product", ManagingApp: managingApp}}})
	must(t, err)
	return w, key
}

func inputAction(t *testing.T, w *hostWorld, session string) *brokerv1.CredentialAction {
	return inputActionOwner(t, w, session, usrA)
}

func inputActionOwner(t *testing.T, w *hostWorld, session, owner string) *brokerv1.CredentialAction {
	t.Helper()
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "telegram", Major: 1, Scope: brokerlocal.ScopePersonal, Owner: owner})
	must(t, err)
	a := stageAction(rec.ID, session)
	a.StagingBegin.Owner = owner
	a.StagingBegin.Authorization = "bot_token"
	a.StagingInput = &brokerv1.StagingInput{TryId: "first"}
	return a
}

func sealInput(t *testing.T, w *hostWorld, key *ecdh.PrivateKey, a *brokerv1.CredentialAction, begin *brokerv1.StagingResult, secret string) *brokerv1.CredentialAction {
	t.Helper()
	next := proto.Clone(a).(*brokerv1.CredentialAction)
	next.Op, next.Staging.Generation = grant.OpStagingStage, begin.Generation
	next.StagingInput = &brokerv1.StagingInput{TryId: begin.Input.TryId, Config: begin.Input.Config, Number: begin.Input.Number}
	blob, err := hpke.SealEntry(key.PublicKey().Bytes(), begin.Input.Number, workspace, w.brokerID, a.Staging.Connection, a.Staging.Slot, begin.Input.Destination, []byte(secret))
	must(t, err)
	next.StagingInput.Sealed = blob
	return next
}

func inputNext(a *brokerv1.CredentialAction, op string) *brokerv1.CredentialAction {
	next := nextStageAction(a, op)
	next.StagingInput = nil
	return next
}

func TestSealedStagingTelegramIsUnusableUntilActivation(t *testing.T) {
	w, key := sealedWorld(t, nil)
	a := inputAction(t, w, "cse_telegram")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	if begin.Input == nil || begin.Oauth != nil || begin.Input.TriesLeft != 5 || begin.Input.Authorization != "bot_token" || len(begin.Input.Number) != hpke.NumberSize {
		t.Fatalf("begin: %s", begin)
	}
	again := stagedResult(t, w.stagingCall(a), "begun")
	if !proto.Equal(begin, again) {
		t.Fatal("an unspent prepare changed")
	}
	submit := sealInput(t, w, key, a, begin, fakes.TelegramBotToken)
	staged := stagedResult(t, w.stagingCall(submit), "staged")
	if staged.Account == nil || staged.Account.Label != fakes.TelegramBotUsername || staged.Account.Steady == nil || !*staged.Account.Steady {
		t.Fatalf("staged account: %s", staged)
	}
	n := len(w.env.Requests(fakes.HostTelegram))
	stagedResult(t, w.stagingCall(submit), "staged")
	if len(w.env.Requests(fakes.HostTelegram)) != n {
		t.Fatal("a repeated submission probed again")
	}
	if _, err := w.st.Credential(w.ctx, a.Staging.Connection, "default"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("staged token was live: %v", err)
	}
	checked := w.credential(t, a.Staging.Connection, usrA, &brokerv1.CredentialAction{Op: state.OpCheck, Slot: "default"}, nil)
	if checked.Status == brokerv1.ExecResult_OK || len(w.env.Requests(fakes.HostTelegram)) != n {
		t.Fatal("a check used the staged token")
	}
	if c, err := w.oauth.Prepare(w.ctx, a.Staging.Connection, "default"); err == nil {
		c.Secret.Clear()
		t.Fatal("a refresh found the staged token")
	}
	stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
	c, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
	must(t, err)
	defer c.Secret.Clear()
	if c.Kind != store.KindToken || c.Variant != "bot_token" || c.App != nil || c.Generation != begin.Generation || len(c.Consents) != 1 {
		t.Fatal("activation lost the token's binding or consent")
	}
	if len(w.env.Requests(fakes.HostTelegram)) != n {
		t.Fatal("activation made an extra request")
	}
	for _, req := range w.env.Requests(fakes.HostTelegram) {
		if req.Method != "GET" || req.Path != "/bot"+fakes.TelegramBotToken+"/getMe" {
			t.Fatal("staging sent something other than the identity probe")
		}
	}
	if got := w.call(a.Staging.Connection, "telegram.bot.get@1", httpReq{method: "GET", url: "https://api.telegram.org/getMe"}, "read"); got.Frame.Status != brokerv1.ExecResult_OK {
		t.Fatalf("activated use: %s", got.Frame.Refusal)
	}
}

func TestSealedStagingDefaultSelectorKeepsItsOriginalBinding(t *testing.T) {
	w, key := sealedWorld(t, nil)
	a := inputAction(t, w, "cse_default_input")
	a.StagingBegin.Authorization = ""
	begin := stagedResult(t, w.stagingCall(a), "begun")
	if begin.Input.Authorization != "bot_token" {
		t.Fatalf("resolved method: %s", begin)
	}
	changed := proto.Clone(a).(*brokerv1.CredentialAction)
	changed.StagingBegin.Authorization = "bot_token"
	if got := w.stagingCall(changed); got.Refusal != grant.RefusalBindingMismatch {
		t.Fatalf("changed original selector: %s", got.Refusal)
	}
	submit := sealInput(t, w, key, a, begin, fakes.TelegramBotToken)
	stagedResult(t, w.stagingCall(submit), "staged")
	stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
}

func TestSealedStagingAllowsFiveServiceTriesAndNoReplay(t *testing.T) {
	w, key := sealedWorld(t, nil)
	a := inputAction(t, w, "cse_mistyped")
	for i := 0; i < 5; i++ {
		a.StagingInput.TryId = fmt.Sprint(i)
		begin := stagedResult(t, w.stagingCall(a), "begun")
		if begin.Input.TriesLeft != uint32(5-i) {
			t.Fatal("prepare spent a service try")
		}
		submit := sealInput(t, w, key, a, begin, canary.New("mistyped"))
		want := "retry"
		if i == 4 {
			want = "failed"
		}
		result := stagedResult(t, w.stagingCall(submit), want)
		if i < 4 && (result.Code != "credentials_rejected" || result.FailureClass != "rejected" || result.Input.TriesLeft != uint32(4-i) || len(result.Input.Number) != 0) {
			t.Fatalf("retry: %s", result)
		}
		if i == 4 && result.Code != "tries_exhausted" {
			t.Fatalf("exhaustion: %s", result)
		}
		n := len(w.env.Requests(fakes.HostTelegram))
		stagedResult(t, w.stagingCall(submit), want)
		if len(w.env.Requests(fakes.HostTelegram)) != n {
			t.Fatal("repeat reached the service")
		}
		if i < 4 {
			changed := proto.Clone(submit).(*brokerv1.CredentialAction)
			changed.StagingInput.Config = map[string]string{"host": "other.invalid"}
			if _, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(changed), changed); grant.RefusalCode(err) != grant.RefusalBindingMismatch {
				t.Fatalf("changed try configuration: %v", err)
			}
			submit.StagingInput.Sealed[0] ^= 1
			if frame := w.stagingCall(submit); frame.Refusal != grant.RefusalBindingMismatch {
				t.Fatalf("changed try: %s", frame)
			}
		}
	}
}

func TestSealedStagingNumberCannotMoveToAnotherTryOrOrdinaryEntry(t *testing.T) {
	w, key := sealedWorld(t, nil)
	a := inputAction(t, w, "cse_binding")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	first := sealInput(t, w, key, a, begin, fakes.TelegramBotToken)
	a.StagingInput.TryId = "second"
	second := stagedResult(t, w.stagingCall(a), "begun")
	if bytes.Equal(begin.Input.Number, second.Input.Number) {
		t.Fatal("tries share a number")
	}
	if frame := w.stagingCall(first); frame.Refusal != brokerlocal.CodeEntryEnded {
		t.Fatalf("old try: %s", frame)
	}
	wrong := sealInput(t, w, key, a, second, fakes.TelegramBotToken)
	wrong.StagingInput.Config = map[string]string{"host": "other.invalid"}
	if frame := w.stagingCall(wrong); frame.Refusal != "input_invalid" {
		t.Fatalf("configuration: %s", frame)
	}
	if _, err := w.state.EntryNumber(a.Staging.Connection, "default"); state.Code(err) != grant.RefusalLocalOnly {
		t.Fatalf("ordinary number: %v", err)
	}
	if len(w.env.Requests(fakes.HostTelegram)) != 0 {
		t.Fatal("a refused entry reached the service")
	}
	stagedResult(t, w.stagingCall(sealInput(t, w, key, a, second, fakes.TelegramBotToken)), "staged")
}

func TestSealedStagingRestartResumesTheSameUnspentSession(t *testing.T) {
	clock := testkit.NewClock(time.Now())
	w, key := sealedWorld(t, clock.Now)
	a := inputAction(t, w, "cse_unspent_restart")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	old := sealInput(t, w, key, a, begin, fakes.TelegramBotToken)
	clock.Advance(12 * time.Minute)
	m := reopenSealed(t, w, key, clock.Now)
	_, err := m.ExecStaging(w.ctx, w.stagingUnsigned(old), old)
	if grant.RefusalCode(err) != brokerlocal.CodeEntryEnded {
		t.Fatalf("old number: %v", err)
	}
	resume, err := m.ExecStaging(w.ctx, w.stagingUnsigned(a), a)
	must(t, err)
	if resume.Status != "begun" || resume.Generation != begin.Generation || resume.DeadlineMs != begin.DeadlineMs || resume.Input.TriesLeft != 5 || bytes.Equal(resume.Input.Number, begin.Input.Number) {
		t.Fatalf("resumed attempt: %s", resume)
	}
	submit := sealInput(t, w, key, a, resume, fakes.TelegramBotToken)
	result, err := m.ExecStaging(w.ctx, w.stagingUnsigned(submit), submit)
	must(t, err)
	if result.Status != "staged" {
		t.Fatalf("resumed submission: %s", result)
	}
}

func reopenSealed(t *testing.T, w *hostWorld, key *ecdh.PrivateKey, now func() time.Time) *oauth.Manager {
	t.Helper()
	w.out.CloseIdle()
	must(t, w.st.Close())
	opts := w.storeOptions
	opts.Create = false
	st, err := store.Open(w.ctx, opts)
	must(t, err)
	must(t, st.CatchUp(w.ctx, store.Standing{}, false))
	t.Cleanup(func() { _ = st.Close() })
	out, err := outbound.New(outbound.Config{Dialer: dialer(w.env, nil), RootCAs: w.env.CA.Pool}, st)
	must(t, err)
	t.Cleanup(out.CloseIdle)
	ms, err := state.EmbeddedManifests()
	must(t, err)
	s, err := state.New(w.ctx, state.Config{Store: st, Manifests: ms, Workspace: workspace, BrokerID: w.brokerID, Now: now, Sealing: key, Prober: out, Signer: w.brokerSigner, Limits: w.limits})
	must(t, err)
	m, err := oauth.New(oauth.Config{State: s, BrokerID: w.brokerID, Apps: w.apps.Of(managingApp), Now: now, RedirectURI: redirectURI, HTTP: w.env.Client()})
	must(t, err)
	out.SetPermits(s)
	out.SetRefresher(m)
	s.SetRenewer(m.Prepare)
	w.st, w.state, w.out, w.oauth = st, s, out, m
	return m
}
