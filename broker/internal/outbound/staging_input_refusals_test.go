package outbound_test

import (
	"crypto/x509"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func TestSealedStagingCertificateFailureSpendsNoServiceTry(t *testing.T) {
	w, key := sealedWorld(t, nil, func(c *outbound.Config) { c.RootCAs = x509.NewCertPool() })
	a := inputAction(t, w, "cse_certificate")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	submit := sealInput(t, w, key, a, begin, fakes.TelegramBotToken)
	r := stagedResult(t, w.stagingCall(submit), "retry")
	if r.Code != "certificate_invalid" || r.FailureClass != "configuration" || r.Input.TriesLeft != 5 {
		t.Fatalf("certificate: %s", r)
	}
	stagedResult(t, w.stagingCall(submit), "retry")
	if len(w.env.Requests(fakes.HostTelegram)) != 0 {
		t.Fatal("a credential crossed failed TLS")
	}
	a.StagingInput.TryId = "corrected"
	if got := stagedResult(t, w.stagingCall(a), "begun"); got.Input.TriesLeft != 5 || got.Generation != begin.Generation {
		t.Fatal("pre-send failure spent a try or changed the session")
	}
}

func TestSealedStagingFormAndSealRefusalsSpendNoTry(t *testing.T) {
	w, key := sealedWorld(t, nil)
	a := inputAction(t, w, "cse_form")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	for _, value := range []string{"\n", "bad/path", "has space"} {
		badForm := sealInput(t, w, key, a, begin, value)
		if got := w.stagingCall(badForm); got.Refusal != "input_invalid" {
			t.Fatalf("form: %s", got.Refusal)
		}
	}
	badSeal := sealInput(t, w, key, a, begin, fakes.TelegramBotToken)
	badSeal.StagingInput.Sealed[0] ^= 1
	if got := w.stagingCall(badSeal); got.Refusal != brokerlocal.CodeSealMismatch {
		t.Fatalf("seal: %s", got.Refusal)
	}
	if got := stagedResult(t, w.stagingCall(a), "begun"); got.Input.TriesLeft != 5 {
		t.Fatal("preflight spent a service try")
	}
	if len(w.env.Requests(fakes.HostTelegram)) != 0 {
		t.Fatal("a form refusal sent anything")
	}
	stagedResult(t, w.stagingCall(sealInput(t, w, key, a, begin, fakes.TelegramBotToken)), "staged")
}

func TestSealedStagingNeverReflectsServiceTextOrUsesAnotherPersonsAccount(t *testing.T) {
	w, key := sealedWorld(t, nil)
	a := inputAction(t, w, "cse_first_owner")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	submit := sealInput(t, w, key, a, begin, fakes.TelegramBotToken)
	stagedResult(t, w.stagingCall(submit), "staged")
	stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
	other := inputActionOwner(t, w, "cse_other_owner", "usr_other")
	begin = stagedResult(t, w.stagingCall(other), "begun")
	result := stagedResult(t, w.stagingCall(sealInput(t, w, key, other, begin, fakes.TelegramBotToken)), "dropped")
	if result.Code != "already_connected" || result.Account != nil || result.Connection != other.Staging.Connection {
		t.Fatalf("other person's account: %s", result)
	}
	third := inputAction(t, w, "cse_hostile_service")
	begin = stagedResult(t, w.stagingCall(third), "begun")
	w.env.Inject(fakes.HostTelegram, fakes.Fault{Status: 500, Body: canary.New("service-text")})
	result = stagedResult(t, w.stagingCall(sealInput(t, w, key, third, begin, fakes.TelegramBotToken)), "retry")
	if result.Code != "probe_failed" || result.FailureClass != "unavailable" || result.Account != nil {
		t.Fatalf("service failure: %s", result)
	}
}

// Telegram has the token in the address, so it answers one that was cut off as an address it doesn't know.
func TestSealedStagingCutOffTelegramTokenIsAWrongOne(t *testing.T) {
	w, key := sealedWorld(t, nil)
	a := inputAction(t, w, "cse_cut_off")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	w.env.Inject(fakes.HostTelegram, fakes.Fault{Status: 404, Body: `{"ok":false,"error_code":404,"description":"Not Found"}`})
	r := stagedResult(t, w.stagingCall(sealInput(t, w, key, a, begin, fakes.TelegramBotToken[:20])), "retry")
	if r.Code != "credentials_rejected" || r.FailureClass != "rejected" || r.Input.TriesLeft != 4 {
		t.Fatalf("a token that was cut off: %s", r)
	}
}

func TestSealedStagingReconnectKeepsTheOldCredentialUntilActivation(t *testing.T) {
	w, key := sealedWorld(t, nil)
	a := inputAction(t, w, "cse_live_token")
	begin := stagedResult(t, w.stagingCall(a), "begun")
	submit := sealInput(t, w, key, a, begin, fakes.TelegramBotToken)
	stagedResult(t, w.stagingCall(submit), "staged")
	stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
	old, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
	must(t, err)
	defer old.Secret.Clear()
	next := inputAction(t, w, "cse_reconnect_token")
	next.StagingBegin.Reconnect = a.Staging.Connection
	begin = stagedResult(t, w.stagingCall(next), "begun")
	submit = sealInput(t, w, key, next, begin, fakes.TelegramBotToken)
	stagedResult(t, w.stagingCall(submit), "staged")
	still, err := w.st.Credential(w.ctx, a.Staging.Connection, "default")
	must(t, err)
	still.Secret.Clear()
	if old.Fingerprint != still.Fingerprint {
		t.Fatal("reconnect replaced a live credential at stage")
	}
	got := w.call(a.Staging.Connection, "telegram.bot.get@1", httpReq{method: "GET", url: "https://api.telegram.org/getMe"}, "read")
	if got.Frame.Status != brokerv1.ExecResult_OK {
		t.Fatalf("old credential during reconnect: %s", got.Frame.Refusal)
	}
	activated := stagedResult(t, w.stagingCall(inputNext(submit, grant.OpStagingActivate)), "activated")
	if !activated.Reconnected || activated.Connection != a.Staging.Connection {
		t.Fatalf("reconnect: %s", activated)
	}
}

func TestSealedStagingActivationAndDropKeepTheirFirstDecision(t *testing.T) {
	for _, first := range []string{grant.OpStagingActivate, grant.OpStagingDrop} {
		t.Run(first, func(t *testing.T) {
			clock := testkit.NewClock(time.Now())
			w, key := sealedWorld(t, clock.Now)
			a := inputAction(t, w, "cse_commit_order")
			begin := stagedResult(t, w.stagingCall(a), "begun")
			submit := sealInput(t, w, key, a, begin, fakes.TelegramBotToken)
			stagedResult(t, w.stagingCall(submit), "staged")
			firstAction := inputNext(submit, first)
			_, err := w.oauth.ExecStaging(w.ctx, w.stagingUnsigned(firstAction), firstAction)
			must(t, err)
			m := reopenSealed(t, w, key, clock.Now)
			activate := inputNext(submit, grant.OpStagingActivate)
			result, err := m.ExecStaging(w.ctx, w.stagingUnsigned(activate), activate)
			must(t, err)
			want := "activated"
			if first == grant.OpStagingDrop {
				want = "dropped"
			}
			if result.Status != want {
				t.Fatalf("first decision lost: %s", result)
			}
			repeated, err := m.ExecStaging(w.ctx, w.stagingUnsigned(submit), submit)
			must(t, err)
			if repeated.Status != "staged" || first == grant.OpStagingDrop && (repeated.Account != nil || !repeated.AccessEnded) {
				t.Fatalf("the first stage result was lost or restored its metadata: %s", repeated)
			}
		})
	}
}
