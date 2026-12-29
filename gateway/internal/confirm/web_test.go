package confirm_test

import (
	"bytes"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// What the web admin reads to confirm in either method. An approval statement names its challenge's method and whether
// it is a floor action, so the page knows to begin an upstream sign-in and to ask for the passkey half; a CLI step-up
// handed to the browser in upstream mode shows its request to a user without a passkey, and for a floor action carries
// the passkey half's options over the challenge's own value.

func TestStatementNamesItsMethodAndFloor(t *testing.T) {
	w := upstreamWorld(t, opts{})
	st := w.statement2(w.owner, w.hold("a").ID)
	if st.Method != core.ConfirmUpstream || st.Floor {
		t.Fatalf("upstream statement: method %q floor %v", st.Method, st.Floor)
	}

	f, _ := floorWorld(t)
	st = f.statement2(f.owner, f.holdFloor("x").ID)
	if st.Method != core.ConfirmUpstream || !st.Floor {
		t.Fatalf("floor statement: method %q floor %v", st.Method, st.Floor)
	}
}

func TestUpstreamHandOffWithoutPasskey(t *testing.T) {
	w := upstreamWorld(t, opts{})
	cli := w.cliOf(w.ownerID)
	ch := w.stepUpChallenge(cli, "a")
	h, err := w.authn.StepUpHandOff(w.ctx, w.owner, string(ch.ID))
	if err != nil {
		t.Fatalf("hand-off of an upstream step-up to a user without a passkey: %v", err)
	}
	if h.Method != core.ConfirmUpstream || h.Floor || h.ChallengeID != string(ch.ID) {
		t.Fatalf("hand-off %+v", h)
	}
	if _, want := w.stepUpRequest("a"); h.RequestHash != want {
		t.Fatal("the hand-off names another request")
	}
}

func TestFloorHandOffCarriesThePasskeyHalf(t *testing.T) {
	w, _ := floorWorld(t)
	cli := w.cliOf(w.ownerID)
	req, h := w.settingsRequest("passkey")
	ch, err := w.conf.CreateStepUp(w.ctx, cli, req, h)
	if err != nil || !ch.Floor {
		t.Fatalf("floor challenge: %+v %v", ch, err)
	}
	ho, err := w.authn.StepUpHandOff(w.ctx, w.owner, string(ch.ID))
	if err != nil {
		t.Fatalf("hand-off: %v", err)
	}
	if ho.Method != core.ConfirmUpstream || !ho.Floor {
		t.Fatalf("hand-off %+v", ho)
	}
	got := floorValue(t, core.ConfirmChallenge{Options: &ho.Options})
	if !bytes.Equal(got, floorValue(t, ch)) {
		t.Fatal("the hand-off's passkey options sign another value than the challenge's own")
	}
}

// Every user sees a notice for 7 days after the method changes (ADR-0027 §4): the settings record when it last
// changed, and only a change of the method moves it.
func TestSettingsRecordWhenTheMethodChanged(t *testing.T) {
	w := newWorld(t, opts{})
	st, err := w.conf.Settings(w.ctx)
	if err != nil || st.MethodChangedAt != nil {
		t.Fatalf("never changed: %+v %v", st, err)
	}
	w.setMethod(core.ConfirmUpstream, false)
	at := w.clock.Now()
	if st, _ = w.conf.Settings(w.ctx); st.MethodChangedAt == nil || !st.MethodChangedAt.Equal(at) {
		t.Fatalf("after the switch: %+v (want %v)", st, at)
	}
	w.clock.Advance(time.Hour)
	w.setMethod(core.ConfirmUpstream, true)
	if st, _ = w.conf.Settings(w.ctx); st.MethodChangedAt == nil || !st.MethodChangedAt.Equal(at) {
		t.Fatalf("a change that keeps the method moved the time: %+v", st)
	}
}
