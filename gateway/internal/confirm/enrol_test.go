package confirm_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

// A first passkey under the floor passkey registers once a second owner or admin approved it, with the user's upstream
// step-up; the allowance is checked when the registration finishes and is used once.

// addPasskey finishes registering add as p with an upstream step-up of POST /v1/me/passkeys: the step-up must not be
// a floor action (p has no passkey yet).
func (w *world) addPasskey(p core.Principal, sub string, add core.WebAuthnResponse) (core.Passkey, error) {
	w.t.Helper()
	body, err := json.Marshal(add)
	if err != nil {
		w.t.Fatal(err)
	}
	req := core.StepUpRequest{Workspace: string(w.wsp), Method: http.MethodPost, Route: "/v1/me/passkeys",
		Params: map[string]string{}, Body: body}
	h, err := authn.StepUpRequestHash(req)
	if err != nil {
		w.t.Fatal(err)
	}
	ch, err := w.conf.CreateStepUp(w.ctx, p, req, h)
	if err != nil {
		w.t.Fatalf("the first passkey's step-up: %v", err)
	}
	if ch.Floor {
		w.t.Fatal("a first passkey's step-up is a floor action")
	}
	if err := w.upstreamHalf(p, string(ch.ID), sub); err != nil {
		w.t.Fatal(err)
	}
	return w.authn.AddPasskey(w.ctx, p, add, core.StepUp{Request: req,
		Assertion: core.StepUpAssertion{ChallengeID: string(ch.ID), Method: string(core.ConfirmUpstream)}})
}

// registration is a new passkey's ceremony for p: its options, and key's response named name.
func (w *world) registration(p core.Principal, key *webauthntest.Key, name string) core.WebAuthnResponse {
	w.t.Helper()
	o, err := w.authn.AddPasskeyOptions(w.ctx, p)
	if err != nil {
		w.t.Fatalf("options: %v", err)
	}
	resp, err := key.Register(o.PublicKey)
	if err != nil {
		w.t.Fatal(err)
	}
	return core.WebAuthnResponse{ChallengeID: o.ChallengeID, Name: name, Credential: resp}
}

// approveEnrol has carol approve id with both halves, and runs it.
func (w *world) approveEnrol(carol core.Principal, carolKey *webauthntest.Key, id core.ApprovalID) {
	w.t.Helper()
	sts := w.statement2(carol, id)
	if err := w.upstreamHalf(carol, sts.ChallengeID, "carol"); err != nil {
		w.t.Fatal(err)
	}
	if err := w.passkeyHalf(carol, carolKey, sts.ChallengeID, sts.Challenge[:]); err != nil {
		w.t.Fatal(err)
	}
	if err := w.execute(id); err != nil {
		w.t.Fatal(err)
	}
}

// End to end through the passkey service: held, approved by a second admin, then registered with the user's own
// upstream step-up (not a floor action: the user has no passkey yet). The allowance is used by it.
func TestFirstPasskeyRegistersAfterApproval(t *testing.T) {
	w, _ := floorWorld(t)
	carolKey := newKey()
	carol := w.admin("Carol", "carol", carolKey)
	bob := w.sessionPrincipal(w.bobID, w.signIn("bob").Principal.WebSession)
	_, err := w.authn.AddPasskeyOptions(w.ctx, bob)
	var held *core.HeldError
	if !errors.As(err, &held) || held.Approval.Op != core.OpPasskeyEnrol {
		t.Fatalf("not held: %v", err)
	}
	w.approveEnrol(carol, carolKey, held.Approval.ID)
	bobKey := newKey()
	pk, err := w.addPasskey(bob, "bob", w.registration(bob, bobKey, "bob's key"))
	if err != nil || pk.Name != "bob's key" {
		t.Fatalf("the approved first passkey: %+v %v", pk, err)
	}
	// A further passkey is a floor action now: its step-up needs the passkey half too.
	req, _ := w.settingsRequest("passkey")
	req.Method, req.Route, req.Body = http.MethodPost, "/v1/me/passkeys", json.RawMessage(`{}`)
	h, err := authn.StepUpRequestHash(req)
	if err != nil {
		t.Fatal(err)
	}
	if ch, err := w.conf.CreateStepUp(w.ctx, bob, req, h); err != nil || !ch.Floor {
		t.Fatalf("a further passkey's step-up: %+v %v", ch.Floor, err)
	}
}

// A registration begun while the floor passkey was off, finished after it was turned on, needs the allowance at
// its finish: options aren't enough.
func TestFirstPasskeyAllowanceCheckedAtFinish(t *testing.T) {
	w := newWorld(t, opts{team: true, floor: confirm.FloorRoutes{}.Classify})
	w.enrolPasskey(w.ownerID, newKey())
	if err := w.conf.SetSettings(w.ctx, confirm.Settings{Method: core.ConfirmUpstream}, ""); err != nil {
		t.Fatal(err)
	}
	bob := w.sessionPrincipal(w.bobID, w.signIn("bob").Principal.WebSession)
	add := w.registration(bob, newKey(), "early")
	if err := w.conf.SetSettings(w.ctx, confirm.Settings{Method: core.ConfirmUpstream, FloorPasskey: true}, ""); err != nil {
		t.Fatal(err)
	}
	_, err := w.addPasskey(bob, "bob", add)
	code(t, err, problem.FloorPasskeyRequired)
	if has := w.passkeys(bob); has != 0 {
		t.Fatalf("registered without the allowance: %d", has)
	}
}

// The allowance is used once: a second registration on it is refused.
func TestFirstPasskeyAllowanceUsedOnce(t *testing.T) {
	w, _ := floorWorld(t)
	carolKey := newKey()
	carol := w.admin("Carol", "carol", carolKey)
	bob := w.sessionPrincipal(w.bobID, w.signIn("bob").Principal.WebSession)
	held, err := w.conf.Allow(w.ctx, bob)
	if err != nil || held == nil {
		t.Fatalf("not held: %v", err)
	}
	w.approveEnrol(carol, carolKey, held.ID)
	if err := w.conf.Consume(w.ctx, bob, w.spentAddStepUp(bob, "bob", nil)); err != nil {
		t.Fatalf("the approved allowance: %v", err)
	}
	code(t, w.conf.Consume(w.ctx, bob, w.spentAddStepUp(bob, "bob", nil)), problem.FloorPasskeyRequired)
	// Used, it no longer lets a registration start either: the next one is held again.
	if again, err := w.conf.Allow(w.ctx, bob); err != nil || again == nil || again.ID == held.ID {
		t.Fatalf("a used allowance let a registration start: %+v %v", again, err)
	}
}

// passkeys counts p's passkeys.
func (w *world) passkeys(p core.Principal) int {
	w.t.Helper()
	pks, err := w.authn.ListPasskeys(w.ctx, p)
	if err != nil {
		w.t.Fatal(err)
	}
	return len(pks)
}

// spentAddStepUp is p's step-up of POST /v1/me/passkeys, confirmed and spent as the registration spends it: the
// upstream half, and the passkey half with key when it is a floor action.
func (w *world) spentAddStepUp(p core.Principal, sub string, key *webauthntest.Key) core.ConfirmChallengeID {
	w.t.Helper()
	req := core.StepUpRequest{Workspace: string(w.wsp), Method: http.MethodPost, Route: "/v1/me/passkeys",
		Params: map[string]string{}, Body: json.RawMessage(`{"name":"` + ids.New(ids.PrefixChallenge) + `"}`)}
	h, err := authn.StepUpRequestHash(req)
	if err != nil {
		w.t.Fatal(err)
	}
	ch, err := w.conf.CreateStepUp(w.ctx, p, req, h)
	if err != nil {
		w.t.Fatal(err)
	}
	if ch.Floor != (key != nil) {
		w.t.Fatalf("floor %v, passkey %v", ch.Floor, key != nil)
	}
	if err := w.upstreamHalf(p, string(ch.ID), sub); err != nil {
		w.t.Fatal(err)
	}
	if key != nil {
		if err := w.passkeyHalf(p, key, string(ch.ID), floorValue(w.t, ch)); err != nil {
			w.t.Fatal(err)
		}
	}
	if err := w.spendStepUp(p, h, ch.ID); err != nil {
		w.t.Fatal(err)
	}
	return ch.ID
}

// Two registrations of a first passkey race: both step-ups were spent while the user had no passkey, so neither gave a
// passkey. The one that finishes after the other stored its passkey still needs the allowance, which the first used: it
// is refused, not let through as a further passkey. A further passkey whose step-up gave the passkey half needs no
// allowance.
func TestFirstPasskeyRaceNeedsTheAllowance(t *testing.T) {
	w, _ := floorWorld(t)
	carolKey := newKey()
	carol := w.admin("Carol", "carol", carolKey)
	bob := w.sessionPrincipal(w.bobID, w.signIn("bob").Principal.WebSession)
	held, err := w.conf.Allow(w.ctx, bob)
	if err != nil || held == nil {
		t.Fatalf("not held: %v", err)
	}
	w.approveEnrol(carol, carolKey, held.ID)
	late := w.spentAddStepUp(bob, "bob", nil)
	bobKey := newKey()
	if _, err := w.addPasskey(bob, "bob", w.registration(bob, bobKey, "first")); err != nil {
		t.Fatalf("the first registration: %v", err)
	}
	code(t, w.conf.Consume(w.ctx, bob, late), problem.FloorPasskeyRequired)
	if err := w.conf.Consume(w.ctx, bob, w.spentAddStepUp(bob, "bob", bobKey)); err != nil {
		t.Fatalf("a further passkey with both halves: %v", err)
	}
}
