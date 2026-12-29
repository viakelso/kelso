package confirm_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/pkg/evidence"
)

// ADR-0027 §1: under per_person, the default setting, a passkey is accepted from anyone who has one and is their
// default; someone without one confirms at the provider when its settings can take confirmations. Whether such a
// confirmation proves enough is decided by its own ID token, never by an earlier sign-in.

func (w *world) person(user core.UserID) (core.ConfirmMethod, bool) {
	w.t.Helper()
	m, needed, err := w.conf.Person(w.ctx, user)
	if err != nil {
		w.t.Fatal(err)
	}
	return m, needed
}

func TestPerPersonMethod(t *testing.T) {
	w := newWorld(t, opts{perPerson: true})
	if st := w.settings(); st.Method != core.ConfirmPerPerson || st.FloorPasskey {
		t.Fatalf("default settings %+v", st)
	}
	// Without a passkey, at a provider that asks for amr_any: the provider.
	if m, needed := w.person(w.ownerID); m != core.ConfirmUpstream || needed {
		t.Fatalf("owner: %s %v", m, needed)
	}
	// A weaker sign-in (no amr) changes neither the method nor what a confirmation needs.
	w.signInWith(fakes.OIDCLogin{Subject: "owner"})
	if m, needed := w.person(w.ownerID); m != core.ConfirmUpstream || needed {
		t.Fatalf("owner after a weak sign-in: %s %v", m, needed)
	}
	a := w.hold("ship it")
	if ok, _, err := w.conf.Eligible(w.ctx, w.wsp, w.ownerID, core.ConfirmApproval, string(a.ID)); err != nil || !ok {
		t.Fatalf("owner eligible after a weak sign-in: %v %v", ok, err)
	}
	// A confirmation at the provider is held to its own token: one without amr proves nothing and is refused.
	sts := w.statement(a.ID)
	if sts.Method != core.ConfirmUpstream {
		t.Fatalf("statement method %s", sts.Method)
	}
	w.clock.Advance(time.Second)
	code(t, w.callback(w.confirmAs(w.owner, sts.ChallengeID, fakes.OIDCLogin{Subject: "owner"})), problem.UpstreamAuthFailed)
	if st := w.status(a.ID); st != core.ApprovalPending {
		t.Fatalf("status after a weak confirmation %s", st)
	}
	// With a passkey, it is the default; the provider can still be asked for.
	w.enrolPasskey(w.ownerID, newKey())
	if m, needed := w.person(w.ownerID); m != core.ConfirmPasskey || needed {
		t.Fatalf("owner with a passkey: %s %v", m, needed)
	}
	req, h := w.stepUpRequest("a")
	if ch, err := w.conf.CreateStepUp(core.WithConfirmMethod(w.ctx, core.ConfirmUpstream), w.owner, req, h); err != nil || ch.Method != core.ConfirmUpstream {
		t.Fatalf("owner's step-up at the provider %+v %v", ch, err)
	}
}

// A provider whose settings can't take confirmations (no acr_any/amr_any, password-only not allowed) leaves everyone
// to a passkey: those without one are asked to add one, and an approval waits for it.
func TestPerPersonProviderCantProve(t *testing.T) {
	w := newWorld(t, opts{perPerson: true, amrAny: []string{}})
	if m, needed := w.person(w.ownerID); m != core.ConfirmPasskey || !needed {
		t.Fatalf("owner: %s %v", m, needed)
	}
	req, h := w.stepUpRequest("a")
	_, err := w.conf.CreateStepUp(core.WithConfirmMethod(w.ctx, core.ConfirmUpstream), w.owner, req, h)
	code(t, err, problem.ConfirmationMethodMismatch)
	a := w.hold("ship it")
	ok, why, err := w.conf.Eligible(w.ctx, w.wsp, w.ownerID, core.ConfirmApproval, string(a.ID))
	if err != nil || ok || why != core.PendingPasskeyRequired {
		t.Fatalf("eligible: %v %s %v", ok, why, err)
	}
	w.enrolPasskey(w.ownerID, newKey())
	if m, needed := w.person(w.ownerID); m != core.ConfirmPasskey || needed {
		t.Fatalf("owner with a passkey: %s %v", m, needed)
	}
	if ok, _, err := w.conf.Eligible(w.ctx, w.wsp, w.ownerID, core.ConfirmApproval, string(a.ID)); err != nil || !ok {
		t.Fatalf("eligible with a passkey: %v %v", ok, err)
	}
	// Allowing password-only sign-ins lets the provider take confirmations again.
	if _, err := w.conf.SetHost(w.ctx, confirm.Settings{Method: core.ConfirmPerPerson, AllowPasswordOnly: true}, confirm.ChangeOptions{Host: true, Acknowledged: true}, ""); err != nil {
		t.Fatal(err)
	}
	if m, _ := w.person(w.bobID); m != core.ConfirmUpstream {
		t.Fatalf("bob with password-only allowed: %s", m)
	}
}

// A provider-strong person approves at the provider by default, and with their passkey when they ask for it; each
// approval.decided names the method.
func TestPerPersonApprovals(t *testing.T) {
	w := newWorld(t, opts{perPerson: true})
	a := w.hold("at the provider")
	sts := w.statement(a.ID)
	w.clock.Advance(time.Second)
	if err := w.callback(w.confirmAs(w.owner, sts.ChallengeID, strong("owner"))); err != nil {
		t.Fatalf("callback: %v", err)
	}
	if st := w.status(a.ID); st != core.ApprovalApproved {
		t.Fatalf("status %s", st)
	}

	key := newKey()
	w.enrolPasskey(w.ownerID, key)
	b := w.hold("with a passkey")
	ctx := core.WithConfirmMethod(w.ctx, core.ConfirmPasskey)
	st, err := w.apr.Statement(ctx, w.owner, []core.ApprovalID{b.ID})
	if err != nil {
		t.Fatal(err)
	}
	as, err := key.AssertRaw(assertOptions(st.Challenge[:]))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := evidence.Evidence{ST: st.Statement, Who: string(w.ownerID), Cred: as.CredentialID,
		WA: evidence.Assertion{AD: as.AuthenticatorData, CDJ: as.ClientDataJSON, Sig: as.Signature}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.apr.Decide(w.ctx, w.owner, core.DecisionInput{IDs: []core.ApprovalID{b.ID}, Verdict: approvals.VerdictApprove,
		ChallengeID: st.ChallengeID, Evidence: ev}); err != nil {
		t.Fatalf("passkey approve under per_person: %v", err)
	}
	var methods []any
	for _, e := range w.audit.Entries() {
		if e.Event == audit.EventApprovalDecided {
			methods = append(methods, e.Fields["method"])
		}
	}
	if len(methods) != 2 || methods[0] != string(core.ConfirmUpstream) || methods[1] != string(core.ConfirmPasskey) {
		t.Fatalf("approval.decided methods %v", methods)
	}
}

// floor_passkey stays its own setting under per_person: a provider-strong person's floor approval needs both halves.
func TestPerPersonFloor(t *testing.T) {
	w := newWorld(t, opts{perPerson: true, team: true, floor: confirm.FloorRoutes{}.Classify})
	if err := w.conf.SetSettings(w.ctx, confirm.Settings{Method: core.ConfirmPerPerson, FloorPasskey: true}, ""); err != nil {
		t.Fatal(err)
	}
	key := newKey()
	w.enrolPasskey(w.ownerID, key)
	a := w.holdFloor("delete it")
	sts, err := w.apr.Statement(core.WithConfirmMethod(w.ctx, core.ConfirmUpstream), w.owner, []core.ApprovalID{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.upstreamHalf(w.owner, sts.ChallengeID, "owner"); err != nil {
		t.Fatal(err)
	}
	if w.status(a.ID) != core.ApprovalPending {
		t.Fatal("the upstream half alone decided a floor approval under per_person")
	}
	if err := w.passkeyHalf(w.owner, key, sts.ChallengeID, sts.Challenge[:]); err != nil {
		t.Fatal(err)
	}
	if w.status(a.ID) != core.ApprovalApproved {
		t.Fatal("both halves didn't decide it")
	}
	// bob is provider-strong without a passkey: a floor approval waits for one.
	b := w.holdFloor("and this")
	ok, why, err := w.conf.Eligible(w.ctx, w.wsp, w.bobID, core.ConfirmApproval, string(b.ID))
	if err != nil || ok || why != core.PendingFloorPasskeyRequired {
		t.Fatalf("eligible: %v %s %v", ok, why, err)
	}
}

// The settings take per_person from the host without a provider (everyone confirms with a passkey then), and from
// an owner through the held change; the provider can be removed under it.
func TestPerPersonSettings(t *testing.T) {
	w := newWorld(t, opts{})
	if _, err := w.conf.SetHost(w.ctx, confirm.Settings{Method: core.ConfirmPerPerson}, confirm.ChangeOptions{Host: true}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := w.conf.SetHost(w.ctx, confirm.Settings{Method: "sometimes"}, confirm.ChangeOptions{Host: true}, ""); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("an unknown method: %v", err)
	}
	// Everyone who signs in through it has a passkey (the provider is not their only way in).
	w.enrolPasskey(w.ownerID, newKey())
	w.enrolPasskey(w.bobID, newKey())
	if err := w.up.Delete(w.ctx, w.idp, upstream.ChangeOptions{Host: true}); err != nil {
		t.Fatalf("remove the provider under per_person: %v", err)
	}
	if m, needed := w.person(w.ownerID); m != core.ConfirmPasskey || needed {
		t.Fatalf("owner without a provider: %s %v", m, needed)
	}
}
