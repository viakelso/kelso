package confirm_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/evidence"
)

// ADR-0027 §4: the confirmation settings change through the host command at once, and through an owner's API call only
// with a confirmation in the current method and the approval of a second owner or admin
// (kelso.settings.confirmations@1), whose requester never decides it.

// admin adds an active admin linked to sub at the fake, signed in through it, with a passkey when key is set.
func (w *world) admin(name, sub string, key *webauthntest.Key) core.Principal {
	w.t.Helper()
	fx := team.New(w.t, w.db)
	id := core.UserID(fx.Member(string(w.wsp), fx.Account(name), name, "admin"))
	si := w.enrolLink(id, sub)
	if key != nil {
		w.enrolPasskey(id, key)
	}
	return w.sessionPrincipal(id, si.Principal.WebSession)
}

// newKey is a passkey of the test's relying party.
func newKey() *webauthntest.Key { return webauthntest.New(origin, rpID, webauthntest.ES256) }

// approvePasskey approves id as p with key, in the passkey method.
func (w *world) approvePasskey(p core.Principal, key *webauthntest.Key, id core.ApprovalID) error {
	w.t.Helper()
	sts, err := w.apr.Statement(w.ctx, p, []core.ApprovalID{id})
	if err != nil {
		return err
	}
	as, err := key.AssertRaw(assertOptions(sts.Challenge[:]), webauthntest.Options{})
	if err != nil {
		w.t.Fatal(err)
	}
	ev, err := evidence.Evidence{ST: sts.Statement, Who: string(p.Root()), Cred: as.CredentialID,
		WA: evidence.Assertion{AD: as.AuthenticatorData, CDJ: as.ClientDataJSON, Sig: as.Signature}}.Encode()
	if err != nil {
		w.t.Fatal(err)
	}
	_, err = w.apr.Decide(w.ctx, p, core.DecisionInput{IDs: []core.ApprovalID{id}, Verdict: approvals.VerdictApprove,
		ChallengeID: sts.ChallengeID, Evidence: ev, PreviewSeen: true})
	return err
}

// assertOptions are WebAuthn request options over challenge.
func assertOptions(challenge []byte) []byte {
	b, _ := json.Marshal(map[string]any{"challenge": base64.RawURLEncoding.EncodeToString(challenge), "rpId": rpID})
	return b
}

// execute runs an approved internal op as the pipeline does: claim, the op in a transaction, finish.
func (w *world) execute(id core.ApprovalID) error {
	w.t.Helper()
	cl, err := w.apr.Claim(w.ctx, w.wsp, id)
	if err != nil {
		return err
	}
	op := w.conf.With(w.up.Ops())[cl.Approval.Op]
	if op == nil || cl.Decision.Outcome != core.OutcomeAllow {
		w.t.Fatalf("claimed %s: %+v", cl.Approval.Op, cl.Decision)
	}
	err = w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		_, err := op.Execute(w.ctx, q, cl.Approval)
		return err
	})
	res := core.ExecutionResult{Status: core.ApprovalExecuted}
	if err != nil {
		res = core.ExecutionResult{Status: core.ApprovalFailed, Code: string(kelso.CodeOf(err))}
	}
	if ferr := w.apr.Finish(w.ctx, w.wsp, id, res); ferr != nil {
		w.t.Fatal(ferr)
	}
	return err
}

func (w *world) settings() confirm.Settings {
	w.t.Helper()
	st, err := w.conf.Settings(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	return st
}

// changeAs is p's API change of the settings, with a verified step-up of its own.
func (w *world) changeAs(p core.Principal, st confirm.Settings, ack bool) (*core.Approval, error) {
	_, held, err := w.conf.Change(core.WithStepUp(w.ctx), p, st, confirm.ChangeOptions{Acknowledged: ack})
	return held, err
}

// A method change through the API stays held until a second owner or admin approves it; the requester can't
// approve it; once approved it runs, ending the open challenges, and the entry names the approval.
func TestSettingsChangeHeldForSecondAdmin(t *testing.T) {
	w := newWorld(t, opts{team: true})
	ownerKey, carolKey := newKey(), newKey()
	w.enrolPasskey(w.ownerID, ownerKey)
	carol := w.admin("Carol", "carol", carolKey)

	held, err := w.changeAs(w.owner, confirm.Settings{Method: core.ConfirmUpstream, FloorPasskey: true}, false)
	if err != nil || held == nil || held.Op != core.OpSettingsConfirmations {
		t.Fatalf("not held: %+v %v", held, err)
	}
	if st := w.settings(); st.Method != core.ConfirmPasskey {
		t.Fatalf("changed before the approval: %+v", st)
	}
	// The requester's own user never decides it.
	if err := w.approvePasskey(w.owner, ownerKey, held.ID); err == nil {
		t.Fatal("the requester approved their own settings change")
	}
	if w.status(held.ID) != core.ApprovalPending {
		t.Fatal("not pending")
	}
	step := w.stepUpChallenge(w.owner, "aaaaaaaaaaaaaaaaaaaaaaaaaa") // an open challenge the switch ends
	if err := w.approvePasskey(carol, carolKey, held.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.execute(held.ID); err != nil {
		t.Fatal(err)
	}
	if st := w.settings(); st.Method != core.ConfirmUpstream || !st.FloorPasskey {
		t.Fatalf("settings: %+v", st)
	}
	if st := w.confirmStatus(w.owner, string(step.ID)); st != core.ConfirmStatusExpired {
		t.Fatalf("an open challenge outlived the switch: %s", st)
	}
	var found bool
	for _, e := range w.audit.Entries() {
		if e.Event == audit.EventSettingsConfirmationsChanged && e.Fields["approval"] == string(held.ID) &&
			e.Fields["by"] == string(w.ownerID) && e.Fields["via"] == "api" {
			found = true
		}
	}
	if !found {
		t.Fatal("no settings.confirmations_changed naming the approval")
	}
}

// In a workspace with one owner or admin the API refuses (host_only) and the host command works. Without the
// request's own step-up, or by someone who isn't an owner, nothing is held.
func TestSettingsChangeOneAdminHostOnly(t *testing.T) {
	w := newWorld(t, opts{team: true})
	_, err := w.changeAs(w.owner, confirm.Settings{Method: core.ConfirmUpstream}, false)
	code(t, err, problem.HostOnly)
	if _, err := w.conf.SetHost(w.ctx, confirm.Settings{Method: core.ConfirmUpstream}, confirm.ChangeOptions{Host: true}, ""); err != nil {
		t.Fatal(err)
	}
	if st := w.settings(); st.Method != core.ConfirmUpstream {
		t.Fatalf("host command: %+v", st)
	}

	w.admin("Carol", "carol", nil)
	_, _, err = w.conf.Change(w.ctx, w.owner, confirm.Settings{Method: core.ConfirmPasskey}, confirm.ChangeOptions{})
	code(t, err, problem.StepUpRequired)
	bob := w.sessionPrincipal(w.bobID, w.signIn("bob").Principal.WebSession)
	_, err = w.changeAs(bob, confirm.Settings{Method: core.ConfirmPasskey}, false)
	code(t, err, problem.InsufficientScope)
}

// Setting allow_password_only needs the acknowledgement and the second person.
func TestSettingsPasswordOnlyNeedsAcknowledgement(t *testing.T) {
	w := newWorld(t, opts{team: true})
	w.admin("Carol", "carol", nil)
	w.setMethod(core.ConfirmUpstream, false)
	_, err := w.changeAs(w.owner, confirm.Settings{Method: core.ConfirmUpstream, AllowPasswordOnly: true}, false)
	code(t, err, problem.InvalidInput)
	held, err := w.changeAs(w.owner, confirm.Settings{Method: core.ConfirmUpstream, AllowPasswordOnly: true}, true)
	if err != nil || held == nil || held.Bind["allow_password_only"] != "true" || held.Bind["password_only_ack"] == "" {
		t.Fatalf("not held with its acknowledgement: %+v %v", held, err)
	}
	if w.settings().AllowPasswordOnly {
		t.Fatal("allowed before the second person")
	}
	// The host command needs it too (--accept-password-only).
	_, err = w.conf.SetHost(w.ctx, confirm.Settings{Method: core.ConfirmUpstream, AllowPasswordOnly: true}, confirm.ChangeOptions{Host: true}, "")
	code(t, err, problem.InvalidInput)
}

// An API switch back to passkey by an owner without a passkey fails; the host command works.
func TestSettingsSwitchToPasskeyNeedsAPasskey(t *testing.T) {
	w := newWorld(t, opts{team: true})
	w.admin("Carol", "carol", nil)
	w.setMethod(core.ConfirmUpstream, false)
	_, err := w.changeAs(w.owner, confirm.Settings{Method: core.ConfirmPasskey}, false)
	code(t, err, problem.Conflict)
	if _, err := w.conf.SetHost(w.ctx, confirm.Settings{Method: core.ConfirmPasskey}, confirm.ChangeOptions{Host: true}, ""); err != nil {
		t.Fatal(err)
	}
	w.enrolPasskey(w.ownerID, newKey())
	w.setMethod(core.ConfirmUpstream, false)
	if held, err := w.changeAs(w.owner, confirm.Settings{Method: core.ConfirmPasskey}, false); err != nil || held == nil {
		t.Fatalf("with a passkey: %+v %v", held, err)
	}
}

// The switch invalidates a pending hand-off and an approval statement built in passkey mode: switching to upstream
// and back doesn't revive either.
func TestSettingsSwitchInvalidates(t *testing.T) {
	w := newWorld(t, opts{})
	ownerKey := newKey()
	w.enrolPasskey(w.ownerID, ownerKey)
	a := w.hold("before the switch")
	sts := w.statement(a.ID)
	step := w.stepUpChallenge(w.owner, "bbbbbbbbbbbbbbbbbbbbbbbbbb")
	w.setMethod(core.ConfirmUpstream, false)
	w.setMethod(core.ConfirmPasskey, false)
	if st := w.confirmStatus(w.owner, string(step.ID)); st != core.ConfirmStatusExpired {
		t.Fatalf("hand-off: %s", st)
	}
	as, err := ownerKey.AssertRaw(assertOptions(sts.Challenge[:]), webauthntest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := evidence.Evidence{ST: sts.Statement, Who: string(w.ownerID), Cred: as.CredentialID,
		WA: evidence.Assertion{AD: as.AuthenticatorData, CDJ: as.ClientDataJSON, Sig: as.Signature}}.Encode()
	_, err = w.apr.Decide(w.ctx, w.owner, core.DecisionInput{IDs: []core.ApprovalID{a.ID}, Verdict: approvals.VerdictApprove,
		ChallengeID: sts.ChallengeID, Evidence: ev, PreviewSeen: true})
	if err == nil || w.status(a.ID) != core.ApprovalPending {
		t.Fatalf("a statement built before the switch decided: %v", err)
	}
}

// A held change runs only against the settings it replaced: changed since by the host, it fails with conflict.
func TestSettingsHeldChangeRunsAgainstItsBase(t *testing.T) {
	w := newWorld(t, opts{team: true})
	carolKey := newKey()
	carol := w.admin("Carol", "carol", carolKey)
	held, err := w.changeAs(w.owner, confirm.Settings{Method: core.ConfirmUpstream}, false)
	if err != nil || held == nil {
		t.Fatal(err)
	}
	if err := w.approvePasskey(carol, carolKey, held.ID); err != nil {
		t.Fatal(err)
	}
	w.setMethod(core.ConfirmPasskey, false) // unchanged: nothing written
	if _, err := w.conf.SetHost(w.ctx, confirm.Settings{Method: core.ConfirmPasskey, FloorPasskey: true}, confirm.ChangeOptions{Host: true}, ""); err != nil {
		t.Fatal(err)
	}
	err = w.execute(held.ID)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.Conflict {
		t.Fatalf("ran against other settings: %v", err)
	}
	if st := w.settings(); st.Method != core.ConfirmPasskey {
		t.Fatalf("settings: %+v", st)
	}
}

// A held change runs only while its requester is still an owner: demoted to admin after asking, the approved change
// fails at execution and nothing changes.
func TestSettingsHeldChangeNeedsAnOwnerAtExecution(t *testing.T) {
	w := newWorld(t, opts{team: true})
	ownerKey, carolKey := newKey(), newKey()
	w.enrolPasskey(w.ownerID, ownerKey)
	carol := w.admin("Carol", "carol", carolKey)
	fx := team.New(t, w.db)
	fx.Member(string(w.wsp), fx.Account("Dave"), "dave", "owner") // the last-owner lock keeps one owner
	held, err := w.changeAs(w.owner, confirm.Settings{Method: core.ConfirmUpstream, FloorPasskey: true}, false)
	if err != nil || held == nil {
		t.Fatalf("not held: %v", err)
	}
	fx.Exec(`UPDATE role_bindings SET role_id = (SELECT id FROM roles WHERE workspace_id = $1 AND name = 'admin')
		WHERE workspace_id = $1 AND user_id = $2 AND role_id = (SELECT id FROM roles WHERE workspace_id = $1 AND name = 'owner')`,
		string(w.wsp), string(w.ownerID))
	if err := w.approvePasskey(carol, carolKey, held.ID); err != nil {
		t.Fatal(err)
	}
	err = w.execute(held.ID)
	if err == nil || w.settings().Method != core.ConfirmPasskey {
		t.Fatalf("a demoted owner's change ran: %v %+v", err, w.settings())
	}
}

// settings.confirmations_changed stands alone: it names the acknowledgement of password-only sign-ins and the floor
// passkey and password-only values it replaced.
func TestSettingsEntryNamesWhatItReplaced(t *testing.T) {
	w := newWorld(t, opts{})
	if _, err := w.conf.SetHost(w.ctx, confirm.Settings{Method: core.ConfirmUpstream, FloorPasskey: true, AllowPasswordOnly: true},
		confirm.ChangeOptions{Host: true, Acknowledged: true}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := w.conf.SetHost(w.ctx, confirm.Settings{Method: core.ConfirmUpstream}, confirm.ChangeOptions{Host: true}, ""); err != nil {
		t.Fatal(err)
	}
	var es []core.AuditEntry
	for _, e := range w.audit.Entries() {
		if e.Event == audit.EventSettingsConfirmationsChanged {
			es = append(es, e)
		}
	}
	if len(es) != 2 {
		t.Fatalf("entries: %d", len(es))
	}
	if ack, _ := es[0].Fields["password_only_ack"].(string); !strings.HasPrefix(ack, "host ") {
		t.Fatalf("the acknowledgement: %v", es[0].Fields)
	}
	f := es[1].Fields
	if f["previous_floor_passkey"] != "on" || f["previous_allow_password_only"] != true || f["floor_passkey"] != "off" {
		t.Fatalf("what it replaced: %v", f)
	}
}

// A change over settings that changed since the caller read them (another change, the host command) is a conflict:
// the service checks the If-Match where it changes them, after the route's own read.
func TestSettingsChangeIfMatch(t *testing.T) {
	w := newWorld(t, opts{team: true})
	w.admin("Carol", "carol", nil)
	seen := w.settings().ETag()
	w.setMethod(core.ConfirmUpstream, false) // a concurrent change
	next := confirm.Settings{Method: core.ConfirmUpstream, FloorPasskey: true}
	_, held, err := w.conf.Change(core.WithStepUp(w.ctx), w.owner, next, confirm.ChangeOptions{IfMatch: seen})
	code(t, err, problem.Conflict)
	if held != nil {
		t.Fatal("held over stale settings")
	}
	if _, held, err = w.conf.Change(core.WithStepUp(w.ctx), w.owner, next, confirm.ChangeOptions{IfMatch: w.settings().ETag()}); err != nil || held == nil {
		t.Fatalf("current If-Match: %+v %v", held, err)
	}
}
