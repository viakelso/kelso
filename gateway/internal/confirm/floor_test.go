package confirm_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/grant"
)

// ADR-0027 §7: with floor_passkey on in the upstream method, a floor action needs the upstream confirmation and then a
// passkey assertion over the same bound value, on one challenge.

var cl = core.ClientInfo{RemoteAddr: "192.0.2.7"}

// floorWorld is a workspace in the upstream method with the floor passkey on, the gateway's floor routes, and an
// owner with a passkey.
func floorWorld(t *testing.T) (*world, *webauthntest.Key) { return floorWorldWith(t, opts{}) }

// floorWorldWith is floorWorld with more options.
func floorWorldWith(t *testing.T, o opts) (*world, *webauthntest.Key) {
	t.Helper()
	o.team, o.floor = true, confirm.FloorRoutes{}.Classify
	w := newWorld(t, o)
	key := newKey()
	w.enrolPasskey(w.ownerID, key)
	if err := w.conf.SetSettings(w.ctx, confirm.Settings{Method: core.ConfirmUpstream, FloorPasskey: true}, ""); err != nil {
		t.Fatal(err)
	}
	return w, key
}

// settingsRequest is a step-up request of a floor route: the confirmation settings.
func (w *world) settingsRequest(method string) (core.StepUpRequest, [32]byte) {
	w.t.Helper()
	req := core.StepUpRequest{Workspace: string(w.wsp), Method: "PUT", Route: "/v1/admin/settings/confirmations",
		Params: map[string]string{}, Body: json.RawMessage(`{"method":"` + method + `"}`)}
	h, err := authn.StepUpRequestHash(req)
	if err != nil {
		w.t.Fatal(err)
	}
	return req, h
}

// passkeyHalf is p's assertion with key over bound on challenge id (POST /v1/confirm/{challenge}/passkey).
func (w *world) passkeyHalf(p core.Principal, key *webauthntest.Key, id string, bound []byte) error {
	w.t.Helper()
	a, err := key.Assert(assertOptions(bound))
	if err != nil {
		w.t.Fatal(err)
	}
	_, err = w.conf.ConfirmPasskey(w.ctx, p, id, a, cl)
	return err
}

// floorValue is the value a floor step-up's passkey half signs: its options' challenge.
func floorValue(t *testing.T, ch core.ConfirmChallenge) []byte {
	t.Helper()
	if ch.Options == nil {
		t.Fatal("a floor step-up without passkey options")
	}
	var pk struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(ch.Options.PublicKey, &pk); err != nil {
		t.Fatal(err)
	}
	b, err := base64.RawURLEncoding.DecodeString(pk.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// upstreamHalf is p's fresh sign-in as sub at the provider for challenge id, a second after anything before it.
func (w *world) upstreamHalf(p core.Principal, id, sub string) error {
	w.clock.Advance(time.Second)
	return w.callback(w.confirmAs(p, id, strong(sub)))
}

// spendStepUp is the repeated request's step-up (VerifyStepUp in the upstream form).
func (w *world) spendStepUp(p core.Principal, h [32]byte, id core.ConfirmChallengeID) error {
	return w.authn.VerifyStepUp(w.ctx, p, h, core.StepUpAssertion{ChallengeID: string(id), Method: string(core.ConfirmUpstream)})
}

// A floor step-up needs both halves, in order, on one challenge: the passkey alone, or the upstream confirmation
// alone, spends nothing; both do, once.
func TestFloorStepUpNeedsBothHalves(t *testing.T) {
	w, key := floorWorld(t)
	req, h := w.settingsRequest("passkey")
	ch, err := w.conf.CreateStepUp(w.ctx, w.owner, req, h)
	if err != nil || !ch.Floor || ch.Options == nil || ch.Begin == nil {
		t.Fatalf("floor challenge: %+v %v", ch, err)
	}
	code(t, w.passkeyHalf(w.owner, key, string(ch.ID), floorValue(t, ch)), problem.FloorPasskeyRequired)
	if err := w.upstreamHalf(w.owner, string(ch.ID), "owner"); err != nil {
		t.Fatal(err)
	}
	if st := w.confirmStatus(w.owner, string(ch.ID)); st != core.ConfirmStatusUpstreamOK {
		t.Fatalf("after the upstream half: %s", st)
	}
	if err := w.spendStepUp(w.owner, h, ch.ID); err == nil {
		t.Fatal("the upstream half alone spent a floor step-up")
	}
	// A passkey assertion over another value doesn't count.
	other := sha256.Sum256([]byte("another request"))
	if err := w.passkeyHalf(w.owner, key, string(ch.ID), other[:]); err == nil {
		t.Fatal("an assertion over another value completed the floor challenge")
	}
	// Nor does one over the request alone: the passkey half signs a value of this challenge's own, so an assertion
	// made for another challenge of the same request (a passkey without a counter) can't be replayed here.
	if err := w.passkeyHalf(w.owner, key, string(ch.ID), h[:]); err == nil {
		t.Fatal("an assertion over the request hash completed the floor challenge")
	}
	if err := w.passkeyHalf(w.owner, key, string(ch.ID), floorValue(t, ch)); err != nil {
		t.Fatal(err)
	}
	if err := w.spendStepUp(w.owner, h, ch.ID); err != nil {
		t.Fatalf("both halves: %v", err)
	}
	if err := w.spendStepUp(w.owner, h, ch.ID); err == nil {
		t.Fatal("spent twice")
	}
	var failed bool
	for _, e := range w.audit.Entries() {
		failed = failed || e.Event == audit.EventConfirmFailed && e.Fields["reason"] == audit.ConfirmFailedFloor
	}
	if !failed {
		t.Fatal("no confirm.failed (floor) for the passkey alone")
	}
}

// An upstream half on challenge X and a passkey half on challenge Y don't combine; a passkey half after the
// challenge expired is refused.
func TestFloorHalvesOnOneChallenge(t *testing.T) {
	w, key := floorWorld(t)
	req, h := w.settingsRequest("passkey")
	x, err := w.conf.CreateStepUp(w.ctx, w.owner, req, h)
	if err != nil {
		t.Fatal(err)
	}
	y, err := w.conf.CreateStepUp(w.ctx, w.owner, req, h)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.upstreamHalf(w.owner, string(x.ID), "owner"); err != nil {
		t.Fatal(err)
	}
	code(t, w.passkeyHalf(w.owner, key, string(y.ID), floorValue(t, y)), problem.FloorPasskeyRequired)
	if w.spendStepUp(w.owner, h, x.ID) == nil || w.spendStepUp(w.owner, h, y.ID) == nil {
		t.Fatal("halves on two challenges combined")
	}
	w.clock.Advance(confirm.ChallengeTTL + time.Second)
	code(t, w.passkeyHalf(w.owner, key, string(x.ID), floorValue(t, x)), problem.NotFound)
}

// Which step-ups are floor actions: the confirmation and provider settings, a personal connection's entry and its following the workspace again, passkeys,
// change sets and setup mode always; turning the two-person rule off; a policy activation or permission settings
// change when it widens, or without If-Match. Other step-ups confirm upstream alone, and a user without a passkey
// can't start a floor one.
func TestFloorRoutes(t *testing.T) {
	widens := false
	f := confirm.FloorRoutes{Activation: func(context.Context, core.WorkspaceID, string, string) (bool, error) { return widens, nil }}
	etag := "abc"
	cases := []struct {
		req  core.StepUpRequest
		want bool
	}{
		{core.StepUpRequest{Method: "PUT", Route: "/v1/admin/settings/confirmations"}, true},
		{core.StepUpRequest{Method: "PUT", Route: "/v1/admin/identity-providers/{idp}"}, true},
		{core.StepUpRequest{Method: "PUT", Route: "/v1/connections/{connection}/policy"}, true},
		{core.StepUpRequest{Method: "POST", Route: "/v1/connections/{connection}/policy/follow"}, true},
		{core.StepUpRequest{Method: "POST", Route: "/v1/me/passkeys"}, true},
		{core.StepUpRequest{Method: "DELETE", Route: "/v1/me/passkeys/{passkey}"}, true},
		{core.StepUpRequest{Method: "POST", Route: "/v1/admin/change-sets/{id}/confirm"}, true},
		{core.StepUpRequest{Method: "POST", Route: "/v1/admin/setup-mode"}, true},
		{core.StepUpRequest{Method: "PUT", Route: "/v1/admin/settings/team", Body: json.RawMessage(`{"two_person":"off"}`)}, true},
		{core.StepUpRequest{Method: "PUT", Route: "/v1/admin/settings/team", Body: json.RawMessage(`{"two_person":"on"}`)}, false},
		{core.StepUpRequest{Method: "POST", Route: "/v1/admin/policies/{version}/activate"}, true},
		{core.StepUpRequest{Method: "POST", Route: "/v1/admin/policies/{version}/activate", ExpectedVersion: &etag}, false},
		{core.StepUpRequest{Method: "PUT", Route: "/v1/admin/permissions"}, true},
		{core.StepUpRequest{Method: "POST", Route: "/v1/admin/connections/{connection}/adopt"}, false},
	}
	for _, c := range cases {
		got, err := f.Classify(context.Background(), core.Principal{}, c.req)
		if err != nil || got != c.want {
			t.Errorf("%s %s: %v %v", c.req.Method, c.req.Route, got, err)
		}
	}
	widens = true
	if got, _ := f.Classify(context.Background(), core.Principal{}, cases[11].req); !got {
		t.Error("a widening activation isn't a floor action")
	}

	w, _ := floorWorld(t)
	ch := w.stepUpChallenge(w.owner, "cccccccccccccccccccccccccc") // adopting a connection: not a floor action
	if ch.Floor {
		t.Fatal("an adoption is a floor action")
	}
	if err := w.upstreamHalf(w.owner, string(ch.ID), "owner"); err != nil {
		t.Fatal(err)
	}
	_, h := w.stepUpRequest("cccccccccccccccccccccccccc")
	if err := w.spendStepUp(w.owner, h, ch.ID); err != nil {
		t.Fatalf("a step-up that isn't a floor action: %v", err)
	}
	bob := w.sessionPrincipal(w.bobID, w.signIn("bob").Principal.WebSession)
	req, sh := w.settingsRequest("passkey")
	_, err := w.conf.CreateStepUp(w.ctx, bob, req, sh)
	code(t, err, problem.FloorPasskeyRequired)
}

// A step-up made before the request counted as a floor action is judged again at its spend: the upstream half alone
// doesn't spend it once it does.
func TestFloorJudgedAgainAtSpend(t *testing.T) {
	widens := false
	f := confirm.FloorRoutes{Activation: func(context.Context, core.WorkspaceID, string, string) (bool, error) { return widens, nil }}
	w := newWorld(t, opts{team: true, floor: f.Classify})
	w.enrolPasskey(w.ownerID, newKey())
	if err := w.conf.SetSettings(w.ctx, confirm.Settings{Method: core.ConfirmUpstream, FloorPasskey: true}, ""); err != nil {
		t.Fatal(err)
	}
	etag := "abc"
	req := core.StepUpRequest{Workspace: string(w.wsp), Method: "POST", Route: "/v1/admin/policies/{version}/activate",
		Params: map[string]string{"version": "2"}, ExpectedVersion: &etag}
	h, _ := authn.StepUpRequestHash(req)
	ch, err := w.conf.CreateStepUp(w.ctx, w.owner, req, h)
	if err != nil || ch.Floor {
		t.Fatalf("%+v %v", ch, err)
	}
	if err := w.upstreamHalf(w.owner, string(ch.ID), "owner"); err != nil {
		t.Fatal(err)
	}
	widens = true
	code(t, w.spendStepUp(w.owner, h, ch.ID), problem.FloorPasskeyRequired)
}

// holdFloor holds a call to a floor op by the agent.
func (w *world) holdFloor(body string) core.Approval { return w.holdFloorOf(body, "acme/api") }

// holdFloorOf is holdFloor with the value of repo that the statement names.
func (w *world) holdFloorOf(body, repo string) core.Approval {
	w.t.Helper()
	input, _ := json.Marshal(map[string]any{"owner": "acme", "repo": "api", "body": body})
	op := "github.repo.delete"
	dh, err := grant.DescriptorHash(string(w.wsp), string(w.con), op+"@1", input)
	if err != nil {
		w.t.Fatal(err)
	}
	d := core.Descriptor{Workspace: w.wsp, Tier: core.TierOp, Action: core.ActionCall, Principal: w.agent, Now: w.clock.Now(),
		Connection: core.ConnectionRef{ID: w.con, Label: "github", Connector: "github", Scope: "shared"},
		Op:         &core.OpRef{ID: op, Version: 1, Kind: "write", Risk: 4},
		Args:       map[string]any{"owner": "acme", "repo": "api", "body": body},
		Targets:    map[string][]string{"repo": {"acme/api"}},
		Session:    core.SessionRef{ID: w.agent.Session, Taint: core.TaintNone}}
	a, err := w.apr.Hold(w.ctx, core.HoldRequest{Origin: core.CameBy(d.Connection.ID, d.Principal.Consumer()), Call: core.CallID(ids.New(ids.PrefixCall)), Descriptor: d, DH: [32]byte(dh),
		Bind: map[string]string{"repo": repo}, N: 1,
		Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"floor"}, Floor: true, Taint: core.TaintNone,
			Approvers: core.ApproverSpec{Roles: []string{"owner", "approver"}}},
		Summary: "Delete acme/api", Preview: kit.Preview{Text: body}, Input: input})
	if err != nil {
		w.t.Fatalf("hold: %v", err)
	}
	return a
}

// A floor-op approval with the upstream confirmation alone is refused; with both halves on its challenge it is
// decided once, with both evidences in the approval.decided entry. An approver without a passkey can't decide it and
// the inbox says floor_passkey_required.
func TestFloorApprovalNeedsBothEvidences(t *testing.T) {
	w, key := floorWorld(t)
	a := w.holdFloor("delete it")
	sts := w.statement(a.ID)
	if err := w.upstreamHalf(w.owner, sts.ChallengeID, "owner"); err != nil {
		t.Fatal(err)
	}
	if w.status(a.ID) != core.ApprovalPending || len(w.ran) != 0 {
		t.Fatal("the upstream half alone decided a floor approval")
	}
	if st := w.confirmStatus(w.owner, sts.ChallengeID); st != core.ConfirmStatusUpstreamOK {
		t.Fatalf("status: %s", st)
	}
	if err := w.passkeyHalf(w.owner, key, sts.ChallengeID, sts.Challenge[:]); err != nil {
		t.Fatal(err)
	}
	if w.status(a.ID) != core.ApprovalApproved {
		t.Fatal("both halves didn't decide it")
	}
	if len(w.ran) != 1 || w.ran[0] != a.ID {
		t.Fatalf("executed %v, want [%s]", w.ran, a.ID)
	}
	var kinds []evidence.Kind
	for _, e := range w.audit.Entries() {
		if e.Event != "approval.decided" {
			continue
		}
		raw, _ := e.Fields["evidence"].([]byte)
		set, err := evidence.DecodeDecisionEvidence(raw)
		if err != nil {
			t.Fatalf("evidence: %v (%T)", err, e.Fields["evidence"])
		}
		for _, it := range set {
			kinds = append(kinds, it.Kind())
		}
	}
	if len(kinds) != 2 || kinds[0] != evidence.KindUpstream || kinds[1] != evidence.KindWebAuthn {
		t.Fatalf("evidences: %v", kinds)
	}
	if err := w.passkeyHalf(w.owner, key, sts.ChallengeID, sts.Challenge[:]); err == nil {
		t.Fatal("decided twice")
	}

	// bob, an approver without a passkey.
	b := w.holdFloor("and this")
	ok, why, err := w.conf.Eligible(w.ctx, w.wsp, w.bobID, core.ConfirmApproval, string(b.ID))
	if err != nil || ok || why != core.PendingFloorPasskeyRequired {
		t.Fatalf("eligible: %v %s %v", ok, why, err)
	}
	bob := w.sessionPrincipal(w.bobID, w.signIn("bob").Principal.WebSession)
	if _, err := w.apr.Statement(w.ctx, bob, []core.ApprovalID{b.ID}); kelso.CodeOf(err) != problem.FloorPasskeyRequired {
		t.Fatalf("bob's statement: %v", err)
	}
	v, err := w.apr.View(w.ctx, bob, b.ID)
	if err != nil || v.Approval.PendingReason != core.PendingFloorPasskeyRequired {
		t.Fatalf("inbox: %+v %v", v.Approval.PendingReason, err)
	}
}

// Turning the floor passkey off fails with the provider alone, also when the provider impersonates the second
// admin: the held change is a floor action, and its approver needs their own passkey as well.
func TestFloorOffNeedsSecondPasskey(t *testing.T) {
	w, _ := floorWorld(t)
	carolKey := newKey()
	carol := w.admin("Carol", "carol", carolKey)
	held, err := w.changeAs(w.owner, confirm.Settings{Method: core.ConfirmUpstream}, false)
	if err != nil || held == nil {
		t.Fatalf("not held: %v", err)
	}
	sts := w.statement2(carol, held.ID)
	if err := w.upstreamHalf(carol, sts.ChallengeID, "carol"); err != nil {
		t.Fatal(err)
	}
	if w.status(held.ID) != core.ApprovalPending || !w.settings().FloorPasskey {
		t.Fatal("the provider alone turned the floor passkey off")
	}
	// The requester can't be the second person, with or without a passkey.
	if _, err := w.apr.Statement(w.ctx, w.owner, []core.ApprovalID{held.ID}); err == nil {
		t.Fatal("the requester may confirm their own change")
	}
	if err := w.passkeyHalf(carol, carolKey, sts.ChallengeID, sts.Challenge[:]); err != nil {
		t.Fatal(err)
	}
	if err := w.execute(held.ID); err != nil {
		t.Fatal(err)
	}
	if w.settings().FloorPasskey {
		t.Fatal("not turned off")
	}
}

func (w *world) statement2(p core.Principal, id core.ApprovalID) core.StatementToSign {
	w.t.Helper()
	sts, err := w.apr.Statement(w.ctx, p, []core.ApprovalID{id})
	if err != nil {
		w.t.Fatalf("statement: %v", err)
	}
	return sts
}

// A first passkey under the floor passkey is held (kelso.passkey.enrol@1, passkey.enrol_held) until a second owner
// or admin approves it with their own passkey; then the user may register. A user with a passkey isn't held (a
// further one is a floor step-up).
func TestFirstPasskeyHeld(t *testing.T) {
	w, _ := floorWorld(t)
	carolKey := newKey()
	carol := w.admin("Carol", "carol", carolKey)
	bob := w.sessionPrincipal(w.bobID, w.signIn("bob").Principal.WebSession)
	held, err := w.conf.Allow(w.ctx, bob)
	if err != nil || held == nil || held.Op != core.OpPasskeyEnrol {
		t.Fatalf("not held: %+v %v", held, err)
	}
	again, err := w.conf.Allow(w.ctx, bob)
	if err != nil || again == nil || again.ID != held.ID {
		t.Fatalf("held twice: %+v %v", again, err)
	}
	var logged bool
	for _, e := range w.audit.Entries() {
		logged = logged || e.Event == audit.EventPasskeyEnrolHeld && e.Fields["user"] == string(w.bobID)
	}
	if !logged {
		t.Fatal("no passkey.enrol_held")
	}
	sts := w.statement2(carol, held.ID)
	if err := w.upstreamHalf(carol, sts.ChallengeID, "carol"); err != nil {
		t.Fatal(err)
	}
	if err := w.passkeyHalf(carol, carolKey, sts.ChallengeID, sts.Challenge[:]); err != nil {
		t.Fatal(err)
	}
	if err := w.execute(held.ID); err != nil {
		t.Fatal(err)
	}
	if h, err := w.conf.Allow(w.ctx, bob); err != nil || h != nil {
		t.Fatalf("approved, still held: %+v %v", h, err)
	}
	if h, err := w.conf.Allow(w.ctx, w.owner); err != nil || h != nil {
		t.Fatalf("a user with a passkey held: %+v %v", h, err)
	}
}

// The upstream half's ID token is checked again when the passkey half arrives: expired by then, the approval is refused
// as stale before the passkey is asked, and nothing is decided.
func TestFloorApprovalTokenExpiredAtPasskeyHalf(t *testing.T) {
	w := newWorld(t, opts{team: true, floor: confirm.FloorRoutes{}.Classify, lifetime: 30 * time.Second})
	key := newKey()
	w.enrolPasskey(w.ownerID, key)
	if err := w.conf.SetSettings(w.ctx, confirm.Settings{Method: core.ConfirmUpstream, FloorPasskey: true}, ""); err != nil {
		t.Fatal(err)
	}
	a := w.holdFloor("delete it")
	sts := w.statement(a.ID)
	if err := w.upstreamHalf(w.owner, sts.ChallengeID, "owner"); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(30*time.Second + evidence.UpstreamMaxSkew + time.Second)
	code(t, w.passkeyHalf(w.owner, key, sts.ChallengeID, sts.Challenge[:]), problem.ConfirmationStale)
	if w.status(a.ID) != core.ApprovalPending {
		t.Fatal("decided on an expired token")
	}
}
