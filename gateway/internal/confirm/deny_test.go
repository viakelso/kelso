package confirm_test

import (
	"fmt"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// The step-up deny in upstream mode. The deny route (POST /v1/auth/step-up/{challenge}/deny,
// authn.Service.DenyStepUpHandOff) ends a pending challenge in either method.

// cliOf is a CLI device of user: a step-up it creates is handed off to the user's browser.
func (w *world) cliOf(user core.UserID) core.Principal {
	dev := core.PrincipalID(ids.New(ids.PrefixDevice))
	return core.Principal{Workspace: w.wsp, ID: dev, Kind: "device", Level: core.LevelStandard, Roles: []string{"owner"},
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user), dev}}, Family: core.FamilyID(ids.New(ids.PrefixFamily))}
}

// denials returns the stepup.denied entries so far.
func (w *world) denials() []core.AuditEntry {
	var out []core.AuditEntry
	for _, e := range w.audit.Entries() {
		if e.Event == authn.EventStepUpDenied {
			out = append(out, e)
		}
	}
	return out
}

// The deny sets denied_at for an upstream challenge too: a round trip begun before the deny is refused at its callback
// (replay, confirm.failed) and confirms nothing; the CLI's poll answers denied, its repeated request step_up_denied,
// and nothing begins it again.
func TestDeniedUpstreamHandOffIsNeverConfirmed(t *testing.T) {
	w := upstreamWorld(t, opts{})
	cli := w.cliOf(w.ownerID)
	ch := w.stepUpChallenge(cli, "a")
	q := w.confirmAs(w.owner, string(ch.ID), strong("owner")) // begun, and signed in at the provider, before the deny
	if err := w.authn.DenyStepUpHandOff(w.ctx, w.owner, string(ch.ID), core.ClientInfo{RemoteAddr: "192.0.2.9"}); err != nil {
		t.Fatalf("deny: %v", err)
	}
	w.wantFailure(w.callback(q), problem.UpstreamAuthFailed, audit.ConfirmFailedReplay)
	if got := w.confirmStatus(cli, string(ch.ID)); got != core.ConfirmStatusDenied {
		t.Fatalf("the CLI's poll: %s", got)
	}
	_, h := w.stepUpRequest("a")
	up := core.StepUpAssertion{ChallengeID: string(ch.ID), Method: string(core.ConfirmUpstream)}
	code(t, w.authn.VerifyStepUp(w.ctx, cli, h, up), problem.StepUpDenied)
	if _, err := w.up.BeginFor(w.ctx, beginConfirm(w, string(ch.ID))); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("a denied challenge was begun: %v", err)
	}
	for _, e := range w.audit.Entries() {
		if e.Event == authn.EventStepUp {
			t.Fatalf("a denied step-up was used: %v", e.Fields)
		}
	}
	d := w.denials()
	if len(d) != 1 || d[0].Fields["challenge_id"] != string(ch.ID) || d[0].Fields["method"] != string(core.ConfirmUpstream) ||
		d[0].Fields["requested_by"] != string(cli.ID) || d[0].Fields["via"] != "cli" || d[0].Fields["user"] != string(w.ownerID) {
		t.Fatalf("stepup.denied %v", d)
	}
}

// Only the challenge user's own web session denies an upstream hand-off, once, and only while it is pending: not the
// CLI that asked, not another user, not after the provider confirmed it.
func TestOnlyTheUsersSessionDeniesAPendingUpstreamHandOff(t *testing.T) {
	w := upstreamWorld(t, opts{})
	cli := w.cliOf(w.ownerID)
	ch := w.stepUpChallenge(cli, "a")
	bob := w.sessionPrincipal(w.bobID, w.signIn("bob").Principal.WebSession)
	for name, p := range map[string]core.Principal{"the CLI": cli, "another user": bob, "an agent": w.agent} {
		code(t, w.authn.DenyStepUpHandOff(w.ctx, p, string(ch.ID), core.ClientInfo{}), problem.NotFound)
		if got := w.confirmStatus(cli, string(ch.ID)); got != core.ConfirmStatusPending {
			t.Fatalf("after a deny by %s: %s", name, got)
		}
	}
	if len(w.denials()) != 0 {
		t.Fatal("a refused deny was logged")
	}
	// Confirmed at the provider, it is no longer pending: it can't be denied, and the CLI spends it.
	if err := w.callback(w.confirmAs(w.owner, string(ch.ID), strong("owner"))); err != nil {
		t.Fatal(err)
	}
	code(t, w.authn.DenyStepUpHandOff(w.ctx, w.owner, string(ch.ID), core.ClientInfo{}), problem.NotFound)
	_, h := w.stepUpRequest("a")
	if err := w.authn.VerifyStepUp(w.ctx, cli, h, core.StepUpAssertion{ChallengeID: string(ch.ID),
		Method: string(core.ConfirmUpstream)}); err != nil {
		t.Fatalf("spend: %v", err)
	}
	// Another pending one: the owner's session denies it, once.
	ch = w.stepUpChallenge(cli, "b")
	if err := w.authn.DenyStepUpHandOff(w.ctx, w.owner, string(ch.ID), core.ClientInfo{}); err != nil {
		t.Fatal(err)
	}
	code(t, w.authn.DenyStepUpHandOff(w.ctx, w.owner, string(ch.ID), core.ClientInfo{}), problem.NotFound)
	if len(w.denials()) != 1 {
		t.Fatalf("stepup.denied %v", w.denials())
	}
	// A step-up the web page asked for is denied the same way, and its own session can't begin it afterwards.
	web := w.stepUpChallenge(w.owner, "c")
	if err := w.authn.DenyStepUpHandOff(w.ctx, w.owner, string(web.ID), core.ClientInfo{}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.up.BeginFor(w.ctx, upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Workspace: w.wsp,
		Purpose: core.UpstreamConfirm, Challenge: web.ID}, User: w.ownerID, Session: w.owner.WebSession}); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("a denied challenge was begun: %v", err)
	}
}

// confirmFailures returns the confirm.failed entries of challenge id.
func (w *world) confirmFailures(id string) []string {
	var out []string
	for _, e := range w.audit.Entries() {
		if e.Event == audit.EventConfirmFailed && e.Fields["challenge_id"] == id {
			out = append(out, fmt.Sprint(e.Fields["reason"]))
		}
	}
	return out
}

// A refused upstream step-up is logged as the passkey one is: confirm.failed with the challenge and why it wasn't spent
// (not confirmed yet, another request, used, denied), outside the rolled-back spend.
func TestRefusedUpstreamStepUpIsLogged(t *testing.T) {
	w := upstreamWorld(t, opts{})
	ch := w.stepUpChallenge(w.owner, "a")
	id := string(ch.ID)
	up := core.StepUpAssertion{ChallengeID: id, Method: string(core.ConfirmUpstream)}
	_, hashA := w.stepUpRequest("a")
	_, hashB := w.stepUpRequest("b")
	code(t, w.authn.VerifyStepUp(w.ctx, w.owner, hashA, up), problem.StepUpRequired)
	if err := w.callback(w.confirmAs(w.owner, id, strong("owner"))); err != nil {
		t.Fatal(err)
	}
	code(t, w.authn.VerifyStepUp(w.ctx, w.owner, hashB, up), problem.StepUpRequired)
	if err := w.authn.VerifyStepUp(w.ctx, w.owner, hashA, up); err != nil {
		t.Fatalf("spend: %v", err)
	}
	code(t, w.authn.VerifyStepUp(w.ctx, w.owner, hashA, up), problem.StepUpRequired)
	want := []string{audit.ConfirmFailedUnconfirmed, audit.ConfirmFailedRequest, audit.ConfirmFailedReplay}
	if got := w.confirmFailures(id); !slices.Equal(got, want) {
		t.Fatalf("confirm.failed %v, want %v", got, want)
	}
	// A denied one answers step_up_denied, and is logged too.
	cli := w.cliOf(w.ownerID)
	d := w.stepUpChallenge(cli, "c")
	if err := w.authn.DenyStepUpHandOff(w.ctx, w.owner, string(d.ID), core.ClientInfo{}); err != nil {
		t.Fatal(err)
	}
	_, hashC := w.stepUpRequest("c")
	code(t, w.authn.VerifyStepUp(w.ctx, cli, hashC, core.StepUpAssertion{ChallengeID: string(d.ID),
		Method: string(core.ConfirmUpstream)}), problem.StepUpDenied)
	if got := w.confirmFailures(string(d.ID)); !slices.Equal(got, []string{audit.ConfirmFailedDenied}) {
		t.Fatalf("confirm.failed %v", got)
	}
}
