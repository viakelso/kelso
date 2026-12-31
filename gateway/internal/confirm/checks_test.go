package confirm_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
)

// Regression tests of the confirmation's security checks: each covers one way a check could be missing or bypassed.

// The step_up entry of an upstream step-up names who at the provider confirmed it (iss, sub of the ID token the
// callback accepted).
func TestUpstreamStepUpEntryNamesTheProviderSubject(t *testing.T) {
	w := upstreamWorld(t, opts{})
	ch := w.stepUpChallenge(w.owner, "a")
	if err := w.callback(w.confirmAs(w.owner, string(ch.ID), strong("owner"))); err != nil {
		t.Fatal(err)
	}
	_, h := w.stepUpRequest("a")
	if err := w.authn.VerifyStepUp(w.ctx, w.owner, h, core.StepUpAssertion{ChallengeID: string(ch.ID),
		Method: string(core.ConfirmUpstream)}); err != nil {
		t.Fatal(err)
	}
	var entry *core.AuditEntry
	for _, e := range w.audit.Entries() {
		if e.Event == authn.EventStepUp {
			entry = &e
		}
	}
	if entry == nil || entry.Fields["method"] != string(core.ConfirmUpstream) || entry.Fields["iss"] != w.op.Issuer ||
		entry.Fields["sub"] != "owner" || entry.Fields["challenge_id"] != string(ch.ID) {
		t.Fatalf("step_up entry %+v", entry)
	}
}

// Every refusal writes confirm.failed (ADR-0027 §2.4), also when the approval service refuses the decision: a
// second statement of an approval that another confirmation already decided is refused (approval_closed) with
// reason approval, and its challenge stays unspent.
func TestApprovalRefusalsWriteConfirmFailed(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a := w.hold("x")
	first, second := w.statement(a.ID), w.statement(a.ID)
	w.clock.Advance(time.Second)
	if err := w.callback(w.confirmAs(w.owner, first.ChallengeID, strong("owner"))); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(time.Second)
	err := w.callback(w.confirmAs(w.owner, second.ChallengeID, strong("owner")))
	w.wantFailure(err, problem.ApprovalClosed, audit.ConfirmFailedApproval)
	if got := w.confirmStatus(w.owner, second.ChallengeID); got != core.ConfirmStatusPending {
		t.Fatalf("the refused challenge: %s", got)
	}
}

// The decider of an upstream approval is the web session that made the statement, as it stands at the callback: a
// signed-out session decides nothing (confirm.failed, reason session), and a session is only its own user's.
func TestSessionPrincipalNeedsTheLiveSessionOfItsUser(t *testing.T) {
	w := upstreamWorld(t, opts{})
	bobSession := w.signIn("bob").Principal.WebSession
	if _, err := w.authn.SessionPrincipal(w.ctx, w.ownerID, bobSession); kelso.CodeOf(err) != problem.Unauthenticated {
		t.Fatalf("the owner as bob's session: %v", err)
	}
	if _, err := w.authn.SessionPrincipal(w.ctx, w.bobID, bobSession); err != nil {
		t.Fatalf("bob's own session: %v", err)
	}
	other := w.sessionPrincipal(w.ownerID, w.signIn("owner").Principal.WebSession)
	a := w.hold("x")
	st, err := w.apr.Statement(w.ctx, other, []core.ApprovalID{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(time.Second)
	q := w.confirmAs(other, st.ChallengeID, strong("owner"))
	if err := w.authn.SignOut(w.ctx, other, false); err != nil {
		t.Fatal(err)
	}
	if _, err := w.authn.SessionPrincipal(w.ctx, w.ownerID, other.WebSession); kelso.CodeOf(err) != problem.Unauthenticated {
		t.Fatalf("a signed-out session: %v", err)
	}
	w.wantFailure(w.callback(q), problem.Unauthenticated, audit.ConfirmFailedSession)
	if got := w.status(a.ID); got != core.ApprovalPending {
		t.Fatalf("approval %s", got)
	}
}

// A challenge bound to a web session is begun by that session only; only a CLI step-up is handed to the browser.
func TestOnlyTheBoundSessionBeginsAChallenge(t *testing.T) {
	w := upstreamWorld(t, opts{})
	other := w.sessionPrincipal(w.ownerID, w.signIn("owner").Principal.WebSession)
	a := w.hold("x")
	st := w.statement(a.ID)
	step := w.stepUpChallenge(w.owner, "a")
	for name, id := range map[string]string{"approval": st.ChallengeID, "step-up": string(step.ID)} {
		if _, err := w.up.BeginFor(w.ctx, upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Workspace: w.wsp,
			Purpose: core.UpstreamConfirm, Challenge: core.ConfirmChallengeID(id)}, User: w.ownerID,
			Session: other.WebSession}); kelso.CodeOf(err) != problem.NotFound {
			t.Fatalf("%s begun by another session: %v", name, err)
		}
	}
	// A challenge of another purpose bound to a CLI token family isn't handed off.
	fam := ids.New(ids.PrefixFamily)
	id := ids.New(ids.PrefixConfirmChallenge)
	w.exec(fmt.Sprintf(`INSERT INTO confirm_challenges (workspace_id, id, purpose, reference, method, user_id,
	  principal_id, session_id, bound_hash, created_at, expires_at)
	  VALUES ('%s', '%s', 'approval', '%s', 'upstream', '%s', '%s', '%s', '\x%x', '%s', '%s')`, w.wsp, id, a.ID,
		w.ownerID, w.ownerID, fam, make([]byte, 32), w.clock.Now().Format(time.RFC3339Nano),
		w.clock.Now().Add(time.Minute).Format(time.RFC3339Nano)))
	if _, err := w.up.BeginFor(w.ctx, beginConfirm(w, id)); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("a CLI-bound approval challenge begun by the browser: %v", err)
	}
}

// The conditional spend in the deciding transaction is the one guard: a second accepted round trip of a decided
// approval's challenge, or of a confirmed step-up, is refused there (replay) and changes nothing.
func TestTheCallbackSpendsOnce(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a := w.hold("x")
	st := w.statement(a.ID)
	step := w.stepUpChallenge(w.owner, "a")
	for _, id := range []string{st.ChallengeID, string(step.ID)} {
		var results []upstream.Result
		for range 2 {
			w.clock.Advance(time.Second)
			r, err := w.up.CompleteRequest(w.ctx, w.confirmAs(w.owner, id, strong("owner")), w.binder)
			if err != nil {
				t.Fatal(err)
			}
			results = append(results, r)
		}
		// The later authentication first, so the second is not refused for its auth_time.
		if _, err := w.conf.Complete(w.ctx, results[0], core.ClientInfo{}); err != nil {
			t.Fatal(err)
		}
		_, err := w.conf.Complete(w.ctx, results[1], core.ClientInfo{})
		w.wantFailure(err, problem.UpstreamAuthFailed, audit.ConfirmFailedReplay)
		if got := w.confirmStatus(w.owner, id); got != core.ConfirmStatusConfirmed {
			t.Fatalf("status %s", got)
		}
		if _, err := w.up.BeginFor(w.ctx, beginConfirm(w, id)); err == nil && id == st.ChallengeID {
			t.Fatal("a spent challenge began again")
		}
	}
	decided := 0
	for _, e := range w.audit.Entries() {
		if e.Event == audit.EventApprovalDecided {
			decided++
		}
	}
	if decided != 1 {
		t.Fatalf("%d approval.decided entries", decided)
	}
}

// The decision evidence is verified as offline verification will (evidence.VerifyUpstream) before it is recorded: a
// result whose client doesn't match the token's audience records nothing.
func TestDecisionEvidenceIsVerifiedBeforeItIsRecorded(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a := w.hold("x")
	st := w.statement(a.ID)
	w.clock.Advance(time.Second)
	res, err := w.up.CompleteRequest(w.ctx, w.confirmAs(w.owner, st.ChallengeID, strong("owner")), w.binder)
	if err != nil {
		t.Fatal(err)
	}
	res.ClientID = "another-client"
	_, err = w.conf.Complete(w.ctx, res, core.ClientInfo{})
	w.wantFailure(err, problem.UpstreamAuthFailed, audit.ConfirmFailedToken)
	if got := w.status(a.ID); got != core.ApprovalPending {
		t.Fatalf("approval %s", got)
	}
}

// auth_time before the challenge (minus the skew) is refused by the Confirmer itself, also when it is later than the
// link's last one and whatever handed the result here (the relying party checks it against its round trip too).
func TestAuthTimeMustFollowTheChallenge(t *testing.T) {
	w := upstreamWorld(t, opts{})
	w.clock.Advance(10 * time.Minute) // the owner's sign-in, the link's last auth_time, is ten minutes old
	ch := w.stepUpChallenge(w.owner, "a")
	res, err := w.up.CompleteRequest(w.ctx, w.confirmAs(w.owner, string(ch.ID), strong("owner")), w.binder)
	if err != nil {
		t.Fatal(err)
	}
	res.AuthTime = w.clock.Now().Add(-5 * time.Minute)
	_, err = w.conf.Complete(w.ctx, res, core.ClientInfo{})
	w.wantFailure(err, problem.ConfirmationStale, audit.ConfirmFailedAuthTime)
	if got := w.confirmStatus(w.owner, string(ch.ID)); got != core.ConfirmStatusPending {
		t.Fatalf("status %s", got)
	}
}

// End to end: the gateway's own audit log, exported, verifies an upstream decision with the CLI's offline verifier
// (kelso audit verify-approval --export): the method switch is recorded (settings.confirmations_changed), so the
// verifier reads the workspace as upstream at the decision.
func TestUpstreamDecisionVerifiesWithTheCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	w := upstreamWorld(t, opts{realAudit: true})
	a := w.hold("ship it")
	st := w.statement(a.ID)
	w.clock.Advance(time.Second)
	if err := w.callback(w.confirmAs(w.owner, st.ChallengeID, fakes.OIDCLogin{Subject: "owner", AMR: []string{"hwk"}})); err != nil {
		t.Fatal(err)
	}
	d, stderr := w.verifyWithCLI(buildCLI(t), w.exportLog(), a.ID)
	if d.Method != "upstream" || !strings.Contains(stderr, "provider key") {
		t.Fatalf("%+v %s", d, stderr)
	}
}

// The largest batch one touch may approve is in the log whole: every decision of it verifies with the CLI from an
// export and, decided with a passkey, from what the gateway serves. A passkey alone makes the smallest evidence; a floor
// action's holds the batch twice, beside an ID token.
func TestLargestBatchVerifiesWithTheCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	fill := func(w *world, hold func(string) core.Approval) []core.ApprovalID {
		w.exec(fmt.Sprintf(`UPDATE workspaces SET pending_approvals_per_principal = %d WHERE workspace_id = '%s'`, approvals.MaxBatch, w.wsp))
		list := make([]core.ApprovalID, approvals.MaxBatch)
		for i := range list {
			list[i] = hold(fmt.Sprintf("request %d", i)).ID
		}
		return list
	}
	check := func(w *world, list []core.ApprovalID, method string) {
		export := w.exportLog()
		for _, id := range list {
			if d, _ := w.verifyWithCLI(bin, export, id); d.Method != method || !d.InBatch {
				w.t.Fatalf("%s: %+v", id, d)
			}
		}
	}
	t.Run("passkey", func(t *testing.T) {
		w := newWorld(t, opts{realAudit: true})
		key := newKey()
		w.enrolPasskey(w.ownerID, key)
		list := fill(w, w.hold)
		if err := w.approvePasskey(w.owner, key, list...); err != nil {
			t.Fatal(err)
		}
		check(w, list, "passkey")
		pins, err := w.log.LogKeys(w.ctx, w.wsp)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range list {
			ev, err := w.log.ApprovalEvidence(w.ctx, w.wsp, id)
			if err != nil {
				t.Fatal(err)
			}
			got, err := tlog.VerifyApprovalBundle(audit.ApprovalBundle(w.wsp, ev), pins)
			if err != nil || len(got) != 1 || len(got[0].Verified.Batch.Items) != approvals.MaxBatch {
				t.Fatalf("%s: %+v %v", id, got, err)
			}
			if st, err := evidence.DecodeBatch(ev.Decisions[0].Statement); err != nil || len(st.Items) != approvals.MaxBatch {
				t.Fatalf("%s: the statement served: %v", id, err)
			}
		}
	})
	t.Run("floor", func(t *testing.T) {
		w, key := floorWorldWith(t, opts{realAudit: true})
		list := fill(w, w.holdFloor)
		sts := w.statement(list...)
		if err := w.upstreamHalf(w.owner, sts.ChallengeID, "owner"); err != nil {
			t.Fatal(err)
		}
		if err := w.passkeyHalf(w.owner, key, sts.ChallengeID, sts.Challenge[:]); err != nil {
			t.Fatal(err)
		}
		check(w, list, "upstream+passkey")
	})
}

// A request that the log couldn't hold with its evidence is refused before the person signs, and can still be denied. The
// largest one that isn't refused is in the log. A floor action's two evidences leave room for half as much.
func TestARequestTooLargeForTheLogIsRefusedBeforeSigning(t *testing.T) {
	check := func(w *world, limit int, approve func(id core.ApprovalID) error) {
		w.t.Helper()
		const others = 600 // more than the statement's other members need
		fits := w.holdFloorOf("fits", strings.Repeat("a", limit-others))
		if err := approve(fits.ID); err != nil {
			w.t.Fatalf("just below the limit: %v", err)
		}
		if got := w.status(fits.ID); got != core.ApprovalApproved {
			w.t.Fatalf("just below the limit: %s", got)
		}
		large := w.holdFloorOf("too large", strings.Repeat("a", limit))
		_, err := w.apr.Statement(w.ctx, w.owner, []core.ApprovalID{large.ID})
		if kelso.CodeOf(err) != problem.InvalidInput || !strings.Contains(err.Error(), "can't be approved because it is too large") {
			w.t.Fatalf("above the limit: %v", err)
		}
		if _, err := w.apr.Decide(w.ctx, w.owner, core.DecisionInput{IDs: []core.ApprovalID{large.ID}, Verdict: approvals.VerdictDeny}); err != nil {
			w.t.Fatalf("denied: %v", err)
		}
	}
	t.Run("passkey", func(t *testing.T) {
		w := newWorld(t, opts{realAudit: true})
		key := newKey()
		w.enrolPasskey(w.ownerID, key)
		check(w, 36<<10, func(id core.ApprovalID) error { return w.approvePasskey(w.owner, key, id) })
	})
	t.Run("floor", func(t *testing.T) {
		w, key := floorWorldWith(t, opts{realAudit: true})
		check(w, 18<<10, func(id core.ApprovalID) error {
			sts := w.statement(id)
			if err := w.upstreamHalf(w.owner, sts.ChallengeID, "owner"); err != nil {
				return err
			}
			return w.passkeyHalf(w.owner, key, sts.ChallengeID, sts.Challenge[:])
		})
	})
}

// exportLog sequences and signs the real audit log and returns a file with its export.
func (w *world) exportLog() string {
	w.t.Helper()
	for {
		n, err := w.log.Sequence(w.ctx, w.wsp)
		if err != nil {
			w.t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	w.clock.Advance(time.Second)
	if _, err := w.log.CheckpointNow(w.ctx, w.wsp); err != nil {
		w.t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := w.log.Export(w.ctx, w.wsp, &buf, 0); err != nil {
		w.t.Fatal(err)
	}
	export := filepath.Join(w.t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(export, buf.Bytes(), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return export
}

// cliDecision is a decision as kelso audit verify-approval prints it.
type cliDecision struct {
	Method  string `json:"method"`
	InBatch bool   `json:"in_batch"`
}

// verifyWithCLI runs kelso audit verify-approval on an export and returns the one decision it verified, and its stderr.
func (w *world) verifyWithCLI(bin, export string, id core.ApprovalID) (cliDecision, string) {
	w.t.Helper()
	pins, err := w.log.PinnedKeys(w.ctx, w.wsp)
	if err != nil || len(pins) == 0 {
		w.t.Fatalf("pins %v %v", pins, err)
	}
	//nolint:gosec // G204: the CLI buildCLI built, with test arguments
	cmd := exec.CommandContext(w.t.Context(), bin, "audit", "verify-approval", string(id), "--export", export,
		"--vkey", pins[0].VKey)
	cmd.Env = append(os.Environ(), "KELSO_CONFIG_DIR="+filepath.Join(w.t.TempDir(), "cli"), "KELSO_KEYSTORE=file")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		w.t.Fatalf("verify-approval: %v\n%s\n%s", err, stdout.String(), stderr.String())
	}
	var out struct {
		OK        bool          `json:"ok"`
		Decisions []cliDecision `json:"decisions"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil || !out.OK || len(out.Decisions) != 1 {
		w.t.Fatalf("%v %s %s", err, stdout.String(), stderr.String())
	}
	return out.Decisions[0], stderr.String()
}

// buildCLI builds the kelso CLI from this workspace.
func buildCLI(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command on PATH to build the CLI with")
	}
	bin := filepath.Join(t.TempDir(), "kelso")
	//nolint:gosec // G204: the output path is a test temp dir
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "viakelso.com/kelso/cli/cmd/kelso")
	cmd.Dir = filepath.Join("..", "..", "..") // the workspace root (go.work)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the CLI: %v\n%s", err, out)
	}
	return bin
}

// switching runs before when the callback reads the decider's session: after check, before the deciding transaction.
type switching struct {
	*authn.Service
	before func()
}

func (s switching) SessionPrincipal(ctx context.Context, user core.UserID, session string) (core.Principal, error) {
	s.before()
	return s.Service.SessionPrincipal(ctx, user, session)
}

// The method is read again inside the deciding transaction: a switch to passkey committed after the callback's
// checks passed, and before it decides, is refused (confirmation_method_mismatch, reason method) and decides nothing.
func TestMethodSwitchBeforeTheDecisionIsRefused(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a := w.hold("x")
	st := w.statement(a.ID)
	w.clock.Advance(time.Second)
	q := w.confirmAs(w.owner, st.ChallengeID, strong("owner"))
	switched := false
	w.conf.Wire(w.apr, switching{Service: w.authn, before: func() {
		w.setMethod(core.ConfirmPasskey, false)
		switched = true
	}})
	w.wantFailure(w.callback(q), problem.ConfirmationMethodMismatch, audit.ConfirmFailedMethod)
	if !switched {
		t.Fatal("the switch didn't happen between the checks and the decision")
	}
	if got := w.status(a.ID); got != core.ApprovalPending {
		t.Fatalf("approval %s", got)
	}
}
