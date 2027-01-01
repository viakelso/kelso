package approvals_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/evidence"
)

// A held write is pending with its summary, preview, chain and a 24 h expiry; nothing is executed, and the
// request is in the audit log.
func TestHoldIsPending(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("Ship it"))
	if a.Status != core.ApprovalPending || a.Op != "github.issue.comment.create@1" || a.Connection != w.con ||
		a.Summary != `Comment on acme/api#412: "Ship it" · on github@github` || !reflect.DeepEqual(a.Preview, kit.Preview{}) || a.Tier != core.TierOp {
		t.Fatalf("held approval: %+v", a)
	}
	if a.ConnectionLabel != "github" {
		t.Fatalf("connection label %q", a.ConnectionLabel)
	}
	if !slices.Equal(a.Requester.IDs, w.agent.Chain.IDs) || a.Quorum != 1 || !slices.Equal(a.Effects, []string{"outward"}) {
		t.Fatalf("requester %v quorum %d effects %v", a.Requester.IDs, a.Quorum, a.Effects)
	}
	if got := a.ExpiresAt.Sub(a.CreatedAt); got != 24*time.Hour {
		t.Fatalf("expiry %v, want 24h", got)
	}
	if want := map[string]string{"owner": "acme", "repo": "api", "number": "412"}; !mapsEqual(a.Bind, want) {
		t.Fatalf("bind %v", a.Bind)
	}
	if len(w.broker.Requests) != 0 {
		t.Fatal("a held call reached a broker")
	}
	if ev := w.events(a.ID); !slices.Equal(ev, []string{approvals.EventRequested}) {
		t.Fatalf("audit events %v", ev)
	}
	r := w.row(a.ID)
	if len(r.InputEnc) == 0 || bytes.Contains(r.InputEnc, []byte("Ship it")) {
		t.Fatal("the input is not sealed")
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// The owner approves with a passkey: the stored input runs once, as stored; a second tap, a deny after approve and a
// second claim are refused; the sealed input is gone once executing, the summary stays.
func TestApproveClaimsOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	held := w.holdRequest(w.comment("Ship it"))
	a, err := w.svc.Hold(w.ctx, held)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := w.approve(w.owner, w.ownerKey, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok.Status != core.ApprovalApproved || len(ok.Decisions) != 1 || ok.Decisions[0].By != w.owner.ID {
		t.Fatalf("after approve: %+v", ok)
	}
	if r := w.row(a.ID); r.BrokerID == nil || *r.BrokerID != string(broker) {
		t.Fatalf("broker %v", r.BrokerID)
	}
	// A second tap and a deny after approve: refused.
	_, err = w.approve(w.owner, w.ownerKey, a.ID)
	wantCode(t, err, problem.ApprovalClosed)
	_, err = w.deny(w.owner, a.ID, "no")
	wantCode(t, err, problem.ApprovalClosed)

	cl, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cl.Input, held.Input) || cl.Approval.Status != core.ApprovalExecuting {
		t.Fatalf("claimed input %s status %s", cl.Input, cl.Approval.Status)
	}
	st, err := evidence.DecodeStatement(cl.Statement)
	if err != nil || st.Aid != string(a.ID) || st.Brk != string(broker) || !bytes.Equal(st.RH, held.RH) || !bytes.Equal(st.DH, held.DH[:]) {
		t.Fatalf("claimed statement %+v %v", st, err)
	}
	if cl.Descriptor.Principal.ID != w.agent.ID || cl.Descriptor.Op.ID != "github.issue.comment.create" {
		t.Fatalf("descriptor %+v", cl.Descriptor)
	}
	w.sealedGone(a.ID)
	_, err = w.svc.Claim(w.ctx, w.wsp, a.ID)
	wantCode(t, err, problem.ApprovalClosed)

	if err := w.svc.UseGrant(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
	wantCode(t, w.svc.UseGrant(w.ctx, w.wsp, a.ID), problem.ApprovalClosed) // n = 1 for wire:single
	// 06 Held requests: a grant no broker ran (refused rate_limited) goes back, once: the run may sign another.
	if err := w.svc.ReturnGrant(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
	wantCode(t, w.svc.ReturnGrant(w.ctx, w.wsp, a.ID), problem.ApprovalClosed) // nothing counted to give back
	if err := w.svc.UseGrant(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatalf("a grant after one went back: %v", err)
	}
	wantCode(t, w.svc.UseGrant(w.ctx, w.wsp, a.ID), problem.ApprovalClosed)

	if err := w.svc.Finish(w.ctx, w.wsp, a.ID, core.ExecutionResult{Status: core.ApprovalExecuted, Summary: "done"}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, w.svc.Finish(w.ctx, w.wsp, a.ID, core.ExecutionResult{Status: core.ApprovalExecuted}), problem.ApprovalClosed)
	wantCode(t, w.svc.ReturnGrant(w.ctx, w.wsp, a.ID), problem.ApprovalClosed) // only while executing
	got, _, err := w.svc.Wait(w.ctx, w.agent, a.ID, time.Second)
	if err != nil || got.Status != core.ApprovalExecuted || got.Result == nil || got.Result.Summary != "done" {
		t.Fatalf("wait: %+v %v", got, err)
	}
	if got.DH != held.DH {
		t.Fatalf("the settled approval lost the call's descriptor hash: %x", got.DH)
	}
	if r := w.row(a.ID); r.Summary != `Comment on acme/api#412: "Ship it" · on github@github` {
		t.Fatalf("summary lost: %q", r.Summary)
	}
	want := []string{approvals.EventRequested, approvals.EventDecided, approvals.EventExecuting, approvals.EventFinished}
	if ev := w.events(a.ID); !slices.Equal(ev, want) {
		t.Fatalf("audit %v, want %v", ev, want)
	}
}

// Exactly once under concurrency: many deciders approve at once (each with their own statement), and many
// executors claim at once; one approve and one claim win.
func TestExactlyOnceUnderConcurrentApprovals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("once"))
	const n = 8
	ins := make([]core.DecisionInput, n)
	for i := range ins {
		var err error
		if ins[i], _, err = w.sign(w.owner, w.ownerKey, a.ID); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	results := make([]error, n)
	claims := make([]error, n)
	for i := range n {
		wg.Go(func() {
			_, results[i] = w.svc.Decide(w.ctx, w.owner, ins[i])
			_, claims[i] = w.svc.Claim(w.ctx, w.wsp, a.ID)
		})
	}
	wg.Wait()
	approved, claimed := 0, 0
	for i := range n {
		switch code(results[i]) {
		case "":
			approved++
		case problem.ApprovalClosed:
		default:
			t.Fatalf("decide %d: %v", i, results[i])
		}
		switch code(claims[i]) {
		case "":
			claimed++
		case problem.ApprovalClosed:
		default:
			t.Fatalf("claim %d: %v", i, claims[i])
		}
	}
	if approved != 1 || claimed != 1 {
		t.Fatalf("approved %d times, claimed %d times; want 1 and 1", approved, claimed)
	}
	if r := w.row(a.ID); r.DecisionCnt != 1 || r.Status != string(core.ApprovalExecuting) {
		t.Fatalf("row %+v", r)
	}
}

// Deny: nothing runs, the requester learns it, the sealed input is deleted at once.
func TestDenyDeletesSealedInput(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("no"))
	d, err := w.deny(w.owner, a.ID, "not now")
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != core.ApprovalDenied || d.Decisions[0].Comment != "not now" || d.Decisions[0].Verdict != "deny" {
		t.Fatalf("denied: %+v", d)
	}
	w.sealedGone(a.ID)
	got, _, err := w.svc.Wait(w.ctx, w.agent, a.ID, 0)
	if err != nil || got.Status != core.ApprovalDenied || got.Result != nil {
		t.Fatalf("requester sees %+v %v", got, err)
	}
	_, err = w.svc.Claim(w.ctx, w.wsp, a.ID)
	wantCode(t, err, problem.ApprovalClosed)
	_, err = w.approve(w.owner, w.ownerKey, a.ID)
	wantCode(t, err, problem.ApprovalClosed)
}

// Expiry after 24 h: a late decision is refused, the approval is expired with its input deleted and the expiry
// logged.
func TestExpiry(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("late"))
	w.clock.Advance(24*time.Hour - time.Minute)
	if v, err := w.svc.View(w.ctx, w.owner, a.ID); err != nil || v.Approval.Status != core.ApprovalPending || !v.CanDecide {
		t.Fatalf("before expiry: %+v %v", v, err)
	}
	w.clock.Advance(2 * time.Minute)
	_, err := w.approve(w.owner, w.ownerKey, a.ID)
	wantCode(t, err, problem.ApprovalExpired)
	_, err = w.deny(w.owner, a.ID, "")
	wantCode(t, err, problem.ApprovalExpired)
	if r := w.row(a.ID); r.Status != string(core.ApprovalExpired) {
		t.Fatalf("status %s", r.Status)
	}
	w.sealedGone(a.ID)
	if !slices.Contains(w.events(a.ID), approvals.EventExpired) {
		t.Fatal("expiry not logged")
	}
}

// Who reads an approval past its time hears that it expired, before any sweep.
func TestAnExpiredApprovalReadsAsExpired(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	got, viewed, waited := w.hold(w.comment("got")), w.hold(w.comment("viewed")), w.hold(w.comment("waited"))
	w.clock.Advance(24*time.Hour + time.Minute)
	if a, err := w.svc.Get(w.ctx, w.wsp, got.ID); err != nil || a.Status != core.ApprovalExpired {
		t.Errorf("get: %s %v", a.Status, err)
	}
	if v, err := w.svc.View(w.ctx, w.owner, viewed.ID); err != nil || v.Approval.Status != core.ApprovalExpired || v.CanDecide {
		t.Errorf("view: %+v %v", v, err)
	}
	if a, _, err := w.svc.Wait(w.ctx, w.agent, waited.ID, 0); err != nil || a.Status != core.ApprovalExpired {
		t.Errorf("wait: %s %v", a.Status, err)
	}
}

// A rule may shorten the expiry, never below 5 minutes nor beyond 24 h; Sweep expires due approvals.
func TestRuleExpiryAndSweep(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.comment("short")
	c.expires = time.Minute
	a := w.hold(c)
	if got := a.ExpiresAt.Sub(a.CreatedAt); got != approvals.MinExpiry {
		t.Fatalf("expiry %v", got)
	}
	c = w.comment("long")
	c.expires = 72 * time.Hour
	b := w.hold(c)
	if got := b.ExpiresAt.Sub(b.CreatedAt); got != approvals.DefaultExpiry {
		t.Fatalf("expiry %v", got)
	}
	w.clock.Advance(6 * time.Minute)
	n, err := w.svc.Sweep(w.ctx, w.wsp)
	if err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	w.sealedGone(a.ID)
	if w.row(b.ID).Status != string(core.ApprovalPending) {
		t.Fatal("swept a live approval")
	}
}

// Who may decide, through the service: an agent and an app never decide; the device the agent runs under can't
// deny for it with its bare token (own chain) but the owner approves with a passkey from it; a user outside the
// approver spec doesn't even see the approval; alice decides once the spec names her role.
func TestWhoMayDecide(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("x"))
	_, err := w.deny(w.agent, a.ID, "")
	wantCode(t, err, problem.InsufficientScope)
	_, err = w.svc.Statement(w.ctx, w.agent, []core.ApprovalID{a.ID})
	wantCode(t, err, problem.InsufficientScope)
	_, err = w.deny(w.dev, a.ID, "")
	wantCode(t, err, problem.InsufficientScope) // own chain without a passkey

	// alice (approver role) is outside the default spec (the workspace owner): invisible to her.
	_, err = w.svc.View(w.ctx, w.alice, a.ID)
	wantCode(t, err, problem.NotFound)
	_, err = w.deny(w.alice, a.ID, "")
	wantCode(t, err, problem.NotFound)
	if list, _, err := w.svc.List(w.ctx, w.alice, core.ApprovalFilter{}); err != nil || len(list) != 0 {
		t.Fatalf("alice lists %d approvals (%v)", len(list), err)
	}
	// A passkey of another user can't approve as the owner.
	in, _, err := w.sign(w.owner, w.ownerKey, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	sts, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	forged := w.evidence(w.owner, w.aliceKey, sts, []core.ApprovalID{a.ID}, webauthntest.Options{})
	_, err = w.svc.Decide(w.ctx, w.owner, forged)
	wantCode(t, err, problem.Unauthenticated)

	// The owner approves from the device, with a passkey.
	if _, err := w.svc.Decide(w.ctx, w.owner, in); err != nil {
		t.Fatal(err)
	}

	// With a spec naming the approver role, alice sees and approves; she can't approve with the owner's evidence.
	c := w.comment("for alice")
	c.spec = core.ApproverSpec{Roles: []string{"approver"}}
	b := w.hold(c)
	v, err := w.svc.View(w.ctx, w.alice, b.ID)
	if err != nil || !v.CanDecide || v.Approval.Preview.After != "for alice" {
		t.Fatalf("alice's view: %+v %v", v, err)
	}
	if v, err := w.svc.View(w.ctx, w.agent, b.ID); err != nil || v.CanDecide || v.Approval.Preview.After != "" {
		t.Fatalf("the requester sees the approval without its preview: %+v %v", v, err)
	}
	_, err = w.approve(w.owner, w.ownerKey, b.ID)
	wantCode(t, err, problem.NotFound)
	if _, err := w.approve(w.alice, w.aliceKey, b.ID); err != nil {
		t.Fatal(err)
	}
}

// A user's own request (the user is the requester's leaf) needs allow_self, and never when the floor asked.
func TestSelfApproval(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.comment("mine")
	c.by = w.owner
	a := w.hold(c)
	_, err := w.approve(w.owner, w.ownerKey, a.ID)
	wantCode(t, err, problem.InsufficientScope)

	c = w.comment("mine, allowed")
	c.by, c.spec = w.owner, core.ApproverSpec{AllowSelf: true}
	b := w.hold(c)
	if _, err := w.approve(w.owner, w.ownerKey, b.ID); err != nil {
		t.Fatal(err)
	}

	c = w.comment("mine, floor")
	c.by, c.spec, c.floor = w.owner, core.ApproverSpec{AllowSelf: true}, true
	f := w.hold(c)
	_, err = w.approve(w.owner, w.ownerKey, f.ID)
	wantCode(t, err, problem.InsufficientScope)
}

// A write an app asks for its user through its own token is the app's request (08 Who may decide; ADR-0031 §5):
// the user approves it on kelso's page with a passkey and it executes, under the shipped presets (no allow_self).
// The same write made by the user directly stays their own request, and the app's token can't decide.
func TestAppRequestDecidedByItsUser(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	app := w.owner
	app.WebSession, app.App, app.ClientID = "", "app_board00000000000000000000", "app_board00000000000000000000"
	app.Scopes = []string{core.ScopeOpsWrite, core.ScopeApprovalsRead}
	app.Family, app.Session = core.FamilyID(ids.New(ids.PrefixFamily)), core.SessionID(ids.New(ids.PrefixSession))

	c := w.comment("from the board")
	c.by, c.session = app, app.Session
	a := w.hold(c)
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatalf("the user approves the app's request: %v", err)
	}
	// The re-decision at claim counts the user's approval (approvalsHold), so the app's write runs.
	if cl, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil || cl.Approval.Status != core.ApprovalExecuting {
		t.Fatalf("claim: %+v %v", cl.Approval, err)
	}

	// The same write by the user directly is their own request; it doesn't join the app's approval.
	c = w.comment("from the board")
	c.by, c.session = w.owner, ""
	b := w.hold(c)
	_, err := w.approve(w.owner, w.ownerKey, b.ID)
	wantCode(t, err, problem.InsufficientScope)

	// The app can't decide its own request, with or without a decide scope.
	c = w.comment("again")
	c.by, c.session = app, app.Session
	d := w.hold(c)
	decider := app
	decider.Scopes = append(decider.Scopes, core.ScopeApprovalsDecide)
	_, err = w.deny(decider, d.ID, "no")
	wantCode(t, err, problem.InsufficientScope)
	if _, err := w.deny(w.owner, d.ID, "not now"); err != nil {
		t.Fatalf("the user denies the app's request: %v", err)
	}
}

// An app's request and its user's identical one are two approvals, even while the first is pending; an app sees
// and cancels only its own requests, never its user's own nor another app's of the same user, while the user sees
// all of them.
func TestAppRequestsStayTheApps(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	asApp := func(id string) core.Principal {
		p := w.owner
		p.WebSession, p.App, p.ClientID = "", id, id
		p.Scopes = []string{core.ScopeOpsWrite, core.ScopeApprovalsRead}
		p.Family, p.Session = core.FamilyID(ids.New(ids.PrefixFamily)), core.SessionID(ids.New(ids.PrefixSession))
		return p
	}
	board, other := asApp("app_board00000000000000000000"), asApp("app_other00000000000000000000")

	c := w.comment("same")
	c.by, c.session = board, board.Session
	fromBoard := w.hold(c)
	c = w.comment("same")
	c.by, c.session = w.owner, ""
	fromUser := w.hold(c)
	if fromUser.ID == fromBoard.ID {
		t.Fatal("the user's call joined the app's pending approval")
	}
	c = w.comment("same")
	c.by, c.session = other, other.Session
	fromOther := w.hold(c)
	if fromOther.ID == fromBoard.ID || fromOther.ID == fromUser.ID {
		t.Fatal("another app's call joined an approval")
	}
	if a, err := w.svc.Get(w.ctx, w.wsp, fromBoard.ID); err != nil || a.Status != core.ApprovalPending {
		t.Fatalf("the app's approval: %+v %v", a, err)
	}

	for _, id := range []core.ApprovalID{fromUser.ID, fromOther.ID} {
		_, err := w.svc.View(w.ctx, board, id)
		wantCode(t, err, problem.NotFound)
		_, err = w.svc.Cancel(w.ctx, board, id, "not mine")
		wantCode(t, err, problem.NotFound)
	}
	list, _, err := w.svc.List(w.ctx, board, core.ApprovalFilter{})
	if err != nil || len(list) != 1 || list[0].Approval.ID != fromBoard.ID {
		t.Fatalf("the app's list: %+v %v", list, err)
	}
	for _, id := range []core.ApprovalID{fromBoard.ID, fromUser.ID, fromOther.ID} {
		if _, err := w.svc.View(w.ctx, w.owner, id); err != nil {
			t.Fatalf("the user views %s: %v", id, err)
		}
	}
	if a, err := w.svc.Cancel(w.ctx, board, fromBoard.ID, "changed my mind"); err != nil || a.Status != core.ApprovalCancelled {
		t.Fatalf("the app cancels its own: %+v %v", a, err)
	}
}

// Execution re-decides: a policy that now refuses or a revoked requester fails the approval, nothing is sent and
// the sealed input is gone.
func TestRedecisionAtExecution(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("one"))
	b := w.hold(w.comment("two"))
	for _, id := range []core.ApprovalID{a.ID, b.ID} {
		if _, err := w.approve(w.owner, w.ownerKey, id); err != nil {
			t.Fatal(err)
		}
	}
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"read-only"}, DenyCode: string(problem.PolicyDenied)}
	}
	_, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	wantCode(t, err, problem.PolicyDenied)
	if r := w.row(a.ID); r.Status != string(core.ApprovalFailed) || r.ResultCode == nil || *r.ResultCode != "policy_denied" ||
		!strings.Contains(*r.ResultSum, "read-only") {
		t.Fatalf("row %+v", r)
	}
	w.sealedGone(a.ID)

	w.policy.Func = nil
	if err := w.tokens.RevokeFamily(w.ctx, w.wsp, w.agent.Family, "test"); err != nil {
		t.Fatal(err)
	}
	_, err = w.svc.Claim(w.ctx, w.wsp, b.ID)
	wantCode(t, err, problem.Unauthenticated)
	if r := w.row(b.ID); r.Status != string(core.ApprovalFailed) {
		t.Fatalf("status %s", r.Status)
	}
	w.sealedGone(b.ID)
	if len(w.broker.Requests) != 0 {
		t.Fatal("something was sent")
	}
}

// An approved request whose login lacks the right for it ends with the right's name, for whoever approved it.
func TestClaimSaysWhichRightIsMissing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("raw"))
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	w.tokens.Refuse = core.RawNeedsWrite(core.Principal{})
	_, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	wantCode(t, err, problem.InsufficientScope)
	if r := w.row(a.ID); r.Status != string(core.ApprovalFailed) || r.ResultCode == nil || *r.ResultCode != "insufficient_scope" ||
		!strings.Contains(*r.ResultSum, "ops:write") || !strings.Contains(*r.ResultSum, "whoever gave the login") {
		t.Fatalf("row %+v", r)
	}
	w.sealedGone(a.ID)
}

// The same request twice is one approval; a principal holds at most the workspace's pending_approvals_per_principal
// (default 20); a burst of identical and different calls at once stops exactly at the cap.
func TestJoinAndCap(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	first := w.hold(w.comment("same"))
	again := w.hold(w.comment("same"))
	if again.ID != first.ID {
		t.Fatal("an identical pending request made a second approval")
	}
	var wg sync.WaitGroup
	same := make([]core.ApprovalID, 5)
	for i := range same {
		wg.Go(func() { same[i] = w.hold(w.comment("same")).ID })
	}
	const burst = 40
	errs := make([]error, burst)
	for i := range burst {
		wg.Go(func() { _, errs[i] = w.svc.Hold(w.ctx, w.holdRequest(w.comment("n"+string(rune('a'+i))))) })
	}
	wg.Wait()
	for _, id := range same {
		if id != first.ID {
			t.Fatal("concurrent identical calls made several approvals")
		}
	}
	held, over := 0, 0
	for _, err := range errs {
		switch code(err) {
		case "":
			held++
		case problem.TooManyPending:
			over++
		default:
			t.Fatal(err)
		}
	}
	if held != core.DefaultPendingApprovals-1 || over != burst-core.DefaultPendingApprovals+1 {
		t.Fatalf("held %d, refused %d", held, over)
	}
	// Another principal has its own cap.
	c := w.comment("from the device")
	c.by = w.dev
	w.hold(c)
}

// The cap is the workspace's setting: raised, the principal holds more; lowered below what it holds, its next new
// request is refused naming the setting, and an identical one still joins.
func TestPendingCapIsASetting(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	setCap := func(n int) {
		w.exec(fmt.Sprintf(`UPDATE workspaces SET pending_approvals_per_principal = %d WHERE workspace_id = '%s'`, n, w.wsp))
	}
	setCap(core.DefaultPendingApprovals + 5)
	for i := range core.DefaultPendingApprovals + 5 {
		w.hold(w.comment(fmt.Sprintf("raised %d", i)))
	}
	_, err := w.svc.Hold(w.ctx, w.holdRequest(w.comment("one more")))
	wantCode(t, err, problem.TooManyPending)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Setting != core.SettingPendingApprovals || ke.Limit != core.DefaultPendingApprovals+5 {
		t.Fatalf("the refusal names the setting: %+v", ke)
	}
	setCap(3)
	_, err = w.svc.Hold(w.ctx, w.holdRequest(w.comment("lowered")))
	wantCode(t, err, problem.TooManyPending)
	if again := w.hold(w.comment("raised 0")); again.ID == "" {
		t.Fatal("an identical request did not join")
	}
}

// A sealed input moved to another approval doesn't open: the approval fails without running.
func TestMovedSealedInputDoesNotOpen(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("A"))
	b := w.hold(w.comment("B"))
	w.exec(fmt.Sprintf(`UPDATE approvals SET (input_enc, input_wdek, input_kref) =
	          (SELECT input_enc, input_wdek, input_kref FROM approvals WHERE workspace_id = '%[1]s' AND id = '%[2]s')
	        WHERE workspace_id = '%[1]s' AND id = '%[3]s'`, w.wsp, a.ID, b.ID))
	if _, err := w.approve(w.owner, w.ownerKey, b.ID); err != nil {
		t.Fatal(err)
	}
	_, err := w.svc.Claim(w.ctx, w.wsp, b.ID)
	wantCode(t, err, problem.Conflict)
	r := w.row(b.ID)
	if r.Status != string(core.ApprovalFailed) || *r.ResultCode != approvals.CodeSealedInput || !strings.Contains(*r.ResultSum, "does not open") {
		t.Fatalf("row %+v", r)
	}
	if strings.Contains(err.Error(), "A") && strings.Contains(err.Error(), "B") {
		t.Fatal("error quotes input")
	}
}

// Rotating the workspace's data key keeps held inputs openable (the retiring key still unwraps); the approval runs.
func TestDataKeyRotation(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("after rotation"))
	if _, err := w.keys.Rotate(w.ctx, w.wsp, "data"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	cl, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	var in map[string]any
	if err := json.Unmarshal(cl.Input, &in); err != nil || in["body"] != "after rotation" {
		t.Fatalf("input %s", cl.Input)
	}
}

// A restart never runs an approval twice: one left executing becomes unknown.
func TestRecoverMarksUnknown(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("crash"))
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
	w.leasesEnd()
	fresh := w.service(approvals.Config{})
	n, err := fresh.Recover(w.ctx, w.wsp)
	if err != nil || n != 1 {
		t.Fatalf("recover: %d %v", n, err)
	}
	r := w.row(a.ID)
	if r.Status != string(core.ApprovalUnknown) || *r.ResultCode != approvals.CodeRestarted {
		t.Fatalf("row %+v", r)
	}
	_, err = fresh.Claim(w.ctx, w.wsp, a.ID)
	wantCode(t, err, problem.ApprovalClosed)
}

// A requester waits on its approval: Wait returns once it is terminal.
func TestWaitWakesOnDecision(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("waited"))
	done := make(chan core.Approval, 1)
	go func() {
		got, _, err := w.svc.Wait(w.ctx, w.agent, a.ID, 10*time.Second)
		if err != nil {
			t.Error(err)
		}
		done <- got
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := w.deny(w.owner, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.Status != core.ApprovalDenied {
			t.Fatalf("wait returned %s", got.Status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wait did not wake")
	}
	// Without news a wait returns the current state at its timeout.
	b := w.hold(w.comment("quiet"))
	got, _, err := w.svc.Wait(w.ctx, w.agent, b.ID, 30*time.Millisecond)
	if err != nil || got.Status != core.ApprovalPending {
		t.Fatalf("quiet wait: %+v %v", got, err)
	}
	// Someone else can't wait on it.
	_, _, err = w.svc.Wait(w.ctx, w.alice, b.ID, 0)
	wantCode(t, err, problem.NotFound)
}

// A wait ends with its caller's access, and a decision that comes after that isn't told: the answer after a wait is the one
// a new request would get.
func TestWaitFollowsItsAccess(t *testing.T) {
	t.Parallel()
	refused := func(core.Principal) (core.Principal, error) {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	noScope := func(p core.Principal) (core.Principal, error) { p.Scopes = nil; return p, nil }
	for name, c := range map[string]struct {
		every  time.Duration
		access func(core.Principal) (core.Principal, error)
		decide bool
		want   problem.Code
	}{
		"quiet":                    {every: 50 * time.Millisecond, access: refused, want: problem.Unauthenticated},
		"decided after the end":    {every: time.Hour, access: refused, decide: true, want: problem.Unauthenticated},
		"decided, the scopes lost": {every: time.Hour, access: noScope, decide: true, want: problem.InsufficientScope},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			var ended atomic.Bool
			w.svc = w.service(approvals.Config{Access: &fakes.AccessWatcher{Every: c.every,
				Current: func(_ context.Context, p core.Principal) (core.Principal, error) {
					if ended.Load() {
						return c.access(p)
					}
					return p, nil
				}}})
			a := w.hold(w.comment("waited"))
			type answer struct {
				a   core.Approval
				err error
			}
			done := make(chan answer, 1)
			go func() {
				got, _, err := w.svc.Wait(w.ctx, w.agent, a.ID, 10*time.Second)
				done <- answer{got, err}
			}()
			time.Sleep(100 * time.Millisecond)
			ended.Store(true)
			if c.decide {
				if _, err := w.deny(w.owner, a.ID, ""); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case got := <-done:
				wantCode(t, got.err, c.want)
				if got.a.ID != "" || got.a.Status != "" {
					t.Fatalf("a refusal with the approval: %+v", got.a)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the wait outlived its access")
			}
		})
	}
}

// A wait that has nothing to wait for asks for the access too: it may have ended since the request was admitted.
func TestWaitWithoutWaitingAsksForTheAccess(t *testing.T) {
	t.Parallel()
	noScope := func(p core.Principal) (core.Principal, error) { p.Scopes = nil; return p, nil }
	gone := func(core.Principal) (core.Principal, error) {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	for name, c := range map[string]struct {
		access  func(core.Principal) (core.Principal, error)
		decided bool
		timeout time.Duration
		want    problem.Code
	}{
		"no timeout":                  {access: gone, want: problem.Unauthenticated},
		"no timeout, the scopes lost": {access: noScope, want: problem.InsufficientScope},
		"decided":                     {access: gone, decided: true, timeout: 10 * time.Second, want: problem.Unauthenticated},
		"decided, the scopes lost":    {access: noScope, decided: true, timeout: 10 * time.Second, want: problem.InsufficientScope},
		"decided, no timeout":         {access: gone, decided: true, want: problem.Unauthenticated},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.svc = w.service(approvals.Config{Access: &fakes.AccessWatcher{
				Current: func(_ context.Context, p core.Principal) (core.Principal, error) { return c.access(p) }}})
			a := w.hold(w.comment("waited"))
			if c.decided {
				if _, err := w.deny(w.owner, a.ID, ""); err != nil {
					t.Fatal(err)
				}
			}
			got, _, err := w.svc.Wait(w.ctx, w.agent, a.ID, c.timeout)
			wantCode(t, err, c.want)
			if got.ID != "" || got.Status != "" {
				t.Fatalf("a refusal with the approval: %+v", got)
			}
			// Somebody the approval isn't for still learns nothing of it.
			_, _, err = w.svc.Wait(w.ctx, w.alice, a.ID, c.timeout)
			wantCode(t, err, problem.NotFound)
		})
	}
}

// An approver who loses the role while waiting gets the answer a new request would get: the approval isn't theirs to see.
func TestWaitAnswersWhatIsVisibleByThen(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	var lost atomic.Bool
	w.svc = w.service(approvals.Config{Access: &fakes.AccessWatcher{Every: time.Hour,
		Current: func(_ context.Context, p core.Principal) (core.Principal, error) {
			if lost.Load() && p.ID == w.alice.ID {
				p.Roles = nil
			}
			return p, nil
		}}})
	c := w.comment("waited")
	c.spec = core.ApproverSpec{Roles: []string{"approver"}}
	a := w.hold(c)
	type answer struct {
		a   core.Approval
		err error
	}
	wait := func(p core.Principal) <-chan answer {
		done := make(chan answer, 1)
		go func() {
			got, _, err := w.svc.Wait(w.ctx, p, a.ID, 10*time.Second)
			done <- answer{got, err}
		}()
		return done
	}
	if v, err := w.svc.View(w.ctx, w.alice, a.ID); err != nil || !v.CanDecide {
		t.Fatalf("before: %+v %v", v, err)
	}
	approver, requester := wait(w.alice), wait(w.agent)
	time.Sleep(100 * time.Millisecond)
	lost.Store(true)
	if _, err := w.svc.Cancel(w.ctx, w.agent, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	got := <-approver
	wantCode(t, got.err, problem.NotFound)
	if got.a.ID != "" || got.a.Status != "" {
		t.Fatalf("a refusal with the approval: %+v", got.a)
	}
	if got := <-requester; got.err != nil || got.a.Status != core.ApprovalCancelled {
		t.Fatalf("the requester: %+v %v", got.a, got.err)
	}
}

// The last thing before an answer is a check: an access that ends while the approval is read, however often it was read,
// answers with the refusal. A caller whose access changes with every check gets no answer at all.
func TestWaitChecksAfterItsLastRead(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		endsAt int32 // the read during which the access ends; 0: never
		want   problem.Code
	}{
		"first read": {1, problem.Unauthenticated}, "second read": {2, problem.Unauthenticated},
		"third read": {3, problem.Unauthenticated}, "never the same": {0, problem.Transient},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.hold(w.comment("waited"))
			if _, err := w.deny(w.owner, a.ID, ""); err != nil {
				t.Fatal(err)
			}
			var reads, checks atomic.Int32
			w.svc = w.service(approvals.Config{ReadTimeout: 500 * time.Millisecond,
				Previews: slowPreviews(func() {
					reads.Add(1)
					time.Sleep(20 * time.Millisecond) // longer than a check is good for
				}),
				Access: &fakes.AccessWatcher{Current: func(_ context.Context, p core.Principal) (core.Principal, error) {
					if c.endsAt > 0 && reads.Load() >= c.endsAt {
						return core.Principal{}, kelso.New(problem.Unauthenticated, "")
					}
					p.Constraints.Ops = []string{fmt.Sprintf("github.issue.*@%d", checks.Add(1)), "*"}
					return p, nil
				}}})
			got, _, err := w.svc.Wait(w.ctx, w.owner, a.ID, 0)
			wantCode(t, err, c.want)
			if got.ID != "" || got.Status != "" {
				t.Fatalf("a refusal with the approval: %+v", got)
			}
		})
	}
}

// What a check changes anyway, such as the time left, is no other access: one check is enough.
func TestWaitSettlesWhileTimePasses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("waited"))
	var checks atomic.Int32
	w.svc = w.service(approvals.Config{Access: &fakes.AccessWatcher{
		Current: func(_ context.Context, p core.Principal) (core.Principal, error) {
			n := time.Duration(checks.Add(1))
			p.Constraints.TTL, p.WebSessionIdleExpiresAt = time.Hour-n, time.Now().Add(n)
			return p, nil
		}}})
	if got, _, err := w.svc.Wait(w.ctx, w.owner, a.ID, 0); err != nil || got.ID != a.ID || checks.Load() != 1 {
		t.Fatalf("%d checks: %+v %v", checks.Load(), got, err)
	}
}

// slowPreviews calls itself with every read of an approval by one who may decide it.
type slowPreviews func()

func (f slowPreviews) ViewPreview(context.Context, core.Principal, core.Approval) (kit.Preview, bool) {
	f()
	return kit.Preview{}, false
}

// A database that hangs ends a wait soon, with an error a client retries: neither its timeout nor its access would.
func TestWaitEndsWithoutAnAnswerFromTheDatabase(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.svc = w.service(approvals.Config{ReadTimeout: 300 * time.Millisecond})
	a := w.hold(w.comment("waited"))
	done := make(chan error, 1)
	wait := func() {
		_, _, err := w.svc.Wait(w.ctx, w.agent, a.ID, 30*time.Second)
		done <- err
	}
	ends := func(when string) {
		t.Helper()
		select {
		case err := <-done:
			wantCode(t, err, problem.Transient)
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the wait hangs with the database", when)
		}
	}
	go wait()
	time.Sleep(100 * time.Millisecond)
	defer storetest.StallTable(t, w.db, "approvals")()
	ends("while it waits")
	go wait()
	ends("from the start")
}

// The answer comes with the principal it was judged by, so that what a caller adds to it follows the same access.
func TestWaitAnswersTheAccessItJudgedBy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.svc = w.service(approvals.Config{Access: &fakes.AccessWatcher{
		Current: func(_ context.Context, p core.Principal) (core.Principal, error) { p.Roles = nil; return p, nil }}})
	a := w.hold(w.comment("waited"))
	for _, timeout := range []time.Duration{0, 30 * time.Millisecond} {
		got, access, err := w.svc.Wait(w.ctx, w.agent, a.ID, timeout)
		p := access.Principal
		if err != nil || got.ID != a.ID || p.ID != w.agent.ID || len(p.Roles) != 0 {
			t.Fatalf("%v: %+v %+v %v", timeout, got, p, err)
		}
	}
}

// A wait says whether its caller sees the approval's connection by then: that can end while the caller's token stays as it is.
func TestWaitSaysWhetherTheConnectionIsSeen(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("waited"))
	shared := true
	w.svc = w.service(approvals.Config{Connection: func(_ context.Context, p core.Principal, con string) (core.ConnectionRef, error) {
		if !shared || p.ID != w.agent.ID || con != string(a.Connection) {
			return core.ConnectionRef{}, kelso.New(problem.NotFound, "connection")
		}
		return core.ConnectionRef{}, nil
	}})
	for _, shared = range []bool{true, false} {
		if _, access, err := w.svc.Wait(w.ctx, w.agent, a.ID, 0); err != nil || access.Connection != shared || access.Decides {
			t.Errorf("shared %v: %+v %v", shared, access, err)
		}
	}
}

// Text from requests is display-escaped: control and bidi characters can't reorder or hide what the approver reads.
func TestDisplayEscaping(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.holdRequest(w.comment("ok\u001b[2K\u001b[1A\u202efake\u009b1m\nsecond line"))
	// A bind value that tries to forge a target line, and one with a Cyrillic look-alike (acme/ap\u0456).
	h.Bind = map[string]string{"owner": "acme", "repo": "ap\u0456", "number": "412\nrepo: acme/api"}
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	v, err := w.svc.View(w.ctx, w.owner, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := v.Approval
	for _, s := range []string{got.Summary, got.Preview.After} {
		for _, r := range s {
			if r < 0x20 && r != '\n' || (r >= 0x7f && r < 0xa0) || (r >= 0x202a && r <= 0x202e) {
				t.Fatalf("raw control character %U in %q", r, s)
			}
		}
		if !strings.Contains(s, `\u{001B}[2K`) || !strings.Contains(s, `\u{202E}fake`) {
			t.Fatalf("escapes missing: %q", s)
		}
	}
	if strings.Contains(got.Summary, "\n") || !strings.Contains(got.Summary, `\u{000A}second line`) {
		t.Fatalf("the single-line summary keeps a raw newline: %q", got.Summary)
	}
	if !strings.Contains(got.Preview.After, "\nsecond line") {
		t.Fatalf("the preview body lost its newline: %q", got.Preview.After)
	}
	if got.Bind["repo"] != `ap\u{0456}` || got.Bind["number"] != `412\u{000A}repo: acme/api` {
		t.Fatalf("bind %q", got.Bind)
	}
	for _, want := range []string{"bind.repo: 1 confusable", "bind.number: 1 hidden", "summary: 5 hidden", "preview.after: 4 hidden"} {
		if !slices.Contains(got.Escapes, want) {
			t.Errorf("escapes %q lack %q", got.Escapes, want)
		}
	}
	// The statement signs the raw bind values, not the escaped ones.
	sts, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	st, _ := evidence.DecodeStatement(sts.Statement)
	if st.Bind["repo"] != "ap\u0456" || st.Bind["number"] != "412\nrepo: acme/api" {
		t.Fatalf("bind %q", st.Bind)
	}
}

// The list pages with an opaque cursor, newest first, every approval once; a bad cursor is cursor_invalid; status
// filters apply.
func TestListPaging(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	var all []core.ApprovalID
	for _, b := range []string{"one", "two", "three"} {
		all = append(all, w.hold(w.comment(b)).ID)
		w.clock.Advance(time.Second)
	}
	page1, next, err := w.svc.List(w.ctx, w.owner, core.ApprovalFilter{Limit: 2})
	if err != nil || len(page1) != 2 || next == "" {
		t.Fatalf("page 1: %d %q %v", len(page1), next, err)
	}
	if page1[0].Approval.ID != all[2] || page1[1].Approval.ID != all[1] {
		t.Fatal("not newest first")
	}
	page2, next2, err := w.svc.List(w.ctx, w.owner, core.ApprovalFilter{Limit: 2, Cursor: next})
	if err != nil || len(page2) != 1 || next2 != "" || page2[0].Approval.ID != all[0] {
		t.Fatalf("page 2: %v %q %v", page2, next2, err)
	}
	_, _, err = w.svc.List(w.ctx, w.owner, core.ApprovalFilter{Cursor: "nonsense"})
	wantCode(t, err, problem.CursorInvalid)
	if _, err := w.deny(w.owner, all[0], ""); err != nil {
		t.Fatal(err)
	}
	denied, _, err := w.svc.List(w.ctx, w.owner, core.ApprovalFilter{Status: []core.ApprovalStatus{core.ApprovalDenied}})
	if err != nil || len(denied) != 1 || denied[0].Approval.ID != all[0] {
		t.Fatalf("filter: %v %v", denied, err)
	}
	// The requester's chain sees its approvals, without previews.
	mine, _, err := w.svc.List(w.ctx, w.agent, core.ApprovalFilter{})
	if err != nil || len(mine) != 3 || mine[0].Approval.Preview.After != "" || mine[0].CanDecide {
		t.Fatalf("agent list: %v %v", mine, err)
	}
	_, _, err = w.svc.List(w.ctx, w.owner, core.ApprovalFilter{Status: []core.ApprovalStatus{"bogus"}})
	wantCode(t, err, problem.InvalidInput)
}

// Cancel: by the requester's chain or a decider, only while pending; the input is deleted.
func TestCancel(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("cancel me"))
	_, err := w.svc.Cancel(w.ctx, w.alice, a.ID, "")
	wantCode(t, err, problem.NotFound)
	c, err := w.svc.Cancel(w.ctx, w.agent, a.ID, "changed my mind\u202e")
	if err != nil || c.Status != core.ApprovalCancelled {
		t.Fatalf("cancel: %+v %v", c, err)
	}
	w.sealedGone(a.ID)
	_, err = w.svc.Cancel(w.ctx, w.agent, a.ID, "")
	wantCode(t, err, problem.ApprovalClosed)
	b := w.hold(w.comment("withdrawn"))
	if got, err := w.svc.Withdraw(w.ctx, w.wsp, b.ID, "system", "policy no longer asks"); err != nil || got.Status != core.ApprovalCancelled {
		t.Fatalf("withdraw: %+v %v", got, err)
	}
}

// When a workspace is being deleted, whatever waits there is cancelled, also once the database lets nothing new begin.
func TestWithdrawAll(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.hold(w.comment("one")), w.hold(w.comment("two"))
	if _, err := w.svc.Cancel(w.ctx, w.agent, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	c := w.hold(w.comment("three"))
	w.exec(`UPDATE "` + w.db.IdentitySchema + `".instance SET operator_workspace = 'wsp_other'`) // the install's own can't be deleted
	if err := w.store.CloseWorkspace(w.ctx, w.wsp, 1, time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second time nothing waits
		if err := w.svc.WithdrawAll(w.ctx, w.wsp, []string{string(a.ID), string(b.ID), string(c.ID)}, "system", "the workspace is being deleted"); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []core.ApprovalID{b.ID, c.ID} {
		if got, err := w.svc.Get(w.ctx, w.wsp, id); err != nil || got.Status != core.ApprovalCancelled {
			t.Errorf("%s: %+v %v", id, got.Status, err)
		}
		w.sealedGone(id)
	}
}

// The requester's side never sees the preview (08 Delivery: previews only for those who may decide): not from Hold,
// not when its call joins another leaf's approval, not from View, not from Cancel. A decider sees it.
func TestRequesterSeesNoPreview(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	noPreview := func(what string, a core.Approval) {
		t.Helper()
		if !reflect.DeepEqual(a.Preview, kit.Preview{}) {
			t.Fatalf("%s returned the preview to the requester: %+v", what, a.Preview)
		}
	}
	a := w.hold(w.comment("the secret plan"))
	noPreview("Hold", a)

	// A second agent under the same device and session makes the identical call: it joins a's approval.
	agt2 := core.PrincipalID(ids.New(ids.PrefixAgent))
	other := w.agent
	other.ID, other.Family = agt2, core.FamilyID(ids.New(ids.PrefixFamily))
	other.Chain = core.Chain{IDs: []core.PrincipalID{w.agent.Chain.IDs[0], w.agent.Chain.IDs[1], agt2}}
	c := w.comment("the secret plan")
	c.by = other
	j := w.hold(c)
	if j.ID != a.ID {
		t.Fatal("the identical call did not join")
	}
	noPreview("Hold (join)", j)

	v, err := w.svc.View(w.ctx, w.agent, a.ID)
	if err != nil || v.CanDecide {
		t.Fatalf("view as the requester: %+v %v", v, err)
	}
	noPreview("View", v.Approval)
	v, err = w.svc.View(w.ctx, w.owner, a.ID)
	if err != nil || !v.CanDecide || v.Approval.Preview.After != "the secret plan" {
		t.Fatalf("view as the owner: %+v %v", v, err)
	}

	got, err := w.svc.Cancel(w.ctx, w.agent, a.ID, "not needed")
	if err != nil || got.Status != core.ApprovalCancelled {
		t.Fatalf("cancel: %+v %v", got, err)
	}
	noPreview("Cancel", got)
}

// kelso.Error carries the approval id on execution refusals, so the pipeline can log it.
func TestFailClaimNamesApproval(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("x"))
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, DenyCode: "taint_denied"}
	}
	_, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.TaintDenied || ke.Approval != string(a.ID) {
		t.Fatalf("error %#v", err)
	}
}

// 08 rule 4: an identical call joins a pending approval only from the same session, with the same taint, under the same
// approver rule. A call under a stricter rule, from another session or tainted, gets its own approval and is never
// decided under the weaker rule.
func TestJoinRespectsTheJoiner(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	base := w.hold(w.comment("same"))
	if j := w.hold(w.comment("same")); j.ID != base.ID {
		t.Fatal("an identical call did not join")
	}
	variants := map[string]func(*call){
		"other session": func(c *call) { c.session = core.SessionID(ids.New(ids.PrefixSession)) },
		"no session":    func(c *call) { c.session = "" },
		"tainted":       func(c *call) { c.taint = core.TaintHigh },
		"quorum 2":      func(c *call) { c.spec.Min = 2 },
		"human only":    func(c *call) { c.spec.HumanOnly = true },
		"narrower spec": func(c *call) { c.spec.Users = []core.UserID{w.ownerID} },
		"floor":         func(c *call) { c.floor = true },
	}
	seen := map[core.ApprovalID]string{base.ID: "base"}
	for name, change := range variants {
		c := w.comment("same")
		change(&c)
		a := w.hold(c)
		if prev, ok := seen[a.ID]; ok {
			t.Fatalf("%s joined %s", name, prev)
		}
		seen[a.ID] = name
		if again := w.hold(c); again.ID != a.ID {
			t.Fatalf("%s: the identical call did not join its own approval", name)
		}
	}
}

// A decision comment is limited in characters, as the OpenAPI maxLength: 500 two-byte characters pass, 501 don't.
func TestCommentLimit(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("x"))
	_, err := w.deny(w.owner, a.ID, strings.Repeat("é", approvals.MaxCommentChars+1))
	wantCode(t, err, problem.InvalidInput)
	if got, err := w.deny(w.owner, a.ID, strings.Repeat("é", approvals.MaxCommentChars)); err != nil || got.Status != core.ApprovalDenied {
		t.Fatalf("deny: %+v %v", got.Status, err)
	}
}

// The device an agent descends from sees the agent's approvals (View, List), even without approvals:decide: the
// owner's CLI waits on and verifies what its agents asked for. It sees them as a requester: no preview, no decision.
func TestDeviceSeesItsAgentsApprovals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("the secret plan"))
	dev := w.dev
	dev.Scopes = []string{core.ScopeOpsRead, core.ScopeApprovalsWait}
	v, err := w.svc.View(w.ctx, dev, a.ID)
	if err != nil || v.CanDecide || !reflect.DeepEqual(v.Approval.Preview, kit.Preview{}) {
		t.Fatalf("view: %+v %v", v, err)
	}
	list, _, err := w.svc.List(w.ctx, dev, core.ApprovalFilter{})
	if err != nil || len(list) != 1 || list[0].Approval.ID != a.ID {
		t.Fatalf("list: %+v %v", list, err)
	}
	// Another device of the same owner is not in the agent's chain, but the owner may decide the request: the device
	// is the owner's client and sees the owner's inbox (TestOwnersClientsSeeTheInbox), still without a preview.
	other := dev
	other.ID = core.PrincipalID(ids.New(ids.PrefixDevice))
	other.Chain = core.Chain{IDs: []core.PrincipalID{dev.Chain.IDs[0], other.ID}}
	if v, err := w.svc.View(w.ctx, other, a.ID); err != nil || v.CanDecide || !reflect.DeepEqual(v.Approval.Preview, kit.Preview{}) {
		t.Fatalf("another device: %+v %v", v, err)
	}
}

// The owner sees and acts on every pending approval they may decide from any of their own clients (08 Solo mode:
// kelso approvals list is an approval surface; ADR-0031: the user sees their apps' requests). The owner's CLI is a
// device whose login has no approvals:decide (a session-only scope): it lists and views the requests an app made on the
// owner's behalf and the owner's own from the web, without a preview and without deciding through its token (approving
// is the passkey page's). An app still sees only its own, an agent of the owner only its own chain's, and another
// user's device none.
func TestOwnersClientsSeeTheInbox(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	board := w.owner
	board.WebSession, board.App, board.ClientID = "", "app_board00000000000000000000", "app_board00000000000000000000"
	board.Scopes = []string{core.ScopeOpsWrite, core.ScopeApprovalsRead}
	board.Family, board.Session = core.FamilyID(ids.New(ids.PrefixFamily)), core.SessionID(ids.New(ids.PrefixSession))
	c := w.comment("from the board")
	c.by, c.session = board, board.Session
	fromBoard := w.hold(c)
	c = w.comment("from the web")
	c.by, c.session = w.owner, ""
	fromWeb := w.hold(c)

	cliDev := w.dev
	cliDev.Scopes = []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeApprovalsWait}
	list, _, err := w.svc.List(w.ctx, cliDev, core.ApprovalFilter{Status: []core.ApprovalStatus{core.ApprovalPending}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[core.ApprovalID]bool{}
	for _, v := range list {
		got[v.Approval.ID] = true
		if v.CanDecide || !reflect.DeepEqual(v.Approval.Preview, kit.Preview{}) {
			t.Fatalf("the CLI's view decides or previews: %+v", v)
		}
	}
	if !got[fromBoard.ID] {
		t.Fatalf("the owner's CLI doesn't list the board's request: %+v", list)
	}
	for _, id := range []core.ApprovalID{fromBoard.ID, fromWeb.ID} {
		if _, err := w.svc.View(w.ctx, cliDev, id); err != nil {
			t.Fatalf("the owner's CLI views %s: %v", id, err)
		}
	}
	// The app sees only its own.
	if _, err := w.svc.View(w.ctx, board, fromWeb.ID); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("the board sees the owner's own request: %v", err)
	}
	// A device constrained to other connections sees nothing of these.
	narrow := cliDev
	narrow.Constraints.Connections = []string{"con_other0000000000000000000"}
	if _, err := w.svc.View(w.ctx, narrow, fromBoard.ID); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("a device constrained elsewhere: %v", err)
	}
}

// The owner's CLI (a device login without approvals:decide) can't decide through its token, but its user may decide
// on the passkey page: the view says so (ByPasskey), so `kelso approvals approve` opens the page instead of refusing
// the owner. It says so only where the user is eligible: not for the owner's own request, not for an agent, and not
// once the approval is closed.
func TestOwnersCLIDecidesWithPasskey(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	board := w.owner
	board.WebSession, board.App, board.ClientID = "", "app_board00000000000000000000", "app_board00000000000000000000"
	board.Scopes = []string{core.ScopeOpsWrite, core.ScopeApprovalsRead}
	board.Family, board.Session = core.FamilyID(ids.New(ids.PrefixFamily)), core.SessionID(ids.New(ids.PrefixSession))
	c := w.comment("from the board")
	c.by, c.session = board, board.Session
	fromBoard := w.hold(c)
	c = w.comment("from the web")
	c.by, c.session = w.owner, ""
	fromWeb := w.hold(c)

	cliDev := w.dev
	cliDev.Scopes = []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeApprovalsWait}
	v, err := w.svc.View(w.ctx, cliDev, fromBoard.ID)
	if err != nil || v.CanDecide || !v.ByPasskey {
		t.Fatalf("the owner's CLI on the board's request: %+v %v", v, err)
	}
	if v, err = w.svc.View(w.ctx, cliDev, fromWeb.ID); err != nil || v.CanDecide || v.ByPasskey {
		t.Fatalf("the owner's own request: %+v %v", v, err)
	}
	list, _, err := w.svc.List(w.ctx, cliDev, core.ApprovalFilter{Status: []core.ApprovalStatus{core.ApprovalPending}})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range list {
		if x.ByPasskey != (x.Approval.ID == fromBoard.ID) {
			t.Fatalf("list: %s by passkey %v", x.Approval.ID, x.ByPasskey)
		}
	}
	// A session that decides itself may decide on the page too.
	if v, err = w.svc.View(w.ctx, w.owner, fromBoard.ID); err != nil || !v.CanDecide || !v.ByPasskey {
		t.Fatalf("the owner's web session: %+v %v", v, err)
	}
	// The app itself (its own token) never decides.
	if v, err = w.svc.View(w.ctx, board, fromBoard.ID); err != nil || v.CanDecide || v.ByPasskey {
		t.Fatalf("the board: %+v %v", v, err)
	}
	// Closed, nobody decides it.
	if _, err := w.svc.Cancel(w.ctx, board, fromBoard.ID, ""); err != nil {
		t.Fatal(err)
	}
	if v, err = w.svc.View(w.ctx, cliDev, fromBoard.ID); err != nil || v.ByPasskey {
		t.Fatalf("cancelled: %+v %v", v, err)
	}
}

// ByPasskey is about the passkey page, which decides in the user's web session: the device's own token constraints
// (narrower than the user's) don't take it away. Here the device an agent descends from, constrained to other ops,
// sees its agent's request as a requester and its user may decide it on the page.
func TestByPasskeyIgnoresTheDevicesConstraints(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("the agent's comment"))
	dev := w.dev
	dev.Scopes = []string{core.ScopeOpsRead, core.ScopeApprovalsWait}
	dev.Constraints.Ops = []string{"slack.*"}
	v, err := w.svc.View(w.ctx, dev, a.ID)
	if err != nil || v.CanDecide || !v.ByPasskey {
		t.Fatalf("view: %+v %v", v, err)
	}
	list, _, err := w.svc.List(w.ctx, dev, core.ApprovalFilter{})
	if err != nil || len(list) != 1 || !list[0].ByPasskey {
		t.Fatalf("list: %+v %v", list, err)
	}
}

// What was approved before a stop or before the ceiling was lowered never runs, also when the app was started or the ceiling
// raised again, and nothing joins it: a call made afterwards asks for an approval of its own.
func TestApprovalFromBeforeAStop(t *testing.T) {
	t.Parallel()
	for want, now := range map[string]core.Principal{
		approvals.CodeStopped:  {ManagedEpoch: 4, ManagedNarrowings: 2},
		approvals.CodeNarrowed: {ManagedEpoch: 3, ManagedNarrowings: 3},
	} {
		t.Run(want, func(t *testing.T) {
			w := newWorld(t)
			at := func(p core.Principal) {
				w.tokens.Epoch, w.tokens.Lowered = p.ManagedEpoch, p.ManagedNarrowings
				w.agent.ManagedEpoch, w.agent.ManagedNarrowings = p.ManagedEpoch, p.ManagedNarrowings
			}
			at(core.Principal{ManagedEpoch: 3, ManagedNarrowings: 2})
			before := w.hold(w.comment("before"))
			waiting := w.hold(w.comment("waiting"))
			if n := w.row(waiting.ID).Narrowings; n != 2 {
				t.Fatalf("asked for after %d narrowings, want 2", n)
			}
			if _, err := w.approve(w.owner, w.ownerKey, before.ID); err != nil {
				t.Fatal(err)
			}
			at(now)
			_, err := w.svc.Claim(w.ctx, w.wsp, before.ID)
			wantCode(t, err, problem.Conflict)
			got, err := w.svc.Get(w.ctx, w.wsp, before.ID)
			if err != nil || got.Status != core.ApprovalFailed || got.Result == nil || got.Result.Code != want {
				t.Fatalf("approved before: %+v %v", got, err)
			}
			again := w.hold(w.comment("waiting"))
			if again.ID == waiting.ID {
				t.Fatal("a later call joined an approval that can't run any more")
			}
			if _, err := w.approve(w.owner, w.ownerKey, again.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := w.svc.Claim(w.ctx, w.wsp, again.ID); err != nil {
				t.Fatalf("approved afterwards: %v", err)
			}
		})
	}
}

// A round cancels what was asked for before a stop or before the ceiling was lowered, approved or not, also while the app is
// stopped, and tells the app like any other end. What was asked for since stays, and where the numbers can't be read nothing
// is cancelled.
func TestRoundCancelsWhatAStopLeft(t *testing.T) {
	t.Parallel()
	why := map[string]string{approvals.CodeStopped: "access was stopped", approvals.CodeNarrowed: "the operator's limit for the app was lowered"}
	for want, now := range map[string]core.Begun{
		approvals.CodeStopped:  {Stops: 4, Narrowings: 2},
		approvals.CodeNarrowed: {Stops: 3, Narrowings: 3},
	} {
		t.Run(want, func(t *testing.T) {
			w := newWorld(t)
			numbers, broken := core.Begun{Stops: 3, Narrowings: 2}, error(nil)
			subs := &fakes.Subscriptions{Clock: w.clock}
			w.svc = w.service(approvals.Config{Events: subs, InUse: func(context.Context, core.WorkspaceID) (core.Begun, bool, error) {
				return numbers, false, broken
			}})
			sub, err := subs.Create(w.ctx, w.agent, core.SubscriptionRequest{SystemTypes: []string{approvals.SystemCancelled}})
			if err != nil {
				t.Fatal(err)
			}
			at := func(b core.Begun) {
				w.tokens.Epoch, w.tokens.Lowered = b.Stops, b.Narrowings
				w.agent.ManagedEpoch, w.agent.ManagedNarrowings = b.Stops, b.Narrowings
			}
			sweep := func(when string, n int) {
				t.Helper()
				if got, err := w.svc.Sweep(w.ctx, w.wsp); got != n || (err != nil) != (broken != nil) {
					t.Fatalf("%s: %d ended, %v; want %d", when, got, err, n)
				}
			}
			at(numbers)
			waiting, approved := w.hold(w.comment("waiting")), w.hold(w.comment("approved"))
			if _, err := w.approve(w.owner, w.ownerKey, approved.ID); err != nil {
				t.Fatal(err)
			}
			sweep("before", 0)
			at(now)
			since := w.hold(w.comment("since"))
			sweep("a round that read the numbers before the stop", 0)
			numbers, broken = now, errors.New("away")
			sweep("the numbers can't be read", 0)
			if list, _, err := w.svc.List(w.ctx, w.owner, core.ApprovalFilter{}); err != nil || len(list) != 3 {
				t.Fatalf("the list while the numbers can't be read: %d, %v; want all 3", len(list), err)
			}
			broken = nil
			sweep("after", 2)
			sweep("again", 0)
			for _, id := range []core.ApprovalID{waiting.ID, approved.ID} {
				got, err := w.svc.Get(w.ctx, w.wsp, id)
				if err != nil || got.Status != core.ApprovalCancelled {
					t.Errorf("from before: %s %v", got.Status, err)
				}
				w.sealedGone(id)
				if !slices.ContainsFunc(w.audit.Entries(), func(e core.AuditEntry) bool {
					return e.Event == approvals.EventCancelled && e.Fields["approval"] == string(id) && e.Fields["by"] == "system" && e.Fields["reason"] == why[want]
				}) {
					t.Errorf("the log doesn't say that the %s approval ended because %s", want, why[want])
				}
			}
			if got, err := w.svc.Get(w.ctx, w.wsp, since.ID); err != nil || got.Status != core.ApprovalPending {
				t.Errorf("asked for since: %+v %v", got, err)
			}
			page, err := subs.Read(w.ctx, w.agent, sub.ID, "", 10, 0)
			if err != nil || len(page.Events) != 2 {
				t.Fatalf("%d events, %v; want one for each", len(page.Events), err)
			}
			_, err = w.svc.Claim(w.ctx, w.wsp, approved.ID)
			wantCode(t, err, problem.ApprovalClosed)
		})
	}
}

// More approvals than one read takes can't be ended, and never will be. One that comes after them all ends all the same, when it
// expires and when a stop cancels it.
func TestApprovalsThatFailDontKeepTheOthers(t *testing.T) {
	t.Parallel()
	const failing = 101
	for event, status := range map[string]core.ApprovalStatus{approvals.EventExpired: core.ApprovalExpired, approvals.EventCancelled: core.ApprovalCancelled} {
		t.Run(event, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.exec(fmt.Sprintf(`UPDATE workspaces SET pending_approvals_per_principal = %d WHERE workspace_id = '%s'`, failing+1, w.wsp))
			for i := range failing {
				w.hold(w.comment(fmt.Sprint("bad ", i)))
			}
			w.clock.Advance(time.Second)
			last := w.hold(w.comment("last"))
			w.exec(fmt.Sprintf(`ALTER TABLE approvals DISABLE TRIGGER USER; UPDATE approvals SET id = 'apr_zzzzzzzzzzzzzzzzzzzzzzzzzz' WHERE id = '%s';
				ALTER TABLE approvals ENABLE TRIGGER USER`, last.ID))
			w.audit.Fail = func(e core.AuditEntry) error {
				if e.Event == event && e.Fields["approval"] != "apr_zzzzzzzzzzzzzzzzzzzzzzzzzz" {
					return errors.New("no entry")
				}
				return nil
			}
			if event == approvals.EventExpired {
				w.clock.Advance(48 * time.Hour)
			} else {
				w.svc = w.service(approvals.Config{InUse: func(context.Context, core.WorkspaceID) (core.Begun, bool, error) {
					return core.Begun{Stops: 1}, false, nil
				}})
			}
			if n, err := w.svc.Sweep(w.ctx, w.wsp); n != 1 || err == nil {
				t.Errorf("%d ended, %v; want the one, and what failed", n, err)
			}
			if got := w.row("apr_zzzzzzzzzzzzzzzzzzzzzzzzzz").Status; got != string(status) {
				t.Errorf("the last one is %s", got)
			}
		})
	}
}

// An approval whose run starts just as its time ends isn't read as expired: an app that hears so sends its request again, and it
// is carried out twice.
func TestAnApprovalThatStartsToRunIsNotExpired(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	id := w.approved("now")
	claiming, goOn := make(chan struct{}), make(chan struct{})
	w.audit.Fail = func(e core.AuditEntry) error {
		if e.Event == approvals.EventExecuting {
			close(claiming)
			<-goOn
		}
		return nil
	}
	claimed := make(chan struct{})
	go func() {
		defer close(claimed)
		_, _ = w.svc.Claim(w.ctx, w.wsp, id) // what becomes of the run doesn't matter here
	}()
	select {
	case <-claiming:
	case <-claimed:
		t.Fatal("it wasn't claimed")
	}
	w.clock.Advance(48 * time.Hour)
	time.AfterFunc(3*time.Second, func() { close(goOn) }) // longer than a list waits for an approval to end
	a, err := w.svc.Get(w.ctx, w.wsp, id)
	if err != nil || a.Status == core.ApprovalExpired || a.Status == core.ApprovalApproved {
		t.Errorf("read while it starts: %s, %v", a.Status, err)
	}
	<-claimed
}

// One approval whose end can't be written down hides none from the people who decide. It is listed as what it is, expired, and
// nobody can decide it.
func TestTheListGoesOnWithoutAnExpiry(t *testing.T) {
	t.Parallel()
	for name, trouble := range map[string]func(w *world, id core.ApprovalID){
		"the log takes no entry": func(w *world, _ core.ApprovalID) {
			w.audit.Fail = func(e core.AuditEntry) error {
				if e.Event == approvals.EventExpired {
					return errors.New("no entry")
				}
				return nil
			}
		},
		"somebody has locked it": func(w *world, id core.ApprovalID) { storetest.HoldRows(w.t, w.db, "approvals", string(id)) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			subs := &fakes.Subscriptions{Clock: w.clock}
			w.svc = w.service(approvals.Config{Events: subs})
			sub, err := subs.Create(w.ctx, w.agent, core.SubscriptionRequest{SystemTypes: []string{approvals.SystemExpired}})
			if err != nil {
				t.Fatal(err)
			}
			over := w.hold(w.comment("over")).ID
			w.clock.Advance(48 * time.Hour)
			open := w.hold(w.comment("open")).ID
			trouble(w, over)
			for _, tc := range []struct {
				status []core.ApprovalStatus
				want   []string
			}{
				{nil, []string{string(open) + " pending true", string(over) + " expired false"}},
				{[]core.ApprovalStatus{core.ApprovalPending}, []string{string(open) + " pending true"}},
				{[]core.ApprovalStatus{core.ApprovalExpired}, []string{string(over) + " expired false"}},
			} {
				list, _, err := w.svc.List(w.ctx, w.owner, core.ApprovalFilter{Status: tc.status})
				if err != nil {
					t.Fatalf("%v: %v", tc.status, err)
				}
				var got []string
				for _, a := range list {
					got = append(got, fmt.Sprint(a.Approval.ID, " ", a.Approval.Status, " ", a.CanDecide))
				}
				if !slices.Equal(got, tc.want) {
					t.Errorf("%v: %v, want %v", tc.status, got, tc.want)
				}
			}
			// It opens as what the list calls it. Nobody decides it, and it isn't carried out.
			looks, done := context.WithTimeout(w.ctx, 15*time.Second)
			defer done()
			if v, err := w.svc.View(looks, w.owner, over); err != nil || v.Approval.Status != core.ApprovalExpired || v.CanDecide || v.ByPasskey {
				t.Errorf("opened: %s, can be decided %v %v, %v", v.Approval.Status, v.CanDecide, v.ByPasskey, err)
			}
			if a, err := w.svc.Get(looks, w.wsp, over); err != nil || a.Status != core.ApprovalExpired {
				t.Errorf("read: %s, %v", a.Status, err)
			}
			ctx, cancel := context.WithTimeout(w.ctx, 2*time.Second)
			defer cancel()
			if _, err := w.svc.Claim(ctx, w.wsp, over); err == nil {
				t.Error("it can be carried out")
			}
			if ok, err := w.svc.MayDecide(ctx, w.owner, over); ok || err == nil {
				t.Errorf("it can be decided: %v, %v", ok, err)
			}
			if got := w.row(over).Status; got != string(core.ApprovalPending) {
				t.Errorf("the one that couldn't end is stored as %s", got)
			}
			if page, err := subs.Read(w.ctx, w.agent, sub.ID, "", 10, 0); err != nil || len(page.Events) != 0 {
				t.Errorf("it didn't end, and %d events say so, %v", len(page.Events), err)
			}
		})
	}
}

// due makes n approvals that a sweep ends with event, in the order of their ids.
func (w *world) due(event string, n int) (due []core.ApprovalID) {
	w.t.Helper()
	for i := range n {
		due = append(due, w.hold(w.comment(fmt.Sprint("due ", i))).ID)
	}
	slices.Sort(due)
	if event == approvals.EventExpired {
		w.clock.Advance(48 * time.Hour)
	} else {
		w.svc = w.service(approvals.Config{InUse: func(context.Context, core.WorkspaceID) (core.Begun, bool, error) {
			return core.Begun{Stops: 1}, false, nil
		}})
	}
	return due
}

func (w *world) sweepFor(d time.Duration) error {
	ctx, cancel := context.WithTimeout(w.ctx, d)
	defer cancel()
	_, err := w.svc.Sweep(ctx, w.wsp)
	return err
}

// An approval that somebody else has locked is passed over soon. The others end meanwhile, and it ends in the next round after the
// lock is gone. More of them than a round has time for keep the one behind them for a few rounds at most.
func TestLockedApprovalsDontKeepTheOthers(t *testing.T) {
	t.Parallel()
	for event, status := range map[string]core.ApprovalStatus{approvals.EventExpired: core.ApprovalExpired, approvals.EventCancelled: core.ApprovalCancelled} {
		t.Run(event, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			due := w.due(event, 2)
			release := storetest.HoldRows(t, w.db, "approvals", string(due[0]))
			if err := w.sweepFor(12 * time.Second); err == nil || !strings.Contains(err.Error(), string(due[0])) || strings.Contains(err.Error(), string(due[1])) {
				t.Errorf("%v, want the locked one named", err)
			}
			if a, b := w.row(due[0]).Status, w.row(due[1]).Status; a != string(core.ApprovalPending) || b != string(status) {
				t.Errorf("the locked one is %s, the other one %s", a, b)
			}
			release()
			if err := w.sweepFor(time.Minute); err != nil {
				t.Error(err)
			}
			if got := w.row(due[0]).Status; got != string(status) {
				t.Errorf("after the lock was gone it is %s", got)
			}
		})
		t.Run(event+" many", func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			due := w.due(event, 6)
			var locked []string
			for _, id := range due[:5] {
				locked = append(locked, string(id))
			}
			storetest.HoldRows(t, w.db, "approvals", locked...)
			rounds := 0
			for ; rounds < 10 && w.row(due[5]).Status != string(status); rounds++ {
				if err := w.sweepFor(3 * time.Second); err == nil {
					t.Error("nobody is told of the locked ones")
				}
			}
			if rounds < 2 || rounds == 10 {
				t.Errorf("the one behind them was done after %d rounds", rounds)
			}
		})
	}
}

// Approvals from before a stop that fall due while the round is on are left to the next one: read again and again, a full
// batch of them would keep the round going until its time is over.
func TestRoundEndsWhenWhatAStopLeftFallsDue(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.svc = w.service(approvals.Config{InUse: func(context.Context, core.WorkspaceID) (core.Begun, bool, error) {
		w.clock.Advance(48 * time.Hour)
		return core.Begun{Stops: 1}, false, nil
	}})
	const batch = 100
	w.exec(fmt.Sprintf(`UPDATE workspaces SET pending_approvals_per_principal = %d WHERE workspace_id = '%s'`, batch, w.wsp))
	for i := range batch {
		w.hold(w.comment(fmt.Sprint("waiting ", i)))
	}
	ctx, cancel := context.WithTimeout(w.ctx, 20*time.Second)
	defer cancel()
	if n, err := w.svc.Sweep(ctx, w.wsp); n != 0 || err != nil {
		t.Fatalf("the round in which they fall due: %d ended, %v", n, err)
	}
	if n, err := w.svc.Sweep(w.ctx, w.wsp); n != batch || err != nil {
		t.Fatalf("the next round: %d ended, %v; want %d", n, err, batch)
	}
}

// An approved call that the ceiling leaves out now says what the operator left out; any other refusal keeps its detail to itself.
func TestAnApprovedCallOutsideTheCeiling(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("one"))
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, DenyCode: string(problem.CeilingDenied), Rules: []string{"hard.app_ceiling"}, CeilingOut: "github"}
	}
	_, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.CeilingDenied || ke.Detail != "github" || ke.Layer != kelso.LayerOperator {
		t.Fatalf("%+v", err)
	}
}

// A read op is held without a request hash, also a wire:single one, and its statement counts the grants it was held for.
// A raw request and a write still need the hash.
func TestHoldReadWithoutRequestHash(t *testing.T) {
	w := newWorld(t)
	h := w.holdRequest(w.comment("x"))
	h.RH = nil
	_, err := w.svc.Hold(w.ctx, h)
	wantCode(t, err, problem.InvalidInput)
	h.Descriptor.Op.Kind, h.Descriptor.Tier = "read", core.TierHTTP
	_, err = w.svc.Hold(w.ctx, h)
	wantCode(t, err, problem.InvalidInput)
	h.Descriptor.Tier, h.N = core.TierOp, 2
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := w.svc.UseGrant(w.ctx, w.wsp, a.ID); err != nil {
			t.Fatal(err)
		}
	}
	wantCode(t, w.svc.UseGrant(w.ctx, w.wsp, a.ID), problem.ApprovalClosed)
}
