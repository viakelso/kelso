package approvals_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
)

// asks returns a policy that asks under spec (with floor) until the approval is counted, and then allows: the
// policy as it is at claim time.
func asks(spec core.ApproverSpec, floor bool) func(core.Descriptor, core.DecisionContext) core.Decision {
	return func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
		if dc.Approved {
			return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"writes"}, Approvers: spec, Floor: floor}
		}
		return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes"}, Approvers: spec, Floor: floor}
	}
}

// 08 rule 3: the approver rule in force at claim time must still be met by the recorded approvals. A narrowed
// spec, a raised quorum, a floor that rules out self-approval, or an approver who lost the role or was disabled
// fails the approval without running it; a rule that still holds, or no longer asks, runs it once. The same holds before each
// request of an approved call that runs (core.Claimed.Again).
func TestNarrowedRuleFailsAtClaim(t *testing.T) {
	t.Parallel()
	approvers := core.ApproverSpec{Roles: []string{"approver"}}
	cases := []struct {
		name     string
		held     core.ApproverSpec
		by       string // "owner" or "alice"
		self     bool   // the owner requests from the web UI and approves it themselves
		now      func(*world) func(core.Descriptor, core.DecisionContext) core.Decision
		tamper   func(*world)
		wantCode problem.Code
	}{
		{name: "same rule", held: approvers, by: "alice",
			now: func(*world) func(core.Descriptor, core.DecisionContext) core.Decision { return asks(approvers, false) }},
		{name: "no longer asks", held: approvers, by: "alice",
			now: func(*world) func(core.Descriptor, core.DecisionContext) core.Decision {
				return func(core.Descriptor, core.DecisionContext) core.Decision {
					return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"reads"}}
				}
			}},
		{name: "narrowed to another user", held: approvers, by: "alice", wantCode: problem.PolicyDenied,
			now: func(w *world) func(core.Descriptor, core.DecisionContext) core.Decision {
				return asks(core.ApproverSpec{Users: []core.UserID{w.ownerID}}, false)
			}},
		{name: "quorum raised", held: approvers, by: "alice", wantCode: problem.PolicyDenied,
			now: func(*world) func(core.Descriptor, core.DecisionContext) core.Decision {
				return asks(core.ApproverSpec{Roles: []string{"approver"}, Min: 2}, false)
			}},
		{name: "approver lost the role", held: approvers, by: "alice", wantCode: problem.PolicyDenied,
			tamper: func(w *world) {
				w.exec(fmt.Sprintf(`DELETE FROM role_bindings WHERE workspace_id = '%s' AND user_id = '%s'`, w.wsp, w.aliceID))
			},
			now: func(*world) func(core.Descriptor, core.DecisionContext) core.Decision { return asks(approvers, false) }},
		{name: "approver disabled", held: approvers, by: "alice", wantCode: problem.PolicyDenied,
			tamper: func(w *world) {
				w.exec(fmt.Sprintf(`UPDATE users SET status = 'disabled' WHERE workspace_id = '%s' AND id = '%s'`, w.wsp, w.aliceID))
			},
			now: func(*world) func(core.Descriptor, core.DecisionContext) core.Decision { return asks(approvers, false) }},
		{name: "self-approval still allowed", self: true, by: "owner",
			held: core.ApproverSpec{AllowSelf: true},
			now: func(*world) func(core.Descriptor, core.DecisionContext) core.Decision {
				return asks(core.ApproverSpec{AllowSelf: true}, false)
			}},
		{name: "floor rules out self-approval", self: true, by: "owner", wantCode: problem.PolicyDenied,
			held: core.ApproverSpec{AllowSelf: true},
			now: func(*world) func(core.Descriptor, core.DecisionContext) core.Decision {
				return asks(core.ApproverSpec{AllowSelf: true}, true)
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			c := w.comment("ship it")
			c.spec = tc.held
			if tc.self {
				c.by = w.owner
				c.by.WebSession = w.liveSession(w.ownerID)
				c.session = ""
			}
			a := w.hold(c)
			p, key := w.alice, w.aliceKey
			if tc.by == "owner" {
				p, key = w.owner, w.ownerKey
			}
			if got, err := w.approve(p, key, a.ID); err != nil || got.Status != core.ApprovalApproved {
				t.Fatalf("approve: %+v %v", got, err)
			}
			// Another one runs when the change comes: before its next request it is judged by the same rule, and only told.
			c.body = "and this"
			running := w.hold(c)
			if _, err := w.approve(p, key, running.ID); err != nil {
				t.Fatal(err)
			}
			w.policy.Func = asks(tc.held, false)
			run, err := w.svc.Claim(w.ctx, w.wsp, running.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := run.Again(w.ctx, sameConnection); err != nil {
				t.Fatalf("judged again with nothing changed: %v", err)
			}
			if tc.tamper != nil {
				tc.tamper(w)
			}
			w.policy.Func = tc.now(w)
			_, err = run.Again(w.ctx, sameConnection)
			wantCode(t, err, tc.wantCode)
			if r := w.row(running.ID); r.Status != string(core.ApprovalExecuting) {
				t.Fatalf("judging a running call again ended its approval: %s", r.Status)
			}
			cl, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
			wantCode(t, err, tc.wantCode)
			if tc.wantCode == "" {
				if cl.Decision.Outcome != core.OutcomeAllow || string(cl.Input) == "" {
					t.Fatalf("claimed %+v", cl)
				}
				return
			}
			if r := w.row(a.ID); r.Status != string(core.ApprovalFailed) || r.ResultCode == nil || *r.ResultCode != string(tc.wantCode) {
				t.Fatalf("row %+v", r)
			}
			w.sealedGone(a.ID)
		})
	}
}

// A policy that can't be read at claim time because the database is busy still ends the approval without running it, and
// the caller is told when to ask again.
func TestBusyPolicyAtClaim(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.comment("ship it")
	c.spec = core.ApproverSpec{Roles: []string{"approver"}}
	a := w.hold(c)
	if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
		t.Fatal(err)
	}
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"policy.unavailable"}, DenyCode: "transient"}
	}
	_, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.Transient || ke.RetryAfter != core.BusyRetryAfter {
		t.Fatalf("claim: %+v", err)
	}
	if r := w.row(a.ID); r.Status != string(core.ApprovalFailed) {
		t.Fatalf("row %+v", r)
	}
	w.sealedGone(a.ID)
}

// 08 rule 3 never skips the requester: a call without a token family is held only for a user in a web session, and
// at claim that user must be active and the session live.
func TestFamilylessRequester(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.policy.Func = asks(core.ApproverSpec{Roles: []string{"approver"}}, false)

	orphan := w.comment("no family")
	orphan.by.Family = ""
	_, err := w.svc.Hold(w.ctx, w.holdRequest(orphan))
	wantCode(t, err, problem.InvalidInput)
	bare := w.comment("no session either")
	bare.by, bare.session = w.owner, ""
	bare.by.WebSession = ""
	_, err = w.svc.Hold(w.ctx, w.holdRequest(bare))
	wantCode(t, err, problem.InvalidInput)

	fromUI := func(body string) core.ApprovalID {
		t.Helper()
		c := w.comment(body)
		c.by, c.session, c.spec = w.owner, "", core.ApproverSpec{Roles: []string{"approver"}}
		c.by.WebSession = w.liveSession(w.ownerID)
		a := w.hold(c)
		if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	ok, revoked, disabled, managed := fromUI("one"), fromUI("two"), fromUI("three"), fromUI("four")
	got, err := w.svc.Claim(w.ctx, w.wsp, ok)
	if err != nil {
		t.Fatalf("claim with a live session: %v", err)
	}
	// The call is still kelso's own, not somebody's unknown.
	if c := got.Descriptor.Principal.Consumer(); c != grant.ConsumerKelso {
		t.Errorf("the approved call is for %q", c)
	}
	// Without a token nothing asks whether the managing app may still act.
	w.exec(fmt.Sprintf(`INSERT INTO workspace_manager (workspace_id, app_id) VALUES ('%s', 'app_board00000000000000000000')`, w.wsp))
	_, err = w.svc.Claim(w.ctx, w.wsp, managed)
	wantCode(t, err, problem.Unauthenticated)
	w.sealedGone(managed)
	w.exec(`DELETE FROM workspace_manager`)
	w.sessions.EndUser(w.wsp, w.ownerID)
	_, err = w.svc.Claim(w.ctx, w.wsp, revoked)
	wantCode(t, err, problem.Unauthenticated)
	w.sealedGone(revoked)
	w.liveSession(w.ownerID) // a new session doesn't revive the old one
	w.exec(fmt.Sprintf(`UPDATE users SET status = 'disabled' WHERE workspace_id = '%s' AND id = '%s'`, w.wsp, w.ownerID))
	_, err = w.svc.Claim(w.ctx, w.wsp, disabled)
	wantCode(t, err, problem.Unauthenticated)
	if r := w.row(disabled); r.Status != string(core.ApprovalFailed) {
		t.Fatalf("status %s", r.Status)
	}
}

// An approved call runs under the policy as the database has it: the message about a change may be lost, and the call has
// no later request that would notice.
func TestApprovedCallAsksForTheLatestPolicy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	spec := core.ApproverSpec{Roles: []string{"approver"}}
	c := w.comment("ship it")
	c.spec = spec
	a := w.hold(c)
	if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
		t.Fatal(err)
	}
	var asked []core.DecisionContext
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		asked = append(asked, dc)
		return asks(spec, false)(d, dc)
	}
	if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || !asked[0].Latest || !asked[1].Latest || !asked[1].Approved {
		t.Fatalf("decided with %+v", asked)
	}
}

// A running approved call goes on when its agent's next session began with a renewal, and stops when the access is revoked. A
// call that hasn't started yet runs in the next session too.
func TestARunningCallOutlivesItsSession(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	hold := func(body string) core.Approval {
		c := w.comment(body)
		c.spec = core.ApproverSpec{Roles: []string{"approver"}}
		w.policy.Func = asks(c.spec, false)
		return w.hold(c)
	}
	running, waiting := hold("first"), hold("second")
	for _, a := range []core.Approval{running, waiting} {
		if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
			t.Fatal(err)
		}
	}
	run, err := w.svc.Claim(w.ctx, w.wsp, running.ID)
	if err != nil {
		t.Fatal(err)
	}
	w.tokens.Session = "ws_next"
	if _, err := run.Again(w.ctx, sameConnection); err != nil {
		t.Errorf("the session went on: %v", err)
	}
	if cl, err := w.svc.Claim(w.ctx, w.wsp, waiting.ID); err != nil || cl.Descriptor.Session.ID != "ws_next" || cl.Descriptor.Principal.Session != "ws_next" {
		t.Errorf("a call that waited runs in %s: %v", cl.Descriptor.Session.ID, err)
	}
	if err := w.tokens.RevokeFamily(w.ctx, w.wsp, w.agent.Family, "test"); err != nil {
		t.Fatal(err)
	}
	_, err = run.Again(w.ctx, sameConnection)
	wantCode(t, err, problem.Unauthenticated)
}

// sameConnection is a connection that nobody changed.
func sameConnection(_ context.Context, d core.Descriptor) (core.ConnectionRef, error) {
	return d.Connection, nil
}

// A running approved call is judged on its connection as it is now for its caller, and stops when they may not use it any more.
func TestAnApprovedCallIsJudgedOnItsConnectionOfNow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.comment("ship it")
	c.spec = core.ApproverSpec{Roles: []string{"approver"}}
	w.policy.Func = asks(c.spec, false)
	a := w.hold(c)
	if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
		t.Fatal(err)
	}
	run, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	var on core.ConnectionRef
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		on = d.Connection
		return asks(c.spec, false)(d, dc)
	}
	if _, err := run.Again(w.ctx, func(_ context.Context, d core.Descriptor) (core.ConnectionRef, error) {
		if d.Principal.ID == "" || d.Connection.ID != a.Connection {
			t.Errorf("asked for %+v", d)
		}
		d.Connection.Scope = "personal"
		return d.Connection, nil
	}); err != nil || on.Scope != "personal" {
		t.Errorf("%v, judged on a %s connection", err, on.Scope)
	}
	_, err = run.Again(w.ctx, func(context.Context, core.Descriptor) (core.ConnectionRef, error) {
		return core.ConnectionRef{}, kelso.New(problem.NotFound, "connection")
	})
	wantCode(t, err, problem.NotFound)
}

// Once the agent's session went on, a waiting call is decided with the taint of now: that it has risen is no reason of its own to
// refuse, and a policy that minds it does. Nothing runs then.
func TestAWaitingCallIsDecidedWithTheTaintOfTheNextSession(t *testing.T) {
	t.Parallel()
	for name, minds := range map[string]bool{"a policy that doesn't mind": false, "a policy that does": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			var asked []core.SessionID
			w.svc = w.service(approvals.Config{Taint: func(_ context.Context, _ core.WorkspaceID, id core.SessionID) (core.Taint, error) {
				asked = append(asked, id)
				return core.TaintHigh, nil
			}})
			c := w.comment("ship it")
			c.spec = core.ApproverSpec{Roles: []string{"approver"}}
			a := w.hold(c)
			w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
				if minds && d.Session.Taint == core.TaintHigh {
					return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"steered"}}
				}
				return asks(c.spec, false)(d, dc)
			}
			if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
				t.Fatal(err)
			}
			w.tokens.Session = "ws_next"
			_, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
			if minds {
				wantCode(t, err, problem.PolicyDenied)
			} else if err != nil {
				t.Fatal(err)
			}
			if len(asked) != 1 || asked[0] != "ws_next" {
				t.Errorf("the taint was read of %v", asked)
			}
		})
	}
}

// kelso's own operations act on what belongs to one session, so they don't go on with it, and the refusal names the thing.
func TestWhatBelongsToTheOldSessionStaysThere(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.comment("x")
	c.op = "kelso.content.release"
	c.spec = core.ApproverSpec{Roles: []string{"approver"}}
	w.policy.Func = asks(c.spec, false)
	h := w.holdRequest(c)
	h.Bind["withheld_id"] = "w_example"
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
		t.Fatal(err)
	}
	w.tokens.Session = "ws_next"
	_, err = w.svc.Claim(w.ctx, w.wsp, a.ID)
	wantCode(t, err, problem.Conflict)
	v, err := w.svc.Get(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != core.ApprovalFailed || v.Result == nil || v.Result.Code != approvals.CodeSession || !strings.Contains(v.Result.Summary, "w_example") ||
		!strings.Contains(v.Result.Summary, "read it again in the present session, then make a new request") {
		t.Fatalf("the approval ended as %+v", v.Result)
	}
}

// line starts the sessions of a line, each going on in the next, and returns their ids.
func (w *world) line(n int) []core.SessionID {
	w.t.Helper()
	out := make([]core.SessionID, n)
	for i := range out {
		out[i] = core.SessionID(ids.New(ids.PrefixSession))
		w.exec("INSERT INTO work_sessions (workspace_id, id, root_principal_id, creator_principal_id, expires_at) VALUES ('" +
			string(w.wsp) + "', '" + string(out[i]) + "', '" + string(w.ownerID) + "', '" + string(w.ownerID) + "', now() + interval '1 day')")
		if i > 0 {
			w.exec("UPDATE work_sessions SET continued_by = '" + string(out[i]) + "' WHERE id = '" + string(out[i-1]) + "'")
		}
	}
	return out
}

// An agent that asks again after its session went on joins the approval that waits, or one task would run twice. Not when the line
// was closed, in a managed workspace, or for what stayed with the old session.
func TestASameCallInTheNextSessionJoins(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(*world, *core.HoldRequest, []core.SessionID)
		op     string
		joins  bool
	}{
		"the next session": {joins: true, change: func(*world, *core.HoldRequest, []core.SessionID) {}},
		"a closed line": {change: func(w *world, _ *core.HoldRequest, line []core.SessionID) {
			w.exec("UPDATE work_sessions SET closed_at = now() WHERE id = '" + string(line[1]) + "'")
		}},
		"a managed workspace": {change: func(_ *world, h *core.HoldRequest, _ []core.SessionID) {
			h.Descriptor.Principal.Ceiling = &core.AppCeiling{}
		}},
		"an earlier session": {change: func(_ *world, h *core.HoldRequest, line []core.SessionID) { h.Descriptor.Session.ID = line[0] }},
		"kelso's own":        {op: "kelso.content.release", change: func(*world, *core.HoldRequest, []core.SessionID) {}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			line := w.line(4)
			c := w.comment("same")
			if tc.op != "" {
				c.op = tc.op
			}
			c.session = line[1]
			first := w.hold(c)
			c.session = line[3]
			h := w.holdRequest(c)
			tc.change(w, &h, line)
			second, err := w.svc.Hold(w.ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			if (second.ID == first.ID) != tc.joins {
				t.Fatalf("joined: %v", second.ID == first.ID)
			}
		})
	}
}
