package approvals_test

import (
	"fmt"
	"slices"
	"sync"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/grant"
)

// The approver resolver over the workspace's users, quorum of distinct users, the leave procedure's reassignment and
// personal connections.

// member adds an active member with roles and a passkey, and returns its web-session principal and key.
func (w *world) member(name string, roles ...string) (core.Principal, *webauthntest.Key) {
	w.t.Helper()
	fx := team.New(w.t, w.db)
	id := core.UserID(fx.Member(string(w.wsp), fx.Account(name), name, roles...))
	key := webauthntest.New(origin, rpID, webauthntest.ES256)
	w.enrol(id, key)
	return core.Principal{Workspace: w.wsp, ID: core.PrincipalID(id), Kind: "user", Level: core.LevelStandard,
		Roles: roles, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(id)}}, WebSession: ids.New(ids.PrefixWebSession)}, key
}

// teamWorld is a world whose approval service resolves approvers over the workspace (approvals.Resolver).
func teamWorld(t *testing.T) *world {
	w := newWorld(t)
	w.svc = w.service(approvals.Config{Approvers: approvals.NewResolver(w.store)})
	return w
}

// Quorum 2 needs two distinct users: the same user approving twice counts once, and a deny after one approval ends
// the approval.
func TestTeamQuorumDistinctUsers(t *testing.T) {
	w := teamWorld(t)
	bob, bobKey := w.member("bob", "approver")
	c := w.comment("quorum")
	c.spec = core.ApproverSpec{Roles: []string{"approver"}, Min: 2}
	a := w.hold(c)
	if a.Quorum != 2 {
		t.Fatalf("quorum %d", a.Quorum)
	}
	if got, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil || got.Status != core.ApprovalPending {
		t.Fatalf("first approval: %+v %v", got.Status, err)
	}
	v, err := w.svc.View(w.ctx, bob, a.ID)
	if err != nil || v.Approval.PendingReason != core.PendingQuorumIncomplete {
		t.Fatalf("pending reason after one of two: %q %v", v.Approval.PendingReason, err)
	}
	if got, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil || got.Status != core.ApprovalPending {
		t.Fatalf("the same user again: %+v %v", got.Status, err)
	}
	if got, err := w.approve(bob, bobKey, a.ID); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("a second user: %+v %v", got.Status, err)
	}

	c.body = "deny after one"
	d := w.hold(c)
	if _, err := w.approve(w.alice, w.aliceKey, d.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := w.deny(bob, d.ID, "no"); err != nil || got.Status != core.ApprovalDenied {
		t.Fatalf("deny after one approval: %+v %v", got.Status, err)
	}
	w.sealedGone(d.ID)
}

// The inbox shows the quorum's progress: List carries each pending approval's decisions.
func TestTeamListShowsProgress(t *testing.T) {
	w := teamWorld(t)
	bob, _ := w.member("bob", "approver")
	c := w.comment("progress")
	c.spec = core.ApproverSpec{Roles: []string{"approver"}, Min: 2}
	a := w.hold(c)
	if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
		t.Fatal(err)
	}
	list, _, err := w.svc.List(w.ctx, bob, core.ApprovalFilter{})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(v core.ApprovalView) bool { return v.Approval.ID == a.ID })
	if i < 0 {
		t.Fatal("bob's inbox misses the approval")
	}
	if got := list[i]; len(got.Approval.Decisions) != 1 || got.Approval.Decisions[0].By != core.PrincipalID(w.aliceID) ||
		got.Approval.PendingReason != core.PendingQuorumIncomplete {
		t.Fatalf("progress: %+v %q", got.Approval.Decisions, got.Approval.PendingReason)
	}
}

// Under concurrent decisions an approval reaches its quorum once and executes once.
func TestTeamConcurrentDecisionsExecuteOnce(t *testing.T) {
	w := teamWorld(t)
	bob, bobKey := w.member("bob", "approver")
	c := w.comment("race")
	c.spec = core.ApproverSpec{Roles: []string{"approver"}, Min: 2}
	a := w.hold(c)
	ina, _, err := w.sign(w.alice, w.aliceKey, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	inb, _, err := w.sign(bob, bobKey, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, d := range []struct {
		p  core.Principal
		in core.DecisionInput
	}{{w.alice, ina}, {bob, inb}} {
		wg.Add(1)
		go func() { defer wg.Done(); _, errs[i] = w.svc.Decide(w.ctx, d.p, d.in) }()
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("decisions: %v %v", errs[0], errs[1])
	}
	if r := w.row(a.ID); r.Status != string(core.ApprovalApproved) || r.DecisionCnt != 2 {
		t.Fatalf("after both: %s with %d decisions", r.Status, r.DecisionCnt)
	}
	w.policy.Func = func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
		if dc.Approved {
			return core.Decision{Outcome: core.OutcomeAllow}
		}
		return core.Decision{Outcome: core.OutcomeAsk, Approvers: c.spec}
	}
	wins := 0
	var mu sync.Mutex
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d claims won", wins)
	}
}

// The requester can't approve their own request, whatever the rule names.
func TestTeamRequesterCantApproveOwn(t *testing.T) {
	w := teamWorld(t)
	w.member("bob", "approver")
	c := w.comment("own")
	c.by, c.session = w.alice, ""
	c.by.Family = ""
	c.spec = core.ApproverSpec{Roles: []string{"approver"}}
	a := w.hold(c)
	if _, err := w.approve(w.alice, w.aliceKey, a.ID); kelso.CodeOf(err) != problem.InsufficientScope {
		t.Fatalf("own request approved: %v", err)
	}
}

// In the upstream method a decision's evidence names a link; quorum counts distinct users (one link each), so the
// same link twice counts once, and a spent confirmation of another user never decides for the caller.
func TestTeamUpstreamQuorumCountsLinks(t *testing.T) {
	w := newWorld(t)
	f := &fakes.Confirmer{Clock: w.clock, Methods: map[core.WorkspaceID]core.ConfirmMethod{w.wsp: core.ConfirmUpstream}}
	links := map[core.UserID]string{}
	w.svc = w.service(approvals.Config{Approvers: approvals.NewResolver(w.store), Confirmer: f,
		Verifier: verifierFunc(func(p core.Principal, _, _ []byte, _ evidence.DecisionEvidence) ([]core.ConfirmEvidence, error) {
			u := core.UserID(p.Root())
			return []core.ConfirmEvidence{{Kind: evidence.KindUpstream, User: u, Issuer: "https://idp.example.org", Subject: links[u]}}, nil
		})})
	bob, bobKey := w.member("bob", "approver")
	links[w.aliceID], links[core.UserID(bob.ID)] = "alice-sub", "bob-sub"
	c := w.comment("upstream")
	c.spec = core.ApproverSpec{Roles: []string{"approver"}, Min: 2}
	a := w.hold(c)
	confirm := func(p core.Principal, key *webauthntest.Key, as core.UserID) (core.Approval, error) {
		in, sts, err := w.sign(p, key, a.ID)
		if err != nil {
			return core.Approval{}, err
		}
		f.Confirm(core.ConfirmChallengeID(sts.ChallengeID), core.ConfirmEvidence{Kind: evidence.KindUpstream, User: as,
			Issuer: "https://idp.example.org", Subject: links[as]})
		return w.svc.Decide(w.ctx, p, in)
	}
	if got, err := confirm(w.alice, w.aliceKey, w.aliceID); err != nil || got.Status != core.ApprovalPending {
		t.Fatalf("alice: %+v %v", got.Status, err)
	}
	if got, err := confirm(w.alice, w.aliceKey, w.aliceID); err != nil || got.Status != core.ApprovalPending {
		t.Fatalf("alice's link again: %+v %v", got.Status, err)
	}
	if _, err := confirm(bob, bobKey, w.aliceID); err == nil {
		t.Fatal("a confirmation spent by another user decided for bob")
	}
	if got, err := confirm(bob, bobKey, core.UserID(bob.ID)); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("bob: %+v %v", got.Status, err)
	}
}

// The leave procedure reassigns pending approvals: the leaver no longer decides or counts toward the quorum, members
// who meet the rule now are asked, and an approval nobody left can meet is cancelled (no_eligible_approver).
func TestTeamReassignFor(t *testing.T) {
	w := teamWorld(t)
	bob, bobKey := w.member("bob", "approver")
	c := w.comment("reassign")
	c.spec = core.ApproverSpec{Roles: []string{"approver"}, Min: 2}
	a := w.hold(c)
	if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
		t.Fatal(err)
	}
	carol, carolKey := w.member("carol", "approver") // joined after the hold
	w.exec(fmt.Sprintf(`UPDATE users SET status = 'left', left_at = now() WHERE workspace_id = '%s' AND id = '%s'`, w.wsp, w.aliceID))
	if err := w.svc.ReassignFor(w.ctx, w.wsp, w.aliceID); err != nil {
		t.Fatal(err)
	}
	got, err := w.svc.Get(w.ctx, w.wsp, a.ID)
	if err != nil || got.Status != core.ApprovalPending || slices.Contains(got.Approvers.Users, w.aliceID) ||
		!slices.Contains(got.Approvers.Users, core.UserID(carol.ID)) {
		t.Fatalf("reassigned: %s %v %v", got.Status, got.Approvers.Users, err)
	}
	if got, err := w.approve(bob, bobKey, a.ID); err != nil || got.Status != core.ApprovalPending {
		t.Fatalf("the leaver's approval still counted: %+v %v", got.Status, err)
	}
	if got, err := w.approve(carol, carolKey, a.ID); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("carol, asked after the reassignment: %+v %v", got.Status, err)
	}

	d := w.hold(c)
	for _, u := range []core.UserID{core.UserID(bob.ID), core.UserID(carol.ID)} {
		w.exec(fmt.Sprintf(`UPDATE users SET status = 'left', left_at = now() WHERE workspace_id = '%s' AND id = '%s'`, w.wsp, u))
		if err := w.svc.ReassignFor(w.ctx, w.wsp, u); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := w.svc.Get(w.ctx, w.wsp, d.ID); err != nil || got.Status != core.ApprovalCancelled ||
		got.Result != nil && got.Result.Code != "" && got.Result.Code != string(problem.NoEligibleApprover) {
		t.Fatalf("nobody can meet the rule: %+v %v", got.Status, err)
	}
	if r := w.row(d.ID); r.ResultCode == nil || *r.ResultCode != string(problem.NoEligibleApprover) {
		t.Fatalf("cancel code %v", r.ResultCode)
	}
}

// A member listed when the approval was held but demoted since doesn't approve it (their approval would show it
// approved, and the claim would then fail it).
func TestTeamDemotedApproverCantDecide(t *testing.T) {
	w := teamWorld(t)
	bob, bobKey := w.member("bob", "approver")
	c := w.comment("demoted")
	c.spec = core.ApproverSpec{Roles: []string{"approver"}}
	a := w.hold(c)
	w.exec(fmt.Sprintf(`DELETE FROM role_bindings WHERE workspace_id = '%s' AND user_id = '%s'`, w.wsp, bob.ID))
	if _, err := w.approve(bob, bobKey, a.ID); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("a demoted approver decided: %v", err)
	}
	if got, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("alice: %+v %v", got.Status, err)
	}
}

// Property: for random approver specs naming admins by role or by user list, an admin never receives, sees the
// preview of, or decides an approval on B's personal connection, and a spec that needs anyone but B is refused with
// no_eligible_approver.
func TestTeamPersonalConnectionProperty(t *testing.T) {
	w := teamWorld(t)
	admin, adminKey := w.member("ada", "admin")
	bob, bobKey := w.member("bob", "member")
	bobID := core.UserID(bob.ID)
	pcon := core.ConnectionID(ids.New(ids.PrefixConnection))
	w.exec(fmt.Sprintf(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status,
	    origin, scope, owner_user_id)
	  SELECT '%[1]s', '%[2]s', 'bob-github', 'github', 1, broker_group_id, 'active', 'tunnel', 'personal', '%[3]s'
	  FROM connections WHERE workspace_id = '%[1]s' AND id = '%[4]s'`, w.wsp, pcon, bobID, w.con))
	bdev, bagt := core.PrincipalID(ids.New(ids.PrefixDevice)), core.PrincipalID(ids.New(ids.PrefixAgent))
	bobAgent := core.Principal{Workspace: w.wsp, ID: bagt, Kind: "agent", Level: core.LevelStandard, Roles: []string{"member"},
		Scopes: []string{core.ScopeOpsWrite}, Chain: core.Chain{IDs: []core.PrincipalID{bob.ID, bdev, bagt}},
		Family: core.FamilyID(ids.New(ids.PrefixFamily)), Session: core.SessionID(ids.New(ids.PrefixSession))}
	admins := []core.UserID{core.UserID(admin.ID), w.ownerID}
	held, i := 0, 0
	rapid.Check(t, func(rt *rapid.T) {
		i++
		spec := core.ApproverSpec{Min: rapid.IntRange(0, 2).Draw(rt, "min"),
			ConnectionOwner: rapid.Bool().Draw(rt, "connection_owner")}
		spec.Roles = rapid.SliceOfDistinct(rapid.SampledFrom([]string{"admin", "owner", "approver"}),
			func(r string) string { return r }).Draw(rt, "roles")
		spec.Users = rapid.SliceOfDistinct(rapid.SampledFrom(append(slices.Clone(admins), bobID)),
			func(u core.UserID) core.UserID { return u }).Draw(rt, "users")
		c := w.comment(fmt.Sprintf("personal %d", i))
		c.spec, c.by = spec, bobAgent
		req := w.holdRequest(c)
		req.Descriptor.Connection = core.ConnectionRef{ID: pcon, Label: "bob-github", Connector: "github", Scope: "personal", Owner: bobID}
		req.Origin = core.CameBy(pcon, req.Descriptor.Principal.Consumer())
		dh, err := grant.DescriptorHash(string(w.wsp), string(pcon), c.op+"@1", req.Input)
		if err != nil {
			rt.Fatal(err)
		}
		req.DH = [32]byte(dh)
		a, err := w.svc.Hold(w.ctx, req)
		if spec.Min > 1 {
			if kelso.CodeOf(err) != problem.NoEligibleApprover {
				rt.Fatalf("spec %+v needs someone besides B: %v", spec, err)
			}
			return
		}
		if err != nil {
			rt.Fatalf("spec %+v: %v", spec, err)
		}
		held++
		if !slices.Equal(a.Approvers.Users, []core.UserID{bobID}) {
			rt.Fatalf("spec %+v resolved to %v", spec, a.Approvers.Users)
		}
		for _, p := range []core.Principal{admin, w.owner} {
			if _, err := w.svc.View(w.ctx, p, a.ID); kelso.CodeOf(err) != problem.NotFound {
				rt.Fatalf("spec %+v: %s sees it: %v", spec, p.ID, err)
			}
			list, _, err := w.svc.List(w.ctx, p, core.ApprovalFilter{})
			if err != nil || slices.ContainsFunc(list, func(v core.ApprovalView) bool { return v.Approval.ID == a.ID }) {
				rt.Fatalf("spec %+v: %s receives it: %v", spec, p.ID, err)
			}
			if _, err := w.deny(p, a.ID, "x"); kelso.CodeOf(err) != problem.NotFound {
				rt.Fatalf("spec %+v: %s denies it: %v", spec, p.ID, err)
			}
		}
		if _, err := w.approve(admin, adminKey, a.ID); kelso.CodeOf(err) != problem.NotFound {
			rt.Fatalf("spec %+v: the admin approves it: %v", spec, err)
		}
		if v, err := w.svc.View(w.ctx, bob, a.ID); err != nil || !v.CanDecide || v.Approval.Preview.After == "" {
			rt.Fatalf("spec %+v: B's view %+v %v", spec, v.CanDecide, err)
		}
		// B ends it either way, so B's agent stays under the per-principal cap of pending approvals.
		if rapid.Bool().Draw(rt, "approve") {
			if got, err := w.approve(bob, bobKey, a.ID); err != nil || got.Status != core.ApprovalApproved {
				rt.Fatalf("spec %+v: B approves: %+v %v", spec, got.Status, err)
			}
		} else if got, err := w.deny(bob, a.ID, "no"); err != nil || got.Status != core.ApprovalDenied {
			rt.Fatalf("spec %+v: B denies: %+v %v", spec, got.Status, err)
		}
	})
	if held == 0 {
		t.Fatal("no spec was held")
	}
}

// A personal connection's approval, approved by its owner (a member, whom the default spec doesn't name: it names
// owners), runs: the re-decision at claim counts the users the resolver gives now (the connection's owner alone),
// as the decision did, not the users the bare spec names.
func TestTeamPersonalOwnerApprovalRuns(t *testing.T) {
	w := teamWorld(t)
	bob, bobKey := w.member("bob", "member")
	bobID := core.UserID(bob.ID)
	pcon := core.ConnectionID(ids.New(ids.PrefixConnection))
	w.exec(fmt.Sprintf(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status,
	    origin, scope, owner_user_id)
	  SELECT '%[1]s', '%[2]s', 'bob-github', 'github', 1, broker_group_id, 'active', 'tunnel', 'personal', '%[3]s'
	  FROM connections WHERE workspace_id = '%[1]s' AND id = '%[4]s'`, w.wsp, pcon, bobID, w.con))
	bdev, bagt := core.PrincipalID(ids.New(ids.PrefixDevice)), core.PrincipalID(ids.New(ids.PrefixAgent))
	c := w.comment("personal, default spec")
	c.by = core.Principal{Workspace: w.wsp, ID: bagt, Kind: "agent", Level: core.LevelStandard, Roles: []string{"member"},
		Scopes: []string{core.ScopeOpsWrite}, Chain: core.Chain{IDs: []core.PrincipalID{bob.ID, bdev, bagt}},
		Family: core.FamilyID(ids.New(ids.PrefixFamily)), Session: core.SessionID(ids.New(ids.PrefixSession))}
	req := w.holdRequest(c)
	req.Descriptor.Connection = core.ConnectionRef{ID: pcon, Label: "bob-github", Connector: "github", Scope: "personal", Owner: bobID}
	req.Origin = core.CameBy(pcon, req.Descriptor.Principal.Consumer())
	dh, err := grant.DescriptorHash(string(w.wsp), string(pcon), c.op+"@1", req.Input)
	if err != nil {
		t.Fatal(err)
	}
	req.DH = [32]byte(dh)
	a, err := w.svc.Hold(w.ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := w.approve(bob, bobKey, a.ID); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("bob approves: %+v %v", got.Status, err)
	}
	w.policy.Func = func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
		if dc.Approved {
			return core.Decision{Outcome: core.OutcomeAllow}
		}
		return core.Decision{Outcome: core.OutcomeAsk, Approvers: c.spec}
	}
	if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatalf("claim: %v", err)
	}
}
