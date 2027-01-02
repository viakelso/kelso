package browsers

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// A new profile works without choosing sites or a sole worker, and inherits the existing connection policy.
func TestProfileDefaultsAndLifecycle(t *testing.T) {
	w := testWorld(t)
	id, err := w.s().MakeProfile(w.ctx, w.owner, Profile{Label: "shop", Personal: true})
	if err != nil {
		t.Fatal(err)
	}
	con := string(id)
	v, err := w.s().GetProfile(w.ctx, w.owner, con)
	if err != nil || v.Worker != w.host || v.Scope != "personal" || len(v.Hosts) != 1 || v.Hosts[0] != "*" {
		t.Fatalf("%+v, %v", v, err)
	}
	agent := w.agent(w.owner.ID)
	w.refused(func() error { _, e := w.s().Profiles(w.ctx, agent); return e }(), problem.PolicyDenied)
	w.refused(w.s().UpdateProfile(w.ctx, agent, con, ProfileSettings{Paused: new(true)}), problem.PolicyDenied)
	w.refused(w.s().DeleteProfile(w.ctx, agent, con), problem.PolicyDenied)
	if err := w.s().UpdateProfile(w.ctx, w.owner, con, ProfileSettings{Paused: new(true)}); err != nil {
		t.Fatal(err)
	}
	_, err = w.s().Request(w.ctx, agent, request(con))
	w.refused(err, problem.Conflict)
	if err := w.s().UpdateProfile(core.WithStepUp(w.ctx), w.owner, con, ProfileSettings{Paused: new(false), Hosts: new([]string{"shop.example"})}); err != nil {
		t.Fatal(err)
	}
	v, err = w.s().GetProfile(w.ctx, w.owner, con)
	if err != nil || v.Status != "active" || len(v.Hosts) != 1 || v.Hosts[0] != "shop.example" {
		t.Fatalf("%+v, %v", v, err)
	}
	if err := w.s().DeleteProfile(w.ctx, w.owner, con); err != nil {
		t.Fatal(err)
	}
	v, err = w.s().GetProfile(w.ctx, w.owner, con)
	if err != nil || v.Status != "removed" || v.DeletionRequestedAt == nil || v.DeletedAt != nil {
		t.Fatalf("%+v, %v", v, err)
	}
	_, err = w.s().Request(w.ctx, agent, request(con))
	w.refused(err, problem.NotFound)
}

// An inaccessible profile is absent from both listing and management, including after removal.
func TestProfileManagementDoesNotExposeAnotherPersonsProfile(t *testing.T) {
	w := testWorld(t)
	id, err := w.s().MakeProfile(w.ctx, w.owner, Profile{Label: "private", Personal: true})
	if err != nil {
		t.Fatal(err)
	}
	bob := w.owner
	bob.ID = w.member("bob")
	bob.Chain = core.Chain{IDs: []core.PrincipalID{bob.ID}}
	bob.Roles = []string{"member"}
	for _, removed := range []bool{false, true} {
		if removed {
			if err := w.s().DeleteProfile(w.ctx, w.owner, string(id)); err != nil {
				t.Fatal(err)
			}
		}
		list, err := w.s().Profiles(w.ctx, bob)
		if err != nil || len(list) != 0 {
			t.Fatalf("list %+v, %v", list, err)
		}
		_, err = w.s().GetProfile(w.ctx, bob, string(id))
		w.refused(err, problem.NotFound)
		w.refused(w.s().DeleteProfile(w.ctx, bob, string(id)), problem.NotFound)
	}
}

// Auto-selection counts only workers the profile can use; an explicit other person's worker is equally absent.
func TestProfileWorkerSelectionRespectsOwnership(t *testing.T) {
	w := testWorld(t)
	bob := w.member("bob")
	w.exec("UPDATE browser_hosts SET scope='personal',owner_user_id='%s' WHERE id='%s'", bob, w.host)
	_, err := w.s().MakeProfile(w.ctx, w.owner, Profile{Label: "auto", Personal: true})
	w.refused(err, problem.NotFound)
	_, err = w.s().CreateProfile(w.ctx, w.owner, Profile{Label: "named", Personal: true, Host: w.host, Hosts: []string{"*"}})
	w.refused(err, problem.NotFound)
	w.exec("UPDATE browser_hosts SET owner_user_id='%s' WHERE id='%s'", w.owner.ID, w.host)
	_, err = w.s().MakeProfile(w.ctx, w.owner, Profile{Label: "shared"})
	w.refused(err, problem.NotFound)
	_, err = w.s().MakeProfile(w.ctx, w.owner, Profile{Label: "mine", Personal: true})
	if err != nil {
		t.Fatal(err)
	}
}

// Stopping a browser, a stale answer or a failed deletion must never be shown as confirmed data deletion.
func TestProfileDeletionNeedsItsNumberAndExplicitConfirmation(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	f, err := w.s().connected(w.ctx, w.host)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.s().DeleteProfile(w.ctx, w.owner, con); err != nil {
		t.Fatal(err)
	}
	number := uint64(w.wanted(con).Number)
	answer := func(n uint64, deleted bool, failure v1.Failure) {
		t.Helper()
		if err := w.s().reached(w.ctx, f, &v1.Reached{ProfileId: con, Number: n, DataDeleted: deleted, Failure: failure}); err != nil {
			t.Fatal(err)
		}
	}
	answer(number, false, 0)
	answer(number-1, true, 0)
	view, _ := w.s().GetProfile(w.ctx, w.owner, con)
	if view.DeletedAt != nil || view.DeletionFailed {
		t.Fatal("ordinary or stale stop changed deletion state")
	}
	answer(number, false, v1.Failure_FAILURE_DELETE)
	view, _ = w.s().GetProfile(w.ctx, w.owner, con)
	if !view.DeletionFailed || view.DeletedAt != nil {
		t.Fatalf("%+v", view)
	}
	if err := w.s().DeleteProfile(w.ctx, w.owner, con); err != nil {
		t.Fatal(err)
	}
	answer(number, true, 0)
	view, _ = w.s().GetProfile(w.ctx, w.owner, con)
	if view.DeletedAt != nil {
		t.Fatal("an answer before the retry counted")
	}
	number = uint64(w.wanted(con).Number)
	answer(number, true, 0)
	view, _ = w.s().GetProfile(w.ctx, w.owner, con)
	if view.DeletedAt == nil || view.DeletionFailed {
		t.Fatalf("%+v", view)
	}
	list, err := w.s().Profiles(w.ctx, w.owner)
	if err != nil || len(list) != 0 {
		t.Fatalf("confirmed deletion still listed: %+v, %v", list, err)
	}
	saved := *view.DeletedAt
	w.clock.Advance(time.Minute)
	answer(number, true, 0)
	answer(number, false, v1.Failure_FAILURE_DELETE)
	view, _ = w.s().GetProfile(w.ctx, w.owner, con)
	if view.DeletedAt == nil || !view.DeletedAt.Equal(saved) || view.DeletionFailed {
		t.Fatal("a repeated answer changed confirmed deletion")
	}
	if err := w.s().DeleteProfile(w.ctx, w.owner, con); err != nil {
		t.Fatal(err)
	}
	if uint64(w.wanted(con).Number) != number {
		t.Fatal("repeated confirmed deletion changed its number")
	}
}

// A removed profile retains its label and cannot be replaced by a new profile with the old policy's label.
func TestADeletedProfileKeepsItsLabel(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	if err := w.s().DeleteProfile(w.ctx, w.owner, con); err != nil {
		t.Fatal(err)
	}
	_, err := w.s().MakeProfile(w.ctx, w.owner, Profile{Label: "shop", Personal: true})
	w.refused(err, problem.Conflict)
	_, err = w.s().MakeProfile(w.ctx, w.owner, Profile{Label: ids.New(ids.PrefixConnection), Personal: true})
	w.refused(err, problem.InvalidInput)
}

// A name is not just a subset of "*": an operator may allow private addresses only when explicitly named.
func TestProfileSitesNarrowingMatchesWorkerRules(t *testing.T) {
	for _, tc := range []struct {
		old, next []string
		narrow    bool
	}{
		{[]string{"*"}, []string{"shop.example"}, false},
		{[]string{"*"}, []string{"192.0.2.1"}, false},
		{[]string{"*", "shop.example"}, []string{"shop.example:443"}, true},
		{[]string{"*.example.com"}, []string{"one.example.com:443"}, true},
		{[]string{"*.example.com"}, []string{"example.com"}, false},
		{[]string{"*.example.com:443"}, []string{"one.example.com"}, false},
		{[]string{"one.example.com:443", "one.example.com:80"}, []string{"one.example.com"}, true},
		{[]string{"shop.example"}, []string{"*"}, false},
		{[]string{"[2001:db8::1]:443"}, []string{"2001:db8::1"}, false},
	} {
		if got := sitesNarrower(tc.old, tc.next); got != tc.narrow {
			t.Errorf("%v to %v: narrower %v, want %v", tc.old, tc.next, got, tc.narrow)
		}
	}
	for _, sites := range [][]string{{"example.com:65536"}, {"example.com:0"}, {"*.192.0.2.1"}, {"https://example.com"}} {
		if validHosts(sites) {
			t.Errorf("accepted %v", sites)
		}
	}
	for _, sites := range [][]string{{"*"}, {"example.com:65535"}, {"2001:db8::1"}, {"[2001:db8::1]:8443"}} {
		if !validHosts(sites) {
			t.Errorf("refused %v", sites)
		}
	}
}

// A rename reserves the old label to the same profile and can take it back without changing its policy identity.
func TestProfileRenameKeepsItsIdentityAndFormerLabel(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	for _, label := range []string{"store", "shop"} {
		if err := w.s().UpdateProfile(w.ctx, w.owner, con, ProfileSettings{Label: &label}); err != nil {
			t.Fatal(err)
		}
		v, err := w.s().GetProfile(w.ctx, w.owner, label)
		if err != nil || v.ID != con {
			t.Fatalf("%+v, %v", v, err)
		}
	}
	_, err := w.s().MakeProfile(w.ctx, w.owner, Profile{Label: "store", Personal: true})
	w.refused(err, problem.Conflict)
}

// A profile change neither alters the current browser's immutable settings nor widens a new session without a touch.
func TestProfileSitesApplyToTheNextSession(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	w.rules(allowed, "shop")
	opened, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request(con))
	if err != nil {
		t.Fatal(err)
	}
	before := w.wanted(con)
	next := []string{"other.example"}
	w.refused(w.s().UpdateProfile(w.ctx, w.owner, con, ProfileSettings{Hosts: &next}), problem.StepUpRequired)
	if err := w.s().UpdateProfile(core.WithStepUp(w.ctx), w.owner, con, ProfileSettings{Hosts: &next}); err != nil {
		t.Fatal(err)
	}
	if w.wanted(con).Number != before.Number || w.row(opened.Session).State == stateEnded {
		t.Fatal("sites change ended the current session")
	}
	if err := w.s().change(w.ctx, con, func(p *profile) error { return p.want("viewer") }); err != nil {
		t.Fatal(err)
	}
	run, err := runningOf(w.wanted(con))
	if err != nil || len(run.Hosts) != 1 || run.Hosts[0] != "shop.example" {
		t.Fatalf("current browser changed sites: %v, %v", run, err)
	}
	if err := w.s().change(w.ctx, con, func(p *profile) error { return p.finish("closed") }); err != nil {
		t.Fatal(err)
	}
	if _, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request(con)); err != nil {
		t.Fatal(err)
	}
	run, err = runningOf(w.wanted(con))
	if err != nil || len(run.Hosts) != 1 || run.Hosts[0] != "other.example" {
		t.Fatalf("next browser missed sites: %v, %v", run, err)
	}
}

// Pausing or removing a profile withdraws approvals and ends queued requests before any of them may start.
func TestProfilePauseAndDeleteSettlePendingApproval(t *testing.T) {
	for _, remove := range []bool{false, true} {
		t.Run(strconv.FormatBool(remove), func(t *testing.T) {
			w := testWorld(t)
			con := w.profile("shop")
			opened, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request(con))
			if err != nil || opened.Approval == nil {
				t.Fatalf("%+v, %v", opened, err)
			}
			if remove {
				err = w.s().DeleteProfile(w.ctx, w.owner, con)
			} else {
				err = w.s().UpdateProfile(w.ctx, w.owner, con, ProfileSettings{Paused: new(true)})
			}
			if err != nil {
				t.Fatal(err)
			}
			reason := "profile_off" // as for a session that finds the profile paused
			if remove {
				reason = "profile_removed"
			}
			w.isOver(opened.Session, stateEnded, reason)
			approval, err := w.apr.Get(w.ctx, w.wsp, opened.Approval.ID)
			if err != nil || approval.Status != core.ApprovalCancelled {
				t.Fatalf("approval %v, %v", approval.Status, err)
			}
		})
	}
}

// A principal read before a membership change cannot create or change a profile afterwards.
func TestProfileManagementRechecksMembership(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	w.exec("UPDATE users SET status='disabled' WHERE id='%s'", w.owner.ID)
	_, err := w.s().MakeProfile(w.ctx, w.owner, Profile{Label: "new", Host: w.host, Personal: true})
	w.refused(err, problem.PolicyDenied)
	w.refused(w.s().UpdateProfile(w.ctx, w.owner, con, ProfileSettings{Paused: new(true)}), problem.PolicyDenied)
	w.refused(w.s().DeleteProfile(w.ctx, w.owner, con), problem.PolicyDenied)
}

// Revocation while the ordinary connection policy is written cannot activate a new shared profile afterwards.
func TestProfileCreationRechecksBeforeActivation(t *testing.T) {
	w := testWorld(t)
	w.cfg.Policies = policies{w.cfg.Policies, func(core.ConnectionID) { w.exec("UPDATE users SET status='disabled' WHERE id='%s'", w.owner.ID) }}
	w.restart()
	_, err := w.s().MakeProfile(w.ctx, w.owner, Profile{Label: "new", Host: w.host})
	w.refused(err, problem.PolicyDenied)
	var rows []store.Connection
	w.tx(func(q *store.Queries) (err error) {
		rows, err = q.ConnectionGet(w.ctx, string(w.wsp), "new")
		return err
	})
	if len(rows) != 0 {
		t.Fatal("a refused creation kept an active or pending label")
	}
}

// Removing patterns cannot require wider access, even when the remaining patterns overlap or name private hosts.
func TestProfileRemovingSitesNeverWidens(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		old := rapid.SliceOfN(rapid.SampledFrom([]string{"*", "*.example.com", "shop.example.com", "shop.example.com:443", "shop.example.com:80", "192.0.2.1", "2001:db8::1", "[2001:db8::1]:8443"}), 1, 100).Draw(t, "old")
		next := slices.Clone(old)
		next = slices.DeleteFunc(next, func(string) bool { return rapid.Bool().Draw(t, "remove") })
		if !sitesNarrower(old, next) {
			t.Fatalf("removing sites widened %v to %v", old, next)
		}
	})
}

// Parsed hosts keep their meaning when serialized with an explicit port, including IPv6 and subdomain patterns.
func FuzzProfileSite(f *testing.F) {
	for _, site := range []string{"*", "example.com", "*.example.com:443", "2001:db8::1", "[2001:db8::1]:8443", "example.com:65536", "https://example.com"} {
		f.Add(site)
	}
	f.Fuzz(func(t *testing.T, site string) {
		host, ports, err := profileSite(site)
		if err != nil {
			return
		}
		if host == "*" {
			if site != "*" {
				t.Fatal("parsed a non-wildcard as all sites")
			}
			return
		}
		if host == "" || len(ports) == 0 {
			t.Fatal("empty parsed site")
		}
		for _, port := range ports {
			if port == 0 {
				t.Fatal("zero port")
			}
			roundHost, roundPorts, err := profileSite(net.JoinHostPort(host, strconv.Itoa(int(port))))
			if err != nil || roundHost != host || !slices.Equal(roundPorts, []uint16{port}) {
				t.Fatalf("site %q did not round trip: %q, %v, %v", site, roundHost, roundPorts, err)
			}
		}
	})
}

// Putting an unavailable worker's removed profile away preserves the unconfirmed destruction record and ownership boundary.
func TestProfilePutAwayPreservesDeletionEvidence(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	w.refused(w.s().UpdateProfile(w.ctx, w.owner, con, ProfileSettings{Dismiss: new(true)}), problem.Conflict)
	if err := w.s().DeleteProfile(w.ctx, w.owner, con); err != nil {
		t.Fatal(err)
	}
	list, err := w.s().Profiles(w.ctx, w.owner)
	if err != nil || len(list) != 1 {
		t.Fatalf("unconfirmed deletion not listed: %+v, %v", list, err)
	}
	bob := w.owner
	bob.ID = w.member("bob")
	bob.Chain = core.Chain{IDs: []core.PrincipalID{bob.ID}}
	bob.Roles = []string{"member"}
	w.refused(w.s().UpdateProfile(w.ctx, bob, con, ProfileSettings{Dismiss: new(true)}), problem.NotFound)
	for range 2 {
		if err := w.s().UpdateProfile(w.ctx, w.owner, con, ProfileSettings{Dismiss: new(true)}); err != nil {
			t.Fatal(err)
		}
	}
	list, err = w.s().Profiles(w.ctx, w.owner)
	if err != nil || len(list) != 0 {
		t.Fatalf("put-away deletion still listed: %+v, %v", list, err)
	}
	view, err := w.s().GetProfile(w.ctx, w.owner, con)
	if err != nil || view.DismissedAt == nil || view.DeletedAt != nil || view.DeletionRequestedAt == nil || view.Status != "removed" {
		t.Fatalf("lost deletion evidence: %+v, %v", view, err)
	}
	f, err := w.s().connected(w.ctx, w.host)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.s().reached(w.ctx, f, &v1.Reached{ProfileId: con, Number: uint64(w.wanted(con).Number), DataDeleted: true}); err != nil {
		t.Fatal(err)
	}
	view, err = w.s().GetProfile(w.ctx, w.owner, con)
	if err != nil || view.DismissedAt == nil || view.DeletedAt == nil {
		t.Fatalf("lost late confirmation: %+v, %v", view, err)
	}
}

// Own-worker metadata avoids an operator warning for oneself and identifies the recorded approver of somebody else's shared worker.
func TestProfileOperatorNamesOnlySomebodyElsesSharedWorker(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	w.exec("UPDATE browser_hosts SET scope='shared',approved_by='%s' WHERE id='%s'", w.owner.ID, w.host)
	view, err := w.s().GetProfile(w.ctx, w.owner, con)
	if err != nil || view.Operator != nil {
		t.Fatalf("own operator: %+v, %v", view, err)
	}
	bob := w.member("bob")
	w.exec("UPDATE browser_hosts SET approved_by='%s' WHERE id='%s'", bob, w.host)
	view, err = w.s().GetProfile(w.ctx, w.owner, con)
	if err != nil || view.Operator == nil {
		t.Fatalf("shared operator missing: %+v, %v", view, err)
	}
	workers, err := w.s().ProfileWorkers(w.ctx, w.owner)
	if err != nil || len(workers) != 1 || workers[0].Operator == nil || *workers[0].Operator != *view.Operator {
		t.Fatalf("worker selection operator: %+v, %v", workers, err)
	}
}

type profileWithdrawalFailure struct {
	*approvals.Service
	fail bool
}

func (a *profileWithdrawalFailure) Withdraw(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, by, reason string) (core.Approval, error) {
	if a.fail {
		a.fail = false
		return core.Approval{}, errors.New("temporary withdrawal failure")
	}
	return a.Service.Withdraw(ctx, wsp, id, by, reason)
}

// A retry after the profile committed but approval withdrawal failed still clears the pending approval, even after worker confirmation.
func TestProfileRetrySettlesAnEarlierApprovalWithdrawal(t *testing.T) {
	for _, action := range []string{"pause", "delete", "confirmed"} {
		t.Run(action, func(t *testing.T) {
			w := testWorld(t)
			con := w.profile("shop")
			opened, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request(con))
			if err != nil || opened.Approval == nil {
				t.Fatalf("%+v, %v", opened, err)
			}
			w.s().cfg.Approvals = &profileWithdrawalFailure{Service: w.apr, fail: true}
			change := func() error {
				if action == "pause" {
					return w.s().UpdateProfile(w.ctx, w.owner, con, ProfileSettings{Paused: new(true)})
				}
				return w.s().DeleteProfile(w.ctx, w.owner, con)
			}
			if err := change(); err == nil {
				t.Fatal("missed withdrawal failure")
			}
			if action == "confirmed" {
				f, err := w.s().connected(w.ctx, w.host)
				if err != nil {
					t.Fatal(err)
				}
				if err := w.s().reached(w.ctx, f, &v1.Reached{ProfileId: con, Number: uint64(w.wanted(con).Number), DataDeleted: true}); err != nil {
					t.Fatal(err)
				}
			}
			if err := change(); err != nil {
				t.Fatal(err)
			}
			a, err := w.apr.Get(w.ctx, w.wsp, opened.Approval.ID)
			if err != nil || a.Status != core.ApprovalCancelled {
				t.Fatalf("approval stayed pending after retry: %v, %v", a.Status, err)
			}
		})
	}
}

// Removal of a personal profile never makes its name or sites visible to another still-current admin.
func TestProfileDeletionKeepsPersonalSettingsHiddenFromAdmins(t *testing.T) {
	w := testWorld(t)
	id, err := w.s().MakeProfile(w.ctx, w.owner, Profile{Label: "private-health", Personal: true})
	if err != nil {
		t.Fatal(err)
	}
	con := string(id)
	bob := w.owner
	bob.ID = w.member("bob")
	bob.Chain = core.Chain{IDs: []core.PrincipalID{bob.ID}}
	bob.Roles = []string{store.RoleAdmin}
	w.exec("INSERT INTO role_bindings (workspace_id,id,user_id,role_id,scope) SELECT workspace_id,'%s','%s',id,'workspace' FROM roles WHERE workspace_id='%s' AND name='admin'", ids.New(ids.PrefixRoleBinding), bob.ID, w.wsp)
	for _, removed := range []bool{false, true} {
		if removed {
			if err := w.s().DeleteProfile(w.ctx, w.owner, con); err != nil {
				t.Fatal(err)
			}
		}
		for _, ref := range []string{con, "private-health"} {
			_, err := w.s().GetProfile(w.ctx, bob, ref)
			w.refused(err, problem.NotFound)
			_, err = w.s().Uncertain(w.ctx, bob, ref)
			w.refused(err, problem.NotFound)
		}
		list, err := w.s().Profiles(w.ctx, bob)
		if err != nil || len(list) != 0 {
			t.Fatalf("personal settings became visible: %+v, %v", list, err)
		}
	}
}

// A release authenticated before withdrawal or demotion cannot free a shared profile afterwards.
func TestProfileReleaseRechecksCurrentMembership(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		t.Run(strconv.FormatBool(withdraw), func(t *testing.T) {
			w, f, con := provided(t)
			f.longest = 0
			f.start = func(Run) (bool, error) { return false, errLost }
			w.open(w.agent(w.owner.ID))
			shown := w.shown("shop")
			if withdraw {
				w.exec("UPDATE users SET status='disabled' WHERE id='%s'", w.owner.ID)
			} else {
				w.exec("DELETE FROM role_bindings WHERE user_id='%s'", w.owner.ID)
			}
			w.refused(w.s().Free(w.ctx, w.owner, con, shown), problem.PolicyDenied)
			w.has(con, "unclear held")
		})
	}
}

// A profile put away or confirmed individually still leaves the worker's memory and journal for workspace-wide deletion.
func TestProfileTombstonesStillNeedWorkspaceDeletion(t *testing.T) {
	w := testWorld(t)
	gone, away := w.profile("gone"), w.profile("put-away")
	f, err := w.s().connected(w.ctx, w.host)
	if err != nil {
		t.Fatal(err)
	}
	for _, con := range []string{gone, away} {
		if err := w.s().DeleteProfile(w.ctx, w.owner, con); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.s().reached(w.ctx, f, &v1.Reached{ProfileId: gone, Number: uint64(w.wanted(gone).Number), DataDeleted: true}); err != nil {
		t.Fatal(err)
	}
	if err := w.s().UpdateProfile(w.ctx, w.owner, away, ProfileSettings{Dismiss: new(true)}); err != nil {
		t.Fatal(err)
	}
	remaining := func() []store.BrowserHostsLeftRow {
		var hosts []store.BrowserHostsLeftRow
		w.tx(func(q *store.Queries) (err error) { hosts, err = q.BrowserHostsLeft(w.ctx, string(w.wsp)); return err })
		return hosts
	}
	hosts := remaining()
	if len(hosts) != 1 || !strings.Contains(hosts[0].Profiles, "gone") || !strings.Contains(hosts[0].Profiles, "put-away") {
		t.Fatalf("workspace lost profile tombstones: %+v", hosts)
	}
	w.close(3)
	if err := w.s().deleted(w.ctx, w.host, 3); err != nil {
		t.Fatal(err)
	}
	if hosts := remaining(); len(hosts) != 0 {
		t.Fatalf("worker-wide deletion not recorded: %+v", hosts)
	}
}

// A release waits for an in-progress membership change and reads its committed result before touching the profile.
func TestProfileReleaseWaitsForMembershipChangeCommit(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		t.Run(strconv.FormatBool(withdraw), func(t *testing.T) {
			w, f, con := provided(t)
			f.longest = 0
			f.start = func(Run) (bool, error) { return false, errLost }
			w.open(w.agent(w.owner.ID))
			shown := w.shown("shop")
			held, commit := make(chan struct{}), make(chan struct{})
			var once sync.Once
			finish := func() { once.Do(func() { close(commit) }) }
			t.Cleanup(finish)
			changed := make(chan error, 1)
			go func() {
				changed <- w.s().tx(w.ctx, func(q *store.Queries) error {
					if _, err := q.TeamLockUser(w.ctx, string(w.wsp), string(w.owner.ID)); err != nil {
						return err
					}
					var err error
					if withdraw {
						_, err = q.TeamSetUserStatus(w.ctx, "disabled", w.clock.Now(), string(w.wsp), string(w.owner.ID))
					} else {
						_, err = q.DeleteUserRoleBindings(w.ctx, string(w.wsp), string(w.owner.ID))
					}
					if err != nil {
						return err
					}
					close(held)
					<-commit
					return nil
				})
			}()
			select {
			case <-held:
			case err := <-changed:
				t.Fatalf("membership change did not reach its barrier: %v", err)
			}
			released := make(chan error, 1)
			go func() { released <- w.s().Free(w.ctx, w.owner, con, shown) }()
			w.waits()
			finish()
			if err := <-changed; err != nil {
				t.Fatal(err)
			}
			w.refused(<-released, problem.PolicyDenied)
			w.has(con, "unclear held")
		})
	}
}

// Exceptional review of a departed person's provider run survives the private-metadata boundary and still permits its release.
func TestProfileOrphanedProviderHasOnlyAnExceptionalRunReview(t *testing.T) {
	w, f, _ := provided(t)
	bob := w.owner
	bob.ID = w.member("bob")
	bob.Roles = []string{store.RoleMember}
	bob.Chain = core.Chain{IDs: []core.PrincipalID{bob.ID}}
	w.connect("his-provider", string(bob.ID))
	id, err := w.s().CreateProfile(w.ctx, bob, Profile{Label: "private-shop", Personal: true, Provider: "his-provider", External: "personal"})
	if err != nil {
		t.Fatal(err)
	}
	con := string(id)
	w.rules(allowed, "private-shop")
	// Bob must accept the workspace owner's later widening of his personal connection.
	if _, err := w.policy.FollowWorkspace(w.ctx, bob, id, func(ctx context.Context) (context.Context, error) {
		lines, err := w.policy.FollowStepUpDetails(ctx, bob, id)
		if err != nil {
			return ctx, err
		}
		shown, _ := core.WithStepUpShown(ctx)
		core.VerifiedStepUpShown(shown, lines)
		return core.WithStepUp(shown), nil
	}); err != nil {
		t.Fatal(err)
	}
	f.longest = 0
	f.start = func(Run) (bool, error) { return false, errLost }
	o, err := w.s().Request(w.ctx, w.agent(bob.ID), request(con))
	if err != nil || o.Approval != nil {
		t.Fatalf("%+v, %v", o, err)
	}
	w.s().starts.Wait()
	for range 5 {
		w.round(longestPause)
	}
	w.exec("UPDATE users SET status='left' WHERE id='%s'", bob.ID)
	_, err = w.s().GetProfile(w.ctx, w.owner, con)
	w.refused(err, problem.NotFound)
	review, err := w.s().Uncertain(w.ctx, w.owner, con)
	if err != nil || len(review) != 1 || review[0].Run == "" || review[0].Reason == "" {
		t.Fatalf("exceptional review: %+v, %v", review, err)
	}
	if err := w.s().Free(w.ctx, w.owner, con, review[0].Run); err != nil {
		t.Fatal(err)
	}
}
