package approvals_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// The approval lifecycle reaches subscriptions as system events (Config.Events), with ids and codes only.
func TestLifecycleSystemEvents(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	subs := &fakes.Subscriptions{Clock: w.clock}
	w.svc = w.service(approvals.Config{Events: subs})
	owner := w.agent
	sub, err := subs.Create(w.ctx, owner, core.SubscriptionRequest{SystemTypes: []string{approvals.SystemRequested,
		approvals.SystemDecided, approvals.SystemExpired}})
	if err != nil {
		t.Fatal(err)
	}
	a := w.hold(w.comment("secret body text"))
	if _, err := w.deny(w.owner, a.ID, "no"); err != nil {
		t.Fatal(err)
	}
	b := w.hold(w.comment("two"))
	w.clock.Advance(48 * time.Hour)
	if _, err := w.svc.Sweep(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	page, err := subs.Read(w.ctx, owner, sub.ID, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range page.Events {
		var ev struct{ Type, Subject string }
		_ = json.Unmarshal(e, &ev)
		got = append(got, ev.Type+" "+ev.Subject)
		if strings.Contains(string(e), "secret body text") {
			t.Fatal("a system event carries content")
		}
	}
	want := []string{"approval.requested " + string(a.ID), "approval.decided " + string(a.ID),
		"approval.requested " + string(b.ID), "approval.expired " + string(b.ID)}
	if len(got) != len(want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("events %v, want %v", got, want)
		}
	}
}

// The group check uses the session's current taint when a tracker is wired: a session tainted after its calls
// were held can't be approved in a group.
func TestBatchAsksTheTaintTracker(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	taints := &fakes.Taints{}
	w.svc = w.service(approvals.Config{Taints: taints})
	a := w.hold(w.comment("one"))
	b := w.hold(w.comment("two"))
	if list, _, err := w.svc.List(w.ctx, w.owner, core.ApprovalFilter{}); err != nil || list[0].SingleReason != "" || list[0].Approval.Group != list[1].Approval.Group {
		t.Fatalf("before the taint, one group: %+v %v", list, err)
	}
	if err := taints.RaiseTo(w.ctx, w.wsp, w.agent.Session, core.TaintBase); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID, b.ID}); err == nil {
		t.Fatal("a session tainted since the hold got a group")
	}
	if list, _, _ := w.svc.List(w.ctx, w.owner, core.ApprovalFilter{}); list[0].SingleReason != core.SingleTaint || list[1].SingleReason != core.SingleTaint {
		t.Fatal("the list offers a group the statement refuses")
	}
	if _, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID}); err != nil {
		t.Fatalf("one approval: %v", err)
	}
}

// A cancelled approval reaches subscriptions as approval.cancelled (08 State machine: the requester cancels, or the
// gateway withdraws it), naming who cancelled and no reason text, so an app waiting on it learns it ended.
func TestCancelledSystemEvent(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	subs := &fakes.Subscriptions{Clock: w.clock}
	w.svc = w.service(approvals.Config{Events: subs})
	sub, err := subs.Create(w.ctx, w.agent, core.SubscriptionRequest{SystemTypes: []string{approvals.SystemCancelled}})
	if err != nil {
		t.Fatal(err)
	}
	a := w.hold(w.comment("one"))
	if _, err := w.svc.Cancel(w.ctx, w.agent, a.ID, "secret reason"); err != nil {
		t.Fatal(err)
	}
	b := w.hold(w.comment("two"))
	if _, err := w.svc.Withdraw(w.ctx, w.wsp, b.ID, "fam_x", "policy no longer asks"); err != nil {
		t.Fatal(err)
	}
	page, err := subs.Read(w.ctx, w.agent, sub.ID, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range page.Events {
		var ev struct {
			Type, Subject string
			Data          struct{ By string }
		}
		_ = json.Unmarshal(e, &ev)
		got = append(got, ev.Type+" "+ev.Subject+" "+ev.Data.By)
		if strings.Contains(string(e), "reason") {
			t.Fatalf("a cancelled event carries the reason: %s", e)
		}
	}
	want := []string{"approval.cancelled " + string(a.ID) + " " + string(w.agent.ID),
		"approval.cancelled " + string(b.ID) + " system"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events %v, want %v", got, want)
	}
}

// An app's approval events reach that app and its user, never another app of the same user; the user's own
// request reaches no app. When the app cancels, the event and the audit entry name it beside its user.
func TestAppApprovalEventsStayTheApps(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	subs := &fakes.Subscriptions{Clock: w.clock}
	w.svc = w.service(approvals.Config{Events: subs})
	asApp := func(id string) core.Principal {
		p := w.owner
		p.WebSession, p.App, p.ClientID = "", id, id
		p.Scopes = []string{core.ScopeOpsWrite, core.ScopeApprovalsRead, core.ScopeEventsRead}
		p.Family, p.Session = core.FamilyID(ids.New(ids.PrefixFamily)), core.SessionID(ids.New(ids.PrefixSession))
		return p
	}
	board, other := asApp("app_board00000000000000000000"), asApp("app_other00000000000000000000")
	read := map[string]core.Principal{"user": w.owner, "board": board, "other": other}
	subIDs := map[string]core.SubscriptionID{}
	for name, p := range read {
		sub, err := subs.Create(w.ctx, p, core.SubscriptionRequest{SystemTypes: []string{approvals.SystemCancelled}})
		if err != nil {
			t.Fatal(err)
		}
		subIDs[name] = sub.ID
	}

	c := w.comment("from the board")
	c.by, c.session = board, board.Session
	a := w.hold(c)
	if _, err := w.svc.Cancel(w.ctx, board, a.ID, "changed my mind"); err != nil {
		t.Fatal(err)
	}
	c = w.comment("by hand")
	c.by, c.session = w.owner, ""
	b := w.hold(c)
	if _, err := w.svc.Cancel(w.ctx, w.owner, b.ID, "no"); err != nil {
		t.Fatal(err)
	}

	got := map[string][]string{}
	for name, p := range read {
		page, err := subs.Read(w.ctx, p, subIDs[name], "", 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range page.Events {
			var ev struct {
				Subject string
				Data    struct{ By, App string }
			}
			_ = json.Unmarshal(e, &ev)
			got[name] = append(got[name], ev.Subject+" "+ev.Data.By+" "+ev.Data.App)
		}
	}
	fromBoard := string(a.ID) + " " + string(w.owner.ID) + " " + board.App
	byHand := string(b.ID) + " " + string(w.owner.ID) + " "
	if strings.Join(got["user"], ",") != fromBoard+","+byHand || strings.Join(got["board"], ",") != fromBoard ||
		len(got["other"]) != 0 {
		t.Fatalf("events %v", got)
	}
	var app string
	for _, e := range w.audit.Entries() {
		if e.Event == approvals.EventCancelled && e.Fields["approval"] == string(a.ID) {
			app, _ = e.Fields["app"].(string)
		}
	}
	if app != board.App {
		t.Fatalf("audit app %q", app)
	}
}

// The chains that may join one approval are the workspace's joiners_per_approval (default 16): past it, an identical
// call from another leaf gets its own approval.
func TestJoinersIsASetting(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(fmt.Sprintf(`UPDATE workspaces SET joiners_per_approval = 1 WHERE workspace_id = '%s'`, w.wsp))
	leaf := func() core.Principal {
		agt := core.PrincipalID(ids.New(ids.PrefixAgent))
		p := w.agent
		p.ID, p.Family = agt, core.FamilyID(ids.New(ids.PrefixFamily))
		p.Chain = core.Chain{IDs: append(slices.Clone(w.agent.Chain.IDs[:len(w.agent.Chain.IDs)-1]), agt)}
		return p
	}
	a := w.hold(w.comment("same"))
	c := w.comment("same")
	c.by = leaf()
	if j := w.hold(c); j.ID != a.ID {
		t.Fatal("the first other leaf did not join")
	}
	c = w.comment("same")
	c.by = leaf()
	if j := w.hold(c); j.ID == a.ID {
		t.Fatal("a second other leaf joined past joiners_per_approval")
	}
}

// An agent whose identical call joined another leaf's approval (08 rule 4) is recorded on it: it views the
// approval (without the preview) and receives its events, but can't cancel the other leaf's request. Joining twice
// records it once.
func TestJoinerSeesTheApproval(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	subs := &fakes.Subscriptions{Clock: w.clock}
	w.svc = w.service(approvals.Config{Events: subs})
	agt2 := core.PrincipalID(ids.New(ids.PrefixAgent))
	other := w.agent
	other.ID, other.Family = agt2, core.FamilyID(ids.New(ids.PrefixFamily))
	other.Chain = core.Chain{IDs: append(slices.Clone(w.agent.Chain.IDs[:len(w.agent.Chain.IDs)-1]), agt2)}
	sub, err := subs.Create(w.ctx, other, core.SubscriptionRequest{SystemTypes: []string{approvals.SystemCancelled}})
	if err != nil {
		t.Fatal(err)
	}

	a := w.hold(w.comment("same"))
	for range 2 {
		c := w.comment("same")
		c.by = other
		if j := w.hold(c); j.ID != a.ID {
			t.Fatal("the identical call did not join")
		}
	}
	v, err := w.svc.View(w.ctx, other, a.ID)
	if err != nil || v.CanDecide || v.Approval.Preview.After != "" {
		t.Fatalf("the joiner's view: %+v %v", v, err)
	}
	_, err = w.svc.Cancel(w.ctx, other, a.ID, "mine too")
	wantCode(t, err, problem.InsufficientScope)
	if _, err := w.svc.Cancel(w.ctx, w.agent, a.ID, "not needed"); err != nil {
		t.Fatal(err)
	}
	page, err := subs.Read(w.ctx, other, sub.ID, "", 10, 0)
	if err != nil || len(page.Events) != 1 || !strings.Contains(string(page.Events[0]), string(a.ID)) {
		t.Fatalf("the joiner's events: %v %v", page, err)
	}
	var rc struct{ Joiners [][]string }
	if err := json.Unmarshal(w.row(a.ID).Context, &rc); err != nil || len(rc.Joiners) != 1 {
		t.Fatalf("joiners %+v %v", rc, err)
	}
}
