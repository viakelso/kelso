package admin_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// fakeRule is the two-person rule as the admin uses it: whether it holds, and the changes it held.
type fakeRule struct {
	holding bool
	held    []core.Approval
	why     []string // the last one's reasons
}

func (r *fakeRule) Holds(context.Context, *store.Queries, core.WorkspaceID) (bool, error) {
	return r.holding, nil
}

func (r *fakeRule) HoldFor(_ context.Context, p core.Principal, op string, bind map[string]string, summary string, reasons []string) (core.Approval, error) {
	a := core.Approval{ID: core.ApprovalID(ids.New(ids.PrefixApproval)), Workspace: p.Workspace, Op: op, Bind: bind,
		Summary: summary, Requester: p.Chain, Status: core.ApprovalPending}
	if len(reasons) == 0 {
		return core.Approval{}, errors.New("a held change without its reasons")
	}
	r.held, r.why = append(r.held, a), reasons
	return a, nil
}

// The approval limits are workspace settings (08 rule 4): an admin lowers them at once, and raises them at once
// while the two-person rule holds nothing; while it holds, a raise is held for a second owner or admin, and runs when
// approved only against the settings it was asked for. Raising another limit is never held.
func TestApprovalLimitRaiseIsHeld(t *testing.T) {
	rule := &fakeRule{}
	w := newWorldWith(t, func(c *admin.Config) { c.Rule = rule })
	value := func(setting string) int {
		t.Helper()
		r, err := w.admin.GetWorkspaceSettings(w.as(), gen.GetWorkspaceSettingsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range *gen.WorkspaceSettings(r.(gen.GetWorkspaceSettings200JSONResponse)).Limits {
			if string(l.Setting) == setting {
				return l.Value
			}
		}
		t.Fatalf("no %s", setting)
		return 0
	}
	update := func(b gen.WorkspaceSettingsUpdate) error {
		_, err := w.admin.UpdateWorkspaceSettings(w.as(), gen.UpdateWorkspaceSettingsRequestObject{Body: &b})
		return err
	}
	held := func(err error) core.Approval {
		t.Helper()
		var h *core.HeldError
		if !errors.As(err, &h) {
			t.Fatalf("not held: %v", err)
		}
		return h.Approval
	}
	execute := func(a core.Approval) error {
		op, ok := w.admin.Ops()[a.Op]
		if !ok {
			t.Fatalf("no op %s", a.Op)
		}
		return w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			_, err := op.Execute(core.WithApproved(w.ctx, a.ID), q, a)
			return err
		})
	}
	if v := value(core.SettingPendingApprovals); v != core.DefaultPendingApprovals {
		t.Fatalf("default pending: %d", v)
	}
	if v := value(core.SettingJoinersPerApproval); v != core.DefaultJoinersPerApproval {
		t.Fatalf("default joiners: %d", v)
	}

	// Without a second person to ask, a raise goes ahead.
	if err := update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{PendingApprovalsPerPrincipal: ptr(30)}}); err != nil {
		t.Fatal(err)
	}
	if v := value(core.SettingPendingApprovals); v != 30 || len(rule.held) != 0 {
		t.Fatalf("raised without the rule: %d, held %d", v, len(rule.held))
	}

	rule.holding = true
	n := len(w.events())
	a := held(update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{PendingApprovalsPerPrincipal: ptr(40)}}))
	if a.Op != core.OpSettingsLimits || a.Bind[core.SettingPendingApprovals] != "40" || a.Bind["base"] == "" {
		t.Fatalf("held: %+v", a)
	}
	if v := value(core.SettingPendingApprovals); v != 30 || len(w.events()) != n {
		t.Fatalf("a held raise changed the setting: %d", v)
	}
	if err := execute(a); err != nil {
		t.Fatal(err)
	}
	if v := value(core.SettingPendingApprovals); v != 40 {
		t.Fatalf("approved: %d", v)
	}
	entries := w.audit.Entries()
	last := entries[len(entries)-1]
	if last.Event != "workspace.settings_changed" || last.Fields["setting"] != core.SettingPendingApprovals ||
		last.Fields["from"] != 30 || last.Fields["to"] != 40 || last.Fields["approval"] != string(a.ID) {
		t.Fatalf("audit: %+v", last)
	}

	// The second person is told of every limit that changes, not only of the one for which it waits.
	held(update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{PendingApprovalsPerPrincipal: ptr(77), JoinersPerApproval: ptr(1)}}))
	if want := []string{core.SettingPendingApprovals + " rises from 40 to 77", fmt.Sprintf("%s falls from %d to 1", core.SettingJoinersPerApproval, core.DefaultJoinersPerApproval)}; !slices.Equal(rule.why, want) {
		t.Fatalf("told %q, want %q", rule.why, want)
	}

	// joiners_per_approval is held as well; the default put back by 0 counts as a raise when it is above.
	held(update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{JoinersPerApproval: ptr(32)}}))
	if err := update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{JoinersPerApproval: ptr(4)}}); err != nil {
		t.Fatalf("lowering: %v", err)
	}
	held(update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{JoinersPerApproval: ptr(0)}}))

	// A raise held, then the settings changed: the approved raise no longer runs.
	stale := held(update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{PendingApprovalsPerPrincipal: ptr(50)}}))
	if err := update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{PendingApprovalsPerPrincipal: ptr(10)}}); err != nil {
		t.Fatalf("lowering: %v", err)
	}
	if v := value(core.SettingPendingApprovals); v != 10 {
		t.Fatalf("lowered: %d", v)
	}
	if err := execute(stale); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("a stale raise: %v", err)
	}
	if v := value(core.SettingPendingApprovals); v != 10 {
		t.Fatalf("the stale raise ran: %d", v)
	}

	// The held change carries no other setting: shared_person_accounts goes on its own.
	err := update(gen.WorkspaceSettingsUpdate{SharedPersonAccounts: ptr(true),
		Limits: &gen.WorkspaceLimitsUpdate{PendingApprovalsPerPrincipal: ptr(60)}})
	if kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("mixed: %v", err)
	}
	// Other limits aren't held; a held raise carries the other limits it was asked with.
	if err := update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{WatchesPerPrincipal: ptr(900)}}); err != nil {
		t.Fatalf("watches: %v", err)
	}
	both := held(update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{WatchesPerPrincipal: ptr(1000),
		PendingApprovalsPerPrincipal: ptr(25)}}))
	if both.Bind[core.SettingWatchesPerPrincipal] != "1000" || value(core.SettingWatchesPerPrincipal) != 900 {
		t.Fatalf("both: %+v", both)
	}
	if err := execute(both); err != nil {
		t.Fatal(err)
	}
	if value(core.SettingWatchesPerPrincipal) != 1000 || value(core.SettingPendingApprovals) != 25 {
		t.Fatal("both not applied")
	}
	// A positive integer, nothing more special: any value up to the common bound of the limit settings.
	if err := update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{PendingApprovalsPerPrincipal: ptr(1)}}); err != nil {
		t.Fatal(err)
	}
	if err := update(gen.WorkspaceSettingsUpdate{Limits: &gen.WorkspaceLimitsUpdate{PendingApprovalsPerPrincipal: ptr(-1)}}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("negative: %v", err)
	}
}

// A held raise runs only while its requester is still an owner or admin.
func TestApprovalLimitRaiseNeedsAnAdminAtExecution(t *testing.T) {
	rule := &fakeRule{holding: true}
	w := newWorldWith(t, func(c *admin.Config) { c.Rule = rule })
	_, err := w.admin.UpdateWorkspaceSettings(w.as(), gen.UpdateWorkspaceSettingsRequestObject{Body: &gen.WorkspaceSettingsUpdate{
		Limits: &gen.WorkspaceLimitsUpdate{PendingApprovalsPerPrincipal: ptr(40)}}})
	var h *core.HeldError
	if !errors.As(err, &h) {
		t.Fatalf("not held: %v", err)
	}
	w.q(func(q *store.Queries) error {
		_, err := q.TeamSetUserStatus(w.ctx, "disabled", time.Now(), string(w.wsp), string(w.owner))
		return err
	})
	err = w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		_, err := w.admin.Ops()[core.OpSettingsLimits].Execute(w.ctx, q, h.Approval)
		return err
	})
	if kelso.CodeOf(err) != problem.LevelRequired {
		t.Fatalf("a disabled requester: %v", err)
	}
}

// Whether a change raises an approval limit is decided against the limits it replaces, in the transaction that
// writes it: another admin's lower landing after the request was read can't turn the request into an unheld raise
// (50, lowered to 5 meanwhile, set to 50 again without a second person).
func TestApprovalLimitWideningDecidedWhenWritten(t *testing.T) {
	rule := &fakeRule{}
	var after func() // runs once, after the next transaction of the admin ends
	w := newWorldWith(t, func(c *admin.Config) {
		c.Rule = rule
		inner := c.Tx
		c.Tx = func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
			err := inner(ctx, wsp, fn)
			if f := after; f != nil {
				after = nil
				f()
			}
			return err
		}
	})
	set := func(n int) {
		t.Helper()
		w.q(func(q *store.Queries) error {
			_, err := q.WorkspaceSetLimits(w.ctx, store.WorkspaceSetLimitsParams{WorkspaceID: string(w.wsp),
				PendingApprovalsPerPrincipal: ptr(int32(n))})
			return err
		})
	}
	stored := func() int {
		t.Helper()
		var n int
		w.q(func(q *store.Queries) error {
			s, err := core.ReadLimitSettings(w.ctx, q, w.wsp)
			n = s.PendingApprovals
			return err
		})
		return n
	}
	set(50)
	rule.holding = true
	after = func() { set(5) } // another admin lowers the limit while this request is under way
	_, err := w.admin.UpdateWorkspaceSettings(w.as(), gen.UpdateWorkspaceSettingsRequestObject{Body: &gen.WorkspaceSettingsUpdate{
		Limits: &gen.WorkspaceLimitsUpdate{PendingApprovalsPerPrincipal: ptr(50)}}})
	var h *core.HeldError
	if errors.As(err, &h) {
		if h.Approval.Bind[core.SettingPendingApprovals] != "50" || stored() != 5 {
			t.Fatalf("held %+v, stored %d", h.Approval, stored())
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if n := stored(); n == 50 && len(rule.held) == 0 {
		t.Fatalf("the raise from 5 to 50 was written without a second person")
	}
}
