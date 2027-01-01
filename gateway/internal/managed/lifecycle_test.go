package managed_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/removal"
)

// orders keeps what is ordered of package removal. The real one is behind the routes in cmd/kelso-gateway's tests.
type orders struct {
	begun    []removal.Order
	restored []core.WorkspaceID
	answer   error
}

func (o *orders) Begin(_ context.Context, b removal.Order) error {
	o.begun = append(o.begun, b)
	return o.answer
}

func (o *orders) Restore(_ context.Context, wsp core.WorkspaceID, _, _ string) error {
	o.restored = append(o.restored, wsp)
	return o.answer
}

func (m *making) row(id core.WorkspaceID, set string) {
	m.Helper()
	m.fix.Exec(`UPDATE `+m.fix.Ident("managed_workspaces")+` SET `+set+` WHERE workspace_id = $1`, string(id))
}

func (m *making) stops(id core.WorkspaceID) int {
	m.Helper()
	return m.fix.Count(`SELECT stops FROM `+m.fix.Ident("managed_workspaces")+` WHERE workspace_id = $1`, string(id))
}

func (m *making) logged(event string) int {
	m.Helper()
	return m.fix.Count(`SELECT count(*) FROM `+m.fix.Ident("audit_outbox")+` WHERE entry->>'event' = $1`, event)
}

func refusal(t *testing.T, what string, err error, code problem.Code, detail string) {
	t.Helper()
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != code || ke.Detail != detail {
		t.Errorf("%s: %v, want %s %q", what, err, code, detail)
	}
}

// The app and the operator each lift their own suspension. Each one raises the number by which what began before is refused
// for good, and a repeat raises nothing.
func TestSuspendAndResume(t *testing.T) {
	m := newMaking(t)
	ctx := t.Context()
	w, _ := m.create("a", managed.Choice{})
	for name, order := range map[string]func(context.Context, core.ManagingCaller, core.WorkspaceID) (managed.Workspace, string, error){
		"suspend": m.ws.Suspend, "resume": m.ws.Resume} {
		_, _, err := order(ctx, m.by, w.ID)
		refusal(t, name+" while it is being created", err, problem.WorkspaceCreating, "")
	}
	m.row(w.ID, "state = 'active'")
	is := func(got managed.Workspace, err error, state, by string, stops int) {
		t.Helper()
		if err != nil || got.State != state || got.SuspendedBy != by || m.stops(w.ID) != stops {
			t.Errorf("%s %s, %d stops, %v; want %s %s, %d", got.State, got.SuspendedBy, m.stops(w.ID), err, state, by, stops)
		}
	}
	for range 2 {
		got, _, err := m.ws.Suspend(ctx, m.by, w.ID)
		is(got, err, "suspended", "by_app", 1)
	}
	if n := m.logged(managed.EventSuspended); n != 1 {
		t.Errorf("%d entries for one suspension", n)
	}
	m.row(w.ID, "suspended_by_operator = true")
	_, _, err := m.ws.Resume(ctx, m.by, w.ID)
	refusal(t, "while the operator's stands", err, problem.WorkspaceSuspended, "by_operator")
	m.row(w.ID, "suspended_by_operator = false")
	got, _, err := m.ws.Get(ctx, m.by, w.ID)
	is(got, err, "suspended", "by_app", 1) // the refused request lifted nothing
	for range 2 {
		got, _, err = m.ws.Resume(ctx, m.by, w.ID)
		is(got, err, "active", "", 1)
	}
	got, _, err = m.ws.Suspend(ctx, m.by, w.ID)
	is(got, err, "suspended", "by_app", 2)

	_, foreign := m.keyed(managed.SetManage, "m1")
	_, _, err = m.ws.Resume(ctx, core.ManagingCaller{App: foreign.ID, Kid: "m1"}, w.ID)
	refusal(t, "another app", err, problem.WorkspaceUnknown, "")
	m.row(w.ID, "state = 'deleting', deleted_by = 'by_app'")
	_, _, err = m.ws.Resume(ctx, m.by, w.ID)
	refusal(t, "in deletion", err, problem.WorkspaceDeleting, "by_app")
	if _, err := m.reg.Stop(ctx, m.by.App); err != nil {
		t.Fatal(err)
	}
	_, _, err = m.ws.Suspend(ctx, m.by, w.ID)
	refusal(t, "a stopped app", err, problem.AppStopped, "")
}

// A refused deletion orders nothing and takes no place in the hourly limit. One over the limit orders nothing either, and
// whoever has a place can repeat.
func TestDeletionIsRefused(t *testing.T) {
	m := newMaking(t)
	ctx := t.Context()
	a, _ := m.create("a", managed.Choice{})
	b, _ := m.create("b", managed.Choice{})
	ceiling := func(edit func(*managed.Ceiling)) {
		t.Helper()
		if _, err := m.reg.SetCeiling(ctx, m.by.App, edit); err != nil {
			t.Fatal(err)
		}
	}
	ceiling(func(c *managed.Ceiling) { c.DestructionsPerHour, c.WithoutGrace = 1, false })
	_, _, err := m.ws.Delete(ctx, m.by, b.ID, true)
	refusal(t, "without grace", err, problem.CeilingDenied, "grace")
	_, foreign := m.keyed(managed.SetManage, "m1")
	_, _, err = m.ws.Delete(ctx, core.ManagingCaller{App: foreign.ID, Kid: "m1"}, a.ID, false)
	refusal(t, "another app", err, problem.WorkspaceUnknown, "")
	if len(m.begun) != 0 {
		t.Fatalf("ordered: %+v", m.begun)
	}
	if _, _, err := m.ws.Delete(ctx, m.by, a.ID, false); err != nil {
		t.Fatal(err)
	}
	_, _, err = m.ws.Delete(ctx, m.by, b.ID, false)
	refusal(t, "over the limit", err, problem.AppLimitReached, "destructions")
	m.row(a.ID, "state = 'deleting', deleted_by = 'by_app', restorable_until = now() + interval '7 days'")
	// Its own place has run out, and the other workspace took the only one: a repeat orders nothing, so it needs none.
	m.fix.Exec(`UPDATE ` + m.fix.Ident("managing_app_counts") + ` SET last_at = last_at - interval '2 hours'`)
	if _, _, err := m.ws.Delete(ctx, m.by, b.ID, false); err != nil {
		t.Fatal(err)
	}
	places := func() int {
		return m.fix.Count(`SELECT count(*) FROM ` + m.fix.Ident("managing_app_counts") + ` WHERE last_at > now() - interval '1 hour'`)
	}
	repeat := func(what string, noGrace bool) {
		t.Helper()
		if _, _, err := m.ws.Delete(ctx, m.by, a.ID, noGrace); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	repeat("a repeat", false)
	ceiling(func(c *managed.Ceiling) { c.WithoutGrace = true })
	_, _, err = m.ws.Delete(ctx, m.by, a.ID, true)
	refusal(t, "ending the grace period over the limit", err, problem.AppLimitReached, "destructions")
	ceiling(func(c *managed.Ceiling) { c.DestructionsPerHour = 2 })
	repeat("ending the grace period", true)
	if n := places(); n != 2 {
		t.Errorf("%d places taken, want 2", n)
	}
	want := []removal.Order{{Workspace: a.ID, By: string(m.by.App), Kid: "m1"}, {Workspace: b.ID, By: string(m.by.App), Kid: "m1"},
		{Workspace: a.ID, By: string(m.by.App), Kid: "m1", NoGrace: true}}
	if !slices.Equal(m.begun, want) {
		t.Errorf("ordered %+v", m.begun)
	}
	m.row(a.ID, "deleted_by = 'by_operator'")
	_, _, err = m.ws.Delete(ctx, m.by, a.ID, true)
	refusal(t, "ending the operator's grace period", err, problem.WorkspaceDeleting, "by_operator")
	m.row(a.ID, "restorable_until = NULL")
	repeat("without a grace period", true)
	m.row(a.ID, "state = 'deleted', external_id = NULL")
	repeat("the proof", false)
	m.fix.Exec(`DELETE FROM ` + m.fix.Ident("managing_app_counts") + ` WHERE last_at < now() - interval '1 hour'`)
	ceiling(func(c *managed.Ceiling) { c.DestructionsPerHour = 3 })
	repeat("the proof, with a place left", false)
	if n := places(); n != 2 || len(m.begun) != 3 {
		t.Errorf("what changes nothing was ordered or counted: %d places, %+v", n, m.begun)
	}
	if _, err := m.reg.Stop(ctx, m.by.App); err != nil {
		t.Fatal(err)
	}
	_, _, err = m.ws.Delete(ctx, m.by, a.ID, false)
	refusal(t, "a stopped app", err, problem.AppStopped, "")
}

// A deletion closes both sides of a workspace, so one whose creation broke off gets its other side first.
func TestUnfinishedIsDeleted(t *testing.T) {
	m := newMaking(t)
	m.fail = errors.New("no keys")
	w, _ := m.create("a", managed.Choice{})
	if _, _, err := m.ws.Delete(t.Context(), m.by, w.ID, false); err == nil || len(m.begun) != 0 {
		t.Fatalf("%v, ordered %+v", err, m.begun)
	}
	m.fail = nil
	if _, _, err := m.ws.Delete(t.Context(), m.by, w.ID, false); err != nil || len(m.begun) != 1 {
		t.Fatalf("%v, ordered %+v", err, m.begun)
	}
	if ok, err := m.st.WorkspaceExists(t.Context(), w.ID); err != nil || !ok {
		t.Errorf("the workspace has no other side: %v", err)
	}
}

// Only the app's own deletion is taken back, in its time, and nothing says that it is while it isn't.
func TestRestoreIsRefused(t *testing.T) {
	m := newMaking(t)
	w, _ := m.create("a", managed.Choice{})
	restore := func() error { _, _, err := m.ws.Restore(t.Context(), m.by, w.ID); return err }
	if err := restore(); err != nil {
		t.Errorf("of one that isn't in deletion: %v", err)
	}
	m.row(w.ID, "state = 'deleting', deleted_by = 'by_operator', restorable_until = now() + interval '1 day'")
	refusal(t, "the operator's", restore(), problem.WorkspaceDeleting, "by_operator")
	m.row(w.ID, "deleted_by = 'by_app', restorable_until = now() - interval '1 second'")
	refusal(t, "too late", restore(), problem.WorkspaceDeleting, "by_app")
	if len(m.restored) != 0 {
		t.Errorf("ordered %v", m.restored)
	}
	m.row(w.ID, "restorable_until = now() + interval '1 day'")
	want(t, restore(), problem.CheckUnavailable) // the stand-in for package removal restores nothing
	if len(m.restored) != 1 {
		t.Errorf("ordered %v", m.restored)
	}
}
