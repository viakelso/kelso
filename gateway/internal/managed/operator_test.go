package managed_test

import (
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/removal"
)

// The operator's suspension stands beside the app's: each lifts only their own, and the operator's works for a stopped app too.
func TestOperatorSuspends(t *testing.T) {
	m := newMaking(t)
	ctx, op := t.Context(), m.ws.Operator()
	w, _ := m.create("a", managed.Choice{})
	_, err := op.Suspend(ctx, w.ID)
	refusal(t, "while it is being created", err, problem.WorkspaceCreating, "it isn't in use yet")
	m.row(w.ID, "state = 'active'")
	if _, _, err := m.ws.Suspend(ctx, m.by, w.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.reg.Stop(ctx, m.by.App); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got, err := op.Suspend(ctx, w.ID); err != nil || got.SuspendedBy != "by_operator" || m.stops(w.ID) != 2 {
			t.Errorf("suspended: %+v, %d stops, %v", got, m.stops(w.ID), err)
		}
	}
	for range 2 {
		if got, err := op.Resume(ctx, w.ID); err != nil || got.State != managed.StateSuspended || got.SuspendedBy != "by_app" {
			t.Errorf("the app's own suspension doesn't stand: %+v %v", got, err)
		}
	}
	if s, r := m.logged(managed.EventSuspended), m.logged(managed.EventResumed); s != 2 || r != 1 {
		t.Errorf("%d and %d entries, want 2 and 1", s, r)
	}
	m.row(w.ID, "state = 'deleting', deleted_by = 'by_app'")
	_, err = op.Suspend(ctx, w.ID)
	refusal(t, "in deletion", err, problem.WorkspaceDeleting, "by_app")
}

// The operator's orders name them and not the app, take nothing from the app's hourly limit, and reach no workspace that no
// app runs.
func TestOperatorDeletes(t *testing.T) {
	m := newMaking(t)
	ctx, op := t.Context(), m.ws.Operator()
	a, _ := m.create("a", managed.Choice{})
	b, _ := m.create("b", managed.Choice{})
	if _, err := m.reg.SetCeiling(ctx, m.by.App, func(c *managed.Ceiling) { c.DestructionsPerHour, c.WithoutGrace = 1, false }); err != nil {
		t.Fatal(err)
	}
	if _, err := op.Delete(ctx, a.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.ws.Delete(ctx, m.by, b.ID, false); err != nil {
		t.Errorf("the operator's deletion took the app's place in its limit: %v", err)
	}
	if want := []removal.Order{{Workspace: a.ID, By: "operator", NoGrace: true}, {Workspace: b.ID, By: string(m.by.App), Kid: "m1"}}; !slices.Equal(m.begun, want) {
		t.Errorf("ordered %+v", m.begun)
	}
	if _, err := op.Restore(ctx, a.ID); err != nil || len(m.restored) != 0 {
		t.Errorf("a restore of one that isn't in deletion: %v %v", err, m.restored)
	}
	m.row(a.ID, "state = 'deleting', deleted_by = 'by_app', restorable_until = now() + interval '1 day'")
	_, err := op.Restore(ctx, a.ID)
	want(t, err, problem.CheckUnavailable) // the stand-in for package removal restores nothing
	if !slices.Equal(m.restored, []core.WorkspaceID{a.ID}) {
		t.Errorf("restored %v", m.restored)
	}

	m.row(a.ID, "state = 'deleted', external_id = NULL, restorable_until = NULL")
	if got, err := op.Delete(ctx, a.ID, false); err != nil || got.State != "deleted" || len(m.begun) != 2 {
		t.Errorf("a deleted one: %+v %v, ordered %+v", got, err, m.begun)
	}
	const none = core.WorkspaceID("wsp_00000000000000000000000000")
	for what, order := range map[string]func() error{
		"get":     func() error { _, err := op.Get(ctx, none); return err },
		"suspend": func() error { _, err := op.Suspend(ctx, none); return err },
		"delete":  func() error { _, err := op.Delete(ctx, none, false); return err },
		"restore": func() error { _, err := op.Restore(ctx, none); return err },
	} {
		refusal(t, what, order(), problem.NotFound, "no app runs a workspace with this id")
	}
}

// Every app's workspaces are listed, or one app's, or those in one state.
func TestOperatorLists(t *testing.T) {
	m := newMaking(t)
	ctx, op := t.Context(), m.ws.Operator()
	_, second := m.keyed(managed.SetManage, "m1")
	var all []core.WorkspaceID
	for i := range 103 { // more than a page
		w, _ := m.create("c-"+string(rune('a'+i/26))+string(rune('a'+i%26)), managed.Choice{})
		all = append(all, w.ID)
	}
	other, _, _, err := m.ws.Create(ctx, core.ManagingCaller{App: second.ID, Kid: "m1"}, "c", managed.Choice{})
	if err != nil {
		t.Fatal(err)
	}
	m.row(other.ID, "state = 'active'")
	for _, c := range []struct {
		app   core.AppID
		state string
		want  []core.WorkspaceID
	}{{"", "", append(slices.Clone(all), other.ID)}, {m.by.App, "", all}, {second.ID, "", []core.WorkspaceID{other.ID}},
		{"", "active", []core.WorkspaceID{other.ID}}, {m.by.App, "active", nil}} {
		list, err := op.List(ctx, c.app, c.state)
		var got []core.WorkspaceID
		for _, w := range list {
			got = append(got, w.ID)
		}
		slices.Sort(got)
		slices.Sort(c.want)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("app %q, state %q: %d, want %d: %v", c.app, c.state, len(got), len(c.want), err)
		}
	}
}

// The operator alone says how many users a workspace may hold. Each change is in the log once, and none is made in a workspace that
// is not in use.
func TestOperatorSetsTheUsersLimit(t *testing.T) {
	m := newMaking(t)
	ctx, op := t.Context(), m.ws.Operator()
	w, _ := m.create("a", managed.Choice{})
	is := func(want int) {
		t.Helper()
		if n, err := op.UsersLimit(ctx, w.ID); err != nil || n != want {
			t.Errorf("the limit is %d, want %d: %v", n, want, err)
		}
	}
	_, err := op.SetUsersLimit(ctx, w.ID, 2)
	refusal(t, "while it is being created", err, problem.WorkspaceCreating, "it isn't in use yet")
	m.row(w.ID, "state = 'active'")
	for _, n := range []int{-1, core.MaxLimitSetting + 1} {
		if _, err := op.SetUsersLimit(ctx, w.ID, n); kelso.CodeOf(err) != problem.InvalidInput {
			t.Errorf("%d: %v", n, err)
		}
	}
	is(0)
	for _, n := range []int{2, 2, core.MaxLimitSetting, 0, 0} {
		if _, err := op.SetUsersLimit(ctx, w.ID, n); err != nil {
			t.Fatal(err)
		}
		is(n)
	}
	if n := m.logged(managed.EventUsersLimit); n != 3 {
		t.Errorf("%d entries, want 3", n)
	}
	m.row(w.ID, "state = 'deleting', deleted_by = 'by_app'")
	_, err = op.SetUsersLimit(ctx, w.ID, 3)
	refusal(t, "in deletion", err, problem.WorkspaceDeleting, "by_app")
	is(0)
}
