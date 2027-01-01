package managed_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/team"
)

func newPeople(t *testing.T) (*making, managed.Workspace) {
	t.Helper()
	m := newMaking(t)
	svc, err := team.New(team.Config{Store: m.st, Audit: &fakes.AuditLog{}})
	if err != nil {
		t.Fatal(err)
	}
	m.ws.UsePeople(svc)
	m.ws.UseConnections(&accounts{})
	w, _ := m.create("a", managed.Choice{})
	return m, w
}

// userUnknown is the refusal that ends an access at the app, so it has to say which history it was read from.
func userUnknown(t *testing.T, what string, err error) {
	t.Helper()
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.UserUnknown || ke.History == "" {
		t.Errorf("%s: %v, want user_unknown with the history", what, err)
	}
}

// One name is one user, also when two requests add them at once. Once removed they never come back: the same name makes another
// user, and a repeated removal changes nobody who is there.
func TestUserOfAnApp(t *testing.T) {
	m, w := newPeople(t)
	ctx := t.Context()
	var wg sync.WaitGroup
	ids, made := make([]core.UserID, 8), make([]bool, 8)
	for i := range ids {
		wg.Go(func() {
			u, created, err := m.ws.AddUser(ctx, m.by, w.ID, "u-1")
			if err != nil {
				t.Error(err)
			}
			ids[i], made[i] = u.ID, created
		})
	}
	wg.Wait()
	n := 0
	for i, id := range ids {
		if id != ids[0] {
			t.Errorf("%s and %s", id, ids[0])
		}
		if made[i] {
			n++
		}
	}
	if n != 1 {
		t.Errorf("made %d times", n)
	}
	if n := m.fix.Count(`SELECT count(*) FROM role_bindings b JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
		WHERE b.workspace_id = $1 AND b.user_id = $2 AND r.name = 'member'`, string(w.ID), string(ids[0])); n != 1 {
		t.Errorf("%d member roles", n)
	}
	other, _, err := m.ws.AddUser(ctx, m.by, w.ID, "u-2")
	if err != nil || other.ID == ids[0] {
		t.Fatalf("%+v %v", other, err)
	}

	gone, err := m.ws.RemoveUser(ctx, m.by, w.ID, "u-1")
	if err != nil || gone.ID != ids[0] || gone.Removed == nil {
		t.Fatalf("removed: %+v %v", gone, err)
	}
	_, err = m.ws.User(ctx, m.by, w.ID, "u-1")
	userUnknown(t, "a removed one", err)
	if again, err := m.ws.RemoveUser(ctx, m.by, w.ID, "u-1"); err != nil || again.ID != gone.ID || !again.Removed.Equal(*gone.Removed) {
		t.Errorf("a repeat: %+v %v", again, err)
	}
	next, created, err := m.ws.AddUser(ctx, m.by, w.ID, "u-1")
	if err != nil || !created || next.ID == gone.ID || next.Removed != nil {
		t.Errorf("the same name again: %+v %v %v", next, created, err)
	}
	if got, err := m.ws.User(ctx, m.by, w.ID, "u-1"); err != nil || got.ID != next.ID {
		t.Errorf("read: %+v %v", got, err)
	}
	if got, err := m.ws.User(ctx, m.by, w.ID, "u-2"); err != nil || got.ID != other.ID {
		t.Errorf("the other one: %+v %v", got, err)
	}
}

// Every refusal leaves the users as they are, and none of them tells of another app's workspace.
func TestUserIsRefused(t *testing.T) {
	m, w := newPeople(t)
	ctx := t.Context()
	add := func(name string) error { _, _, err := m.ws.AddUser(ctx, m.by, w.ID, name); return err }
	remove := func(name string) error { _, err := m.ws.RemoveUser(ctx, m.by, w.ID, name); return err }
	for _, name := range []string{"", "person@example.com", "~x"} {
		refusal(t, name, add(name), problem.InvalidInput, "external_id")
	}
	if err := add("u"); err != nil {
		t.Fatal(err)
	}
	userUnknown(t, "nobody", remove("nobody"))

	// Nobody was removed by that, so the one place of the hour is still free for the other workspace.
	if _, err := m.reg.SetCeiling(ctx, m.by.App, func(c *managed.Ceiling) { c.DestructionsPerHour = 1 }); err != nil {
		t.Fatal(err)
	}
	b, _ := m.create("b", managed.Choice{})
	if _, _, err := m.ws.Delete(ctx, m.by, b.ID, false); err != nil {
		t.Fatal(err)
	}
	refusal(t, "over the limit", remove("u"), problem.AppLimitReached, "destructions")
	if err := add("gone"); err != nil {
		t.Fatal(err)
	}
	m.fix.Exec(`UPDATE users SET status = 'left', left_at = now() WHERE workspace_id = $1 AND external_id = 'gone'`, string(w.ID))
	if err := remove("gone"); err != nil {
		t.Errorf("a repeat over the limit changes nothing, and is refused: %v", err)
	}

	_, foreign := m.keyed(managed.SetManage, "m1")
	_, err := m.ws.User(ctx, core.ManagingCaller{App: foreign.ID, Kid: "m1"}, w.ID, "u")
	refusal(t, "another app", err, problem.WorkspaceUnknown, "")
	_, err = m.ws.MayReadOutcome(ctx, m.by, w.ID)
	refusal(t, "an outcome while it is being created", err, problem.WorkspaceCreating, "")
	m.row(w.ID, "state = 'deleting', deleted_by = 'by_app'")
	refusal(t, "in deletion", add("v"), problem.WorkspaceDeleting, "by_app")
	for what, read := range map[string]func() error{
		"user":    func() error { _, err := m.ws.User(ctx, m.by, w.ID, "u"); return err },
		"outcome": func() error { _, err := m.ws.MayReadOutcome(ctx, m.by, w.ID); return err },
	} {
		if err := read(); err != nil {
			t.Errorf("%s in deletion: %v", what, err)
		}
	}
	m.row(w.ID, "state = 'deleted', external_id = NULL")
	refusal(t, "deleted", remove("u"), problem.WorkspaceDeleted, "")
	if n := m.fix.Count(`SELECT count(*) FROM users WHERE workspace_id = $1 AND status = 'active'`, string(w.ID)); n != 1 {
		t.Errorf("%d users, want the one from the start", n)
	}
	if _, err := m.reg.Stop(ctx, m.by.App); err != nil {
		t.Fatal(err)
	}
	refusal(t, "a stopped app", add("w"), problem.AppStopped, "")
}

// A user can be added at once, also when the creation of the workspace broke off.
func TestUserOfAnUnfinishedWorkspace(t *testing.T) {
	m, _ := newPeople(t)
	m.fail = errors.New("no keys")
	w, _ := m.create("b", managed.Choice{})
	if _, _, err := m.ws.AddUser(t.Context(), m.by, w.ID, "u"); err == nil {
		t.Fatal("added to a workspace that isn't there")
	}
	m.fail = nil
	if _, created, err := m.ws.AddUser(t.Context(), m.by, w.ID, "u"); err != nil || !created {
		t.Fatal(created, err)
	}
}

// people lets a test act right after the look and right after the removal.
type people struct {
	managed.People
	looked, removed func()
}

func (p *people) External(ctx context.Context, wsp core.WorkspaceID, external string) (core.ExternalUser, error) {
	u, err := p.People.External(ctx, wsp, external)
	if p.looked != nil {
		p.looked()
	}
	return u, err
}

func (p *people) RemoveExternal(ctx context.Context, wsp core.WorkspaceID, by core.ManagingCaller, u core.ExternalUser) (core.ExternalUser, error) {
	out, err := p.People.RemoveExternal(ctx, wsp, by, u)
	if p.removed != nil {
		p.removed()
	}
	return out, err
}

// An app that is stopped after the first check removes nobody, and the answer is about the user who was removed, also when
// another one has the name by then.
func TestRemovalAfterAChange(t *testing.T) {
	m, w := newPeople(t)
	ctx := t.Context()
	svc, err := team.New(team.Config{Store: m.st, Audit: &fakes.AuditLog{}})
	if err != nil {
		t.Fatal(err)
	}
	p := &people{People: svc}
	m.ws.UsePeople(p)
	old, _, err := m.ws.AddUser(ctx, m.by, w.ID, "u")
	if err != nil {
		t.Fatal(err)
	}
	p.looked = func() {
		if _, err := m.reg.Stop(ctx, m.by.App); err != nil {
			t.Error(err)
		}
	}
	_, err = m.ws.RemoveUser(ctx, m.by, w.ID, "u")
	refusal(t, "stopped meanwhile", err, problem.AppStopped, "")
	p.looked = nil
	if _, err := m.reg.Start(ctx, m.by.App); err != nil {
		t.Fatal(err)
	}
	if u, err := m.ws.User(ctx, m.by, w.ID, "u"); err != nil || u.ID != old.ID {
		t.Fatalf("removed although the app was stopped: %+v %v", u, err)
	}
	p.removed = func() {
		if _, created, err := m.ws.AddUser(ctx, m.by, w.ID, "u"); err != nil || !created {
			t.Error(created, err)
		}
	}
	if gone, err := m.ws.RemoveUser(ctx, m.by, w.ID, "u"); err != nil || gone.ID != old.ID || gone.Removed == nil || gone.ExternalID != "u" {
		t.Errorf("answered %+v %v, want the one who was removed", gone, err)
	}
}

// A name that another request takes between the look and the insert answers the user who has it.
func TestUserAddedMeanwhile(t *testing.T) {
	m, w := newPeople(t)
	first, _, err := m.ws.AddUser(t.Context(), m.by, w.ID, "first")
	if err != nil {
		t.Fatal(err)
	}
	commit := storetest.RenameUser(t, m.db, string(w.ID), "first", "u")
	done := make(chan struct{})
	go func() {
		defer close(done)
		if u, created, err := m.ws.AddUser(t.Context(), m.by, w.ID, "u"); err != nil || created || u.ID != first.ID {
			t.Errorf("%+v %v %v, want %s", u, created, err, first.ID)
		}
	}()
	for end := time.Now().Add(20 * time.Second); m.fix.Count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) == 0; {
		if time.Now().After(end) {
			t.Error("the second one doesn't wait for the first")
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	commit()
	<-done
}

// What the database refuses because a deletion went on since the check is told as that, and nobody is added or removed.
func TestUserWhileTheWorkspaceIsClosed(t *testing.T) {
	m, w := newPeople(t)
	ctx := t.Context()
	if _, _, err := m.ws.AddUser(ctx, m.by, w.ID, "u"); err != nil {
		t.Fatal(err)
	}
	if err := m.st.CloseWorkspace(ctx, w.ID, 1, 0, 0); err != nil {
		t.Fatal(err)
	}
	_, _, err := m.ws.AddUser(ctx, m.by, w.ID, "v")
	refusal(t, "added before this side says so", err, problem.WorkspaceDeleting, "")
	m.row(w.ID, "state = 'deleting', deleted_by = 'by_app'")
	m.fix.Exec(`UPDATE workspace_fences SET state = 'sealed', sealed_at = now() WHERE workspace_id = $1`, string(w.ID))
	_, err = m.ws.RemoveUser(ctx, m.by, w.ID, "u")
	refusal(t, "removed while the rows go", err, problem.WorkspaceDeleting, "by_app")
	if n := m.fix.Count(`SELECT count(*) FROM users WHERE workspace_id = $1 AND status = 'active'`, string(w.ID)); n != 1 {
		t.Errorf("%d users, want 1", n)
	}
}
