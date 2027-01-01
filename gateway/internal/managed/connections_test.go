package managed_test

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
)

// accounts are the connections of every workspace, by id, and what was asked of them.
type accounts struct {
	list   map[core.ConnectionID]core.ManagedConnection
	did    []string
	looked func()
}

func (a *accounts) ManagedConnections(context.Context, core.WorkspaceID, core.ManagedConnectionFilter) (out []core.ManagedConnection, more bool, err error) {
	a.did = append(a.did, "list")
	return nil, false, nil
}

func (a *accounts) ManagedConnection(_ context.Context, _ core.WorkspaceID, id core.ConnectionID) (core.ManagedConnection, error) {
	if a.looked != nil {
		a.looked()
	}
	c, ok := a.list[id]
	if !ok {
		return c, kelso.New(problem.NotFound, "connection")
	}
	return c, nil
}

func (a *accounts) EndManaged(_ context.Context, _ core.WorkspaceID, _ core.ManagingCaller, id core.ConnectionID, now bool) (core.ManagedConnection, error) {
	a.did = append(a.did, "end "+string(id))
	c := a.list[id]
	c.Ordered = true
	a.list[id] = c
	return c, nil
}

func (a *accounts) DestroyAgain(_ context.Context, _ core.WorkspaceID, _ core.ManagingCaller, user core.UserID) error {
	a.did = append(a.did, "again "+string(user))
	return nil
}

// Only the first order of a destruction takes a place in the hourly limit. Whatever is refused ends nothing.
func TestDisconnectingCounts(t *testing.T) {
	m, w := newPeople(t)
	other, _ := m.create("b", managed.Choice{})
	ctx := t.Context()
	a := &accounts{list: map[core.ConnectionID]core.ManagedConnection{"con_1": {}, "con_2": {}}}
	m.ws.UseConnections(a)
	if _, err := m.reg.SetCeiling(ctx, m.by.App, func(c *managed.Ceiling) { c.DestructionsPerHour = 1 }); err != nil {
		t.Fatal(err)
	}
	_, err := m.ws.Disconnect(ctx, m.by, other.ID, "con_9", false)
	refusal(t, "one that isn't there", err, problem.NotFound, "connection")
	_, foreign := m.keyed(managed.SetManage, "m1")
	_, err = m.ws.Disconnect(ctx, core.ManagingCaller{App: foreign.ID, Kid: "m1"}, w.ID, "con_1", false)
	refusal(t, "another app", err, problem.WorkspaceUnknown, "")
	a.looked = func() {
		if _, err := m.reg.Stop(ctx, m.by.App); err != nil {
			t.Error(err)
		}
	}
	if _, err := m.ws.Disconnect(ctx, m.by, w.ID, "con_1", false); kelso.CodeOf(err) != problem.AppStopped {
		t.Errorf("stopped meanwhile: %v", err)
	}
	a.looked = nil
	if _, err := m.reg.Start(ctx, m.by.App); err != nil {
		t.Fatal(err)
	}
	if len(a.did) != 0 {
		t.Fatalf("refused, and did %v", a.did)
	}
	for range 2 {
		if _, err := m.ws.Disconnect(ctx, m.by, w.ID, "con_1", false); err != nil {
			t.Fatal(err)
		}
	}
	_, err = m.ws.Disconnect(ctx, m.by, other.ID, "con_2", false)
	refusal(t, "over the limit", err, problem.AppLimitReached, "destructions")
	if _, err := m.ws.Disconnect(ctx, m.by, other.ID, "con_1", false); err != nil {
		t.Errorf("a repeat over the limit: %v", err)
	}
	if !slices.Equal(a.did, []string{"end con_1", "end con_1", "end con_1"}) {
		t.Errorf("did %v", a.did)
	}
}

// Removing somebody again orders the destruction of what they had again, and of nobody else.
func TestRemovingAgainDestroysAgain(t *testing.T) {
	m, w := newPeople(t)
	ctx := t.Context()
	a := &accounts{}
	m.ws.UseConnections(a)
	u, _, err := m.ws.AddUser(ctx, m.by, w.ID, "u")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got, err := m.ws.RemoveUser(ctx, m.by, w.ID, "u"); err != nil || got.ID != u.ID || got.Removed == nil {
			t.Fatal(got, err)
		}
	}
	if !slices.Equal(a.did, []string{"again " + string(u.ID)}) {
		t.Errorf("did %v", a.did)
	}
}
