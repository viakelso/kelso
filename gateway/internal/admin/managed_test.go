package admin_test

import (
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

var byDesk = core.ManagingCaller{App: "app_desk", Kid: "m1"}

// ofUser is a connection of the user a managing app calls external.
func (w *world) ofUser(label, external string) core.ConnectionID {
	w.t.Helper()
	c := w.create(label, gen.ShortcutReadOnly, nil)
	storetest.ConnectFor(w.t, w.db, string(w.wsp), c.Id, external, "acct-"+label)
	w.broker.mu.Lock()
	defer w.broker.mu.Unlock()
	rec := w.broker.records[c.Id] // a broker keeps the account, also once the credential is destroyed
	rec.Account = "acct-" + label
	w.broker.records[c.Id] = rec
	return core.ConnectionID(c.Id)
}

func (w *world) managed(id core.ConnectionID) core.ManagedConnection {
	w.t.Helper()
	c, err := w.admin.ManagedConnection(w.ctx, w.wsp, id)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func (w *world) destroys() (n int) {
	for _, g := range w.broker.grants {
		if g.Act.Op == "destroy" {
			n++
		}
	}
	return n
}

// The app sees its users' accounts and nothing else of the workspace: no connection of the workspace's own and none without an
// account yet.
func TestManagedConnectionsAreListed(t *testing.T) {
	w := newWorld(t)
	a, b := w.ofUser("a", "u-1"), w.ofUser("b", "u-2")
	w.create("shared", gen.ShortcutReadOnly, nil)
	storetest.ConnectFor(t, w.db, string(w.wsp), w.create("unfinished", gen.ShortcutReadOnly, nil).Id, "u-1", "")
	storetest.ForgetAccount(t, w.db, string(w.wsp), "unfinished")
	w.broker.mgmt.Locks = map[string]tunnelhub.Lock{string(b): {Full: true}}
	all := []core.ConnectionID{a, b}
	slices.Sort(all)
	for _, c := range []struct {
		f    core.ManagedConnectionFilter
		want []core.ConnectionID
		more bool
	}{{want: all}, {f: core.ManagedConnectionFilter{User: "u-2"}, want: []core.ConnectionID{b}}, {f: core.ManagedConnectionFilter{User: "u-3"}},
		{f: core.ManagedConnectionFilter{Limit: 1}, want: all[:1], more: true}, {f: core.ManagedConnectionFilter{Limit: 1, After: all[0]}, want: all[1:]}} {
		list, more, err := w.admin.ManagedConnections(w.ctx, w.wsp, c.f)
		var got []core.ConnectionID
		for _, v := range list {
			got = append(got, v.ID)
		}
		if err != nil || more != c.more || !slices.Equal(got, c.want) {
			t.Errorf("%+v: %v %t %v, want %v", c.f, got, more, err, c.want)
		}
	}
	if v := w.managed(b); v.User != "u-2" || v.State != core.ManagedActive || v.Health == "" || v.AccountID != "acct-b" || v.Connector != "github" || !v.Limited || v.Ordered {
		t.Errorf("%+v", v)
	}
	if v := w.managed(a); v.Limited {
		t.Error("limited, though only another connection is")
	}
}

// The credential goes only after the drafts that need it. Whoever doesn't want to wait has it destroyed at once, and is told which
// drafts are left.
func TestDisconnectingDestroysAfterTheDrafts(t *testing.T) {
	d := &drafts{}
	w := newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
	id := w.ofUser("a", "u-1")
	acts := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	w.keep(string(id), "Q1", acts)
	left := core.KeptLeft{Connection: id, Item: "Q1", ActsAt: acts, Code: "timeout", Retrying: true}
	d.end = func([]core.ConnectionID) (core.KeptEnded, error) {
		if !w.managed(id).Ordered {
			t.Error("the drafts are ended before the destruction is recorded")
		}
		return core.KeptEnded{Left: []core.KeptLeft{left}}, nil
	}
	v, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, false)
	if err != nil || v.State != core.ManagedDisabled || !v.Ordered || v.Health != "" || len(v.Drafts.Left) != 1 {
		t.Fatalf("with a draft: %+v %v", v, err)
	}
	if late, err := w.admin.SendOrders(w.ctx, w.wsp); !late || err != nil || w.destroys() != 0 {
		t.Fatalf("sent %d orders while a draft needs the credential: %t %v", w.destroys(), late, err)
	}
	if got := w.connection(string(id)).Status; got != "removed" {
		t.Errorf("it is %s", got)
	}
	left.Code, left.Retrying = core.KeptDisconnected, false
	if v, err = w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, true); err != nil || v.State != core.ManagedDestroyed || v.Destroyed == nil || w.destroys() == 0 ||
		d.lim.GiveUp != core.KeptDisconnected || len(v.Drafts.Left) != 1 {
		t.Fatalf("at once: %+v %v, %d orders sent with %+v", v, err, w.destroys(), d.lim)
	}
	var got []string
	for _, e := range w.audit.Entries() {
		if e.Fields["with_kid"] != nil {
			if got = append(got, e.Event); e.Fields["app"] != "app_desk" || e.Fields["with_kid"] != "m1" || e.Fields["connection"] != string(id) || e.Workspace != w.wsp {
				t.Errorf("%s: %v", e.Event, e.Fields)
			}
		}
	}
	if !slices.Equal(got, []string{"connection.removed", "connection.destroy_ordered"}) {
		t.Errorf("logged %v", got)
	}
}

// A repeat orders the destruction again, and what a pool confirmed at an earlier connection doesn't count.
func TestDestroyedCountsForThePoolsConnection(t *testing.T) {
	w := newWorld(t)
	id := w.ofUser("a", "u-1")
	w.broker.refuses = map[string]string{string(id): "busy"}
	if v, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, false); err != nil || v.State != core.ManagedDestructionPending || v.Destroyed != nil {
		t.Fatalf("not confirmed: %+v %v", v, err)
	}
	w.broker.refuses = nil
	if left, err := w.admin.SendOrders(w.ctx, w.wsp); left || err != nil {
		t.Fatal(left, err)
	}
	if v := w.managed(id); v.State != core.ManagedDestroyed {
		t.Fatalf("confirmed: %+v", v)
	}
	w.broker.orders.Orders[0].ConfirmedAt = nil // what Hub.Orders says once the pool has connected again
	if v := w.managed(id); v.State != core.ManagedDestructionPending || v.Destroyed != nil {
		t.Errorf("after the pool connected again: %+v", v)
	}
	before, sent := w.broker.orderNumber, w.destroys()
	if v, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, false); err != nil || v.State != core.ManagedDestroyed || w.broker.orderNumber == before || w.destroys() == sent {
		t.Errorf("a repeat: %+v %v", v, err)
	}
	user := core.UserID(*w.connection(string(id)).OwnerUserID)
	if before = w.broker.orderNumber; w.admin.DestroyAgain(w.ctx, w.wsp, byDesk, user) != nil || w.broker.orderNumber == before || w.managed(id).State != core.ManagedDestructionPending {
		t.Error("removing its user again orders nothing")
	}
}

// Without the order the connection stays as it was, and somebody else's connection isn't there for the app.
func TestDisconnectingIsRefused(t *testing.T) {
	w := newWorld(t)
	id := w.ofUser("a", "u-1")
	shared := w.create("shared", gen.ShortcutReadOnly, nil)
	w.broker.noOrder = kelso.New(problem.Conflict, "full")
	if _, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, false); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("without a place for the order: %v", err)
	}
	w.broker.noOrder = nil
	if _, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, core.ConnectionID(shared.Id), false); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("a connection of the workspace's own: %v", err)
	}
	if v := w.managed(id); v.State != core.ManagedActive || v.Ordered || w.connection(shared.Id).Status != "active" || w.destroys() != 0 {
		t.Errorf("something was ended: %+v", v)
	}
	if _, err := w.admin.ManagedConnection(w.ctx, w.wsp, "con_none"); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("one that isn't there: %v", err)
	}
}
