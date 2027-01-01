package admin_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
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

// The credential goes only after the drafts that need it. Whoever doesn't want to wait has it destroyed at once.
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
	if err != nil || v.State != core.ManagedDisabled || !v.Ordered || v.Health != "" || v.Scheduled.Count != 0 {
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
		d.lim.GiveUp != core.KeptDisconnected {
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

// services ends drafts as the keeper asks, with this error.
type services struct{ err error }

func (s *services) Renew(context.Context, pipeline.Renewal) (pipeline.RenewResult, error) {
	return pipeline.RenewResult{}, errors.New("nothing is to be renewed")
}

func (s *services) End(context.Context, pipeline.Renewal) (pipeline.RenewResult, error) {
	return pipeline.RenewResult{}, s.err
}

type noLineage struct{}

func (noLineage) CheckLineage(context.Context, core.WorkspaceID, core.FamilyID, core.Descriptor) (core.Principal, error) {
	return core.Principal{}, errors.New("no lineage")
}

// What is left at the service is still known once the answer is lost and people have been told, whoever gave it up: a request that
// didn't wait, or a later round after the pool connected anew and destroyed the credential. Only a managing app asks for it.
func TestWhatADisconnectionLeavesStaysKnown(t *testing.T) {
	for name, c := range map[string]struct {
		now, managed bool
		want         int
	}{"the app doesn't wait": {now: true, managed: true, want: 2}, "in the background": {managed: true, want: 2}, "no app manages the workspace": {now: true}} {
		t.Run(name, func(t *testing.T) {
			svc := &services{err: kelso.New(problem.BrokerUnavailable, "")}
			var k *keeper.Keeper
			w := newWorldWith(t, func(cfg *admin.Config) {
				var err error
				if k, err = keeper.New(keeper.Config{Items: keeper.Store{Tx: cfg.Tx}, Renewer: svc, Lineage: noLineage{}, Clock: cfg.Clock, InUse: core.AlwaysInUse,
					MayEnd: core.AlwaysEnds, MayKeep: core.AlwaysUsable}); err != nil {
					t.Fatal(err)
				}
				cfg.Drafts = k
			})
			if c.managed {
				storetest.ManagingApp(t, w.db, "app_desk")
				storetest.Manage(t, w.db, string(w.wsp), "app_desk")
			}
			id, other := w.ofUser("a", "u-1"), w.ofUser("b", "u-1")
			soon, late := time.Now().Add(20*24*time.Hour).UTC().Truncate(time.Second), time.Now().Add(30*24*time.Hour).UTC().Truncate(time.Second)
			w.keep(string(id), "Q2", late)
			w.keep(string(id), "Q1", soon)
			w.keep(string(other), "Q3", soon)
			if _, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, c.now); err != nil {
				t.Fatal(err)
			}
			if !c.now {
				if v := w.managed(id); v.State != core.ManagedDisabled || v.Scheduled.Count != 0 {
					t.Fatalf("while they are still tried: %+v", v)
				}
				svc.err = &kelso.Error{Code: problem.BrokerRefused, Refusal: grant.RefusalCredentialMissing}
			}
			w.clock.Advance(time.Hour)
			if _, err := k.Sweep(w.ctx, w.wsp); err != nil {
				t.Fatal(err)
			}
			w.q(func(q *store.Queries) error {
				rows, err := q.KeptOf(w.ctx, string(w.wsp), []string{string(id)})
				if len(rows) != 0 {
					t.Errorf("%d drafts are still to be told of", len(rows))
				}
				return err
			})
			again, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, c.now)
			if err != nil {
				t.Fatal(err)
			}
			for what, v := range map[string]core.ManagedConnection{"a repeat": again, "the list": w.managed(id)} {
				if s := v.Scheduled; s.Count != c.want || len(s.Items) != c.want ||
					c.want > 0 && (s.Items[0].Connection != id || !s.Items[0].ActsAt.Equal(soon) || !s.Items[1].ActsAt.Equal(late)) {
					t.Errorf("%s: %+v", what, s)
				}
			}
			if v := w.managed(other); v.Scheduled.Count != 0 {
				t.Errorf("another connection: %+v", v.Scheduled)
			}
		})
	}
}

// A destruction that the pool confirmed stays one, with its first time, while the pool is away, connects again or hears a repeat. Only
// a store that is there and doesn't confirm for a while takes it back: it may have come back from a backup.
func TestDestroyedStaysUntilTheStoreOwesIt(t *testing.T) {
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
	first := w.managed(id)
	if first.State != core.ManagedDestroyed || first.Destroyed == nil || !first.Confirmed {
		t.Fatalf("confirmed: %+v", first)
	}
	is := func(what, state string, confirmed bool) {
		t.Helper()
		v := w.managed(id)
		if v.State != state || v.Confirmed != confirmed || !v.Ordered || (v.Destroyed != nil) != (state == core.ManagedDestroyed) || v.Destroyed != nil && !v.Destroyed.Equal(*first.Destroyed) {
			t.Errorf("%s: %+v", what, v)
		}
	}
	tunnel := func(up bool) {
		seen := w.clock.Now()
		if !up {
			seen = seen.Add(-24 * time.Hour)
		}
		team.New(t, w.db).Exec(`UPDATE brokers SET disconnected_at = NULL, last_seen = $2 WHERE id = $1`, string(w.broker.brk), seen)
	}
	forget := func(epoch int64) { // what Hub.Orders says once the pool has connected again
		for i := range w.broker.orders.Orders {
			w.broker.orders.Orders[i].ConfirmedAt = nil
		}
		w.broker.orders.Epoch, w.broker.orders.Behind = epoch, time.Time{}
		if epoch == 0 {
			w.broker.orders.Behind = w.clock.Now()
		}
	}
	forget(0)
	w.clock.Advance(9 * time.Minute)
	is("the pool has just connected again", core.ManagedDestroyed, false)
	w.clock.Advance(time.Minute)
	is("the store doesn't catch up", core.ManagedDestructionPending, false)
	forget(5)
	if left, err := w.admin.SendOrders(w.ctx, w.wsp); left || err != nil {
		t.Fatal(left, err)
	}
	is("confirmed anew", core.ManagedDestroyed, true)

	w.broker.online = false
	tunnel(false)
	before, sent := w.broker.orderNumber, w.destroys()
	if v, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, false); err != nil || v.State != core.ManagedDestroyed || v.Confirmed || w.broker.orderNumber == before || w.destroys() != sent {
		t.Errorf("a repeat while the pool is away: %+v %v", v, err)
	}
	w.clock.Advance(time.Hour)
	is("an hour later", core.ManagedDestroyed, false)
	tunnel(true)
	is("the store is there, and has left it unconfirmed", core.ManagedDestructionPending, false)
	w.broker.online = true
	if left, err := w.admin.SendOrders(w.ctx, w.wsp); left || err != nil {
		t.Fatal(left, err)
	}
	is("it confirmed the repeat", core.ManagedDestroyed, true)

	user := core.UserID(*w.connection(string(id)).OwnerUserID)
	if before = w.broker.orderNumber; w.admin.DestroyAgain(w.ctx, w.wsp, byDesk, user) != nil || w.broker.orderNumber == before {
		t.Error("removing its user again orders nothing")
	}
	w.broker.orders.Orders = nil
	is("the store was replaced, and its orders went with it", core.ManagedDestroyed, false)
}

// An account of a store that the workspace has no more is disconnected, and nobody claims that its credential is destroyed: no order
// goes to the store of now, and the log names none.
func TestNothingIsOrderedOfAnotherStore(t *testing.T) {
	w := newWorld(t)
	id, now := w.ofUser("a", "u-1"), w.ofUser("b", "u-1")
	next := w.addBroker("active")
	w.broker.orders.Broker, w.broker.brk = next, next
	team.New(t, w.db).Exec(`UPDATE connections SET broker_id = $2 WHERE id = $1`, string(now), string(next))
	for _, what := range []string{"disconnected", "a repeat"} {
		if v, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, false); err != nil || v.State != core.ManagedDisabled || v.Ordered || v.Destroyed != nil || !v.Beyond {
			t.Errorf("%s: %+v %v", what, v, err)
		} else if a := v.ServiceAccess; a == nil || a.State != "not_attempted" || a.Reason != "credential_out_of_reach" || a.Page == "" || a.Instructions == "" {
			t.Errorf("%s: at the service %+v", what, a)
		}
	}
	if err := w.admin.DestroyAgain(w.ctx, w.wsp, byDesk, core.UserID(*w.connection(string(id)).OwnerUserID)); err != nil {
		t.Fatal(err)
	}
	for _, o := range w.broker.orders.Orders {
		if o.Connection != string(now) {
			t.Errorf("ordered: %+v", o)
		}
	}
	if len(w.broker.orders.Orders) == 0 || w.managed(now).Beyond {
		t.Error("nothing is ordered of the store of now")
	}
	for _, e := range w.audit.Entries() {
		if cons, _ := e.Fields["connections"].([]string); e.Event == "connection.destroy_ordered" && !slices.Equal(cons, []string{string(now)}) {
			t.Errorf("logged: %v", e.Fields)
		}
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

// The first disconnect ends named and already staged attempts in its transaction; a repeat leaves newer tabs alone.
func TestDisconnectRecordsConnectSessionDrops(t *testing.T) {
	w := newWorld(t)
	id, other := w.ofUser("a", "u-1"), w.ofUser("b", "u-2")
	c, otherConn := w.connection(string(id)), w.connection(string(other))
	fix := team.New(t, w.db)
	insert := func(session, owner, external, reconnect string, hash []byte) {
		t.Helper()
		fix.Exec(`INSERT INTO connect_sessions (workspace_id, id, app_id, user_id, external_user, connector, binding, state,
   deadline, created_at, epoch, narrowings, generation, link_hash, account_hash, private_enc, private_wdek, private_kref, transient_enc, transient_wdek, transient_kref)
   VALUES ($1,$2,'app_desk',$3,$4,'github',jsonb_build_object('connection','con_proposed_' || $2,'reconnect',$5::text),
    'awaiting_completion',now()+interval '5 minutes',now(),0,0,1,'\x00',$6,'\x00','\x00','test','\x00','\x00','test')`,
			string(w.wsp), session, owner, external, reconnect, hash)
	}
	host, _ := w.admin.Account(c)
	hash := store.ConnectAccountHash(c.Connector, host, *c.AccountID)
	insert("cse_staged", *c.OwnerUserID, "u-1", "", hash)
	insert("cse_named", *c.OwnerUserID, "u-1", string(id), nil)
	insert("cse_other", *otherConn.OwnerUserID, "u-2", "", hash)
	if _, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, false); err != nil {
		t.Fatal(err)
	}
	for _, session := range []string{"cse_staged", "cse_named"} {
		if n := fix.Count(`SELECT count(*) FROM connect_sessions WHERE workspace_id=$1 AND id=$2 AND state='cancelled' AND reason='access_ended' AND action='drop' AND transient_enc IS NULL AND transient_wdek IS NULL AND transient_kref IS NULL AND account_hash IS NULL`, string(w.wsp), session); n != 1 {
			t.Fatal("disconnect did not record its session drop")
		}
	}
	if state := fix.Scalar(`SELECT state FROM connect_sessions WHERE workspace_id=$1 AND id='cse_other'`, string(w.wsp)); state != "awaiting_completion" {
		t.Fatal("disconnect ended another person's attempt")
	}
	insert("cse_new", *c.OwnerUserID, "u-1", string(id), nil)
	if _, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, false); err != nil {
		t.Fatal(err)
	}
	if state := fix.Scalar(`SELECT state FROM connect_sessions WHERE workspace_id=$1 AND id='cse_new'`, string(w.wsp)); state != "awaiting_completion" {
		t.Fatal("a repeated disconnect ended a newer attempt")
	}
}

// Destroying the local credential does not claim that an individual disconnect revoked access at the service.
func TestManagedDisconnectStatesServiceAccessWasNotAttempted(t *testing.T) {
	w := newWorld(t)
	id := w.ofUser("own", "u1")
	if c := w.managed(id); c.ServiceAccess != nil {
		t.Fatal("an active account has a disconnect outcome")
	}
	ended, err := w.admin.EndManaged(w.ctx, w.wsp, byDesk, id, true)
	if err != nil {
		t.Fatal(err)
	}
	check := func(c core.ManagedConnection) {
		t.Helper()
		if c.ServiceAccess == nil || c.ServiceAccess.State != "not_attempted" || c.ServiceAccess.Reason != "individual_disconnect_not_supported" || c.ServiceAccess.Page == "" || c.ServiceAccess.Instructions == "" {
			t.Fatalf("missing individual-disconnect service outcome: %+v", c.ServiceAccess)
		}
	}
	check(ended)
	check(w.managed(id))
}

// The removal of a user is no disconnect of theirs, and what only the workspace's deletion ended is in the workspace's own answer.
func TestManagedServiceAccessNamesWhatEndedTheConnection(t *testing.T) {
	w := newWorld(t)
	id := w.ofUser("own", "u1")
	user, fix := *w.connection(string(id)).OwnerUserID, team.New(t, w.db)
	fix.Exec(`UPDATE connections SET status = 'disabled', end_stop = 0 WHERE id = $1`, string(id))
	if err := w.admin.DestroyAgain(w.ctx, w.wsp, byDesk, core.UserID(user)); err != nil {
		t.Fatal(err)
	}
	if c := w.managed(id); !c.Ordered || c.ServiceAccess != nil {
		t.Errorf("ended by the deletion: %+v", c.ServiceAccess)
	}
	fix.Exec(`UPDATE users SET status = 'left', left_at = now() WHERE id = $1`, user)
	if a := w.managed(id).ServiceAccess; a == nil || a.State != "not_attempted" || a.Reason != "user_removed" || a.Page == "" || a.Instructions == "" {
		t.Errorf("its user was removed: %+v", a)
	}
}
