package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// drafts stands in for the keeper: end answers for it.
type drafts struct {
	end  func(cons []core.ConnectionID) (core.KeptEnded, error)
	runs int
	lim  keeper.Limits
}

func (d *drafts) End(_ context.Context, _ core.WorkspaceID, cons []core.ConnectionID, lim keeper.Limits) (core.KeptEnded, error) {
	d.runs++
	d.lim = lim
	return d.end(cons)
}

// keep records a draft of con, as a call that made it does.
func (w *world) keep(con, item string, acts time.Time) {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		return q.KeptPut(w.ctx, store.KeptPutParams{WorkspaceID: string(w.wsp), ConnectionID: con, Op: "slack.draft.renew", Item: item,
			Input: json.RawMessage(`{"channel":"C0KELSO0001"}`), RenewAt: acts.Add(-7 * 24 * time.Hour), ActsAt: &acts, CallID: "call_x",
			Chain: []string{string(w.owner)}, Now: time.Now()})
	})
}

// connection is the stored connection, a removed one too.
func (w *world) connection(id string) (c store.Connection) {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		rows, err := q.ConnectionGet(w.ctx, string(w.wsp), id)
		if err == nil && len(rows) != 1 {
			err = errors.New("no such connection")
		}
		if err == nil {
			c = rows[0]
		}
		return err
	})
	return c
}

func (w *world) remove(ref string) gen.Connection {
	w.t.Helper()
	res, err := w.admin.RemoveConnection(w.as(), gen.RemoveConnectionRequestObject{Connection: ref})
	if err != nil {
		w.t.Fatalf("removing: %v", err)
	}
	return gen.Connection(res.(gen.RemoveConnection200JSONResponse))
}

// Disabling can be undone: nothing is deleted, and the answer (and the connection's page before it) says how many drafts
// wait and when the first one posts.
func TestDisablingCountsTheDrafts(t *testing.T) {
	d := &drafts{}
	w := newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
	c := w.create("work", gen.ShortcutReadOnly, nil)
	if got := w.get("work").Drafts; got != nil {
		t.Fatalf("drafts of a connection without any: %+v", got)
	}
	first := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	w.keep(c.Id, "Q2", first.Add(time.Hour))
	w.keep(c.Id, "Q1", first)
	check := func(when string, got *gen.ConnectionDrafts) {
		t.Helper()
		if got == nil || got.Waiting != 2 || got.FirstPostsAt == nil || !got.FirstPostsAt.Equal(first) || got.Deleted != nil || got.Left != nil {
			t.Fatalf("%s: %+v", when, got)
		}
	}
	check("the page", w.get("work").Drafts)
	res, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	check("disabling", res.(gen.DisableConnection200JSONResponse).Drafts)
	if d.runs != 0 {
		t.Fatal("disabling deleted drafts")
	}
}

// Removing deletes the drafts while the broker still has the connection and the gateway already refuses its calls; the
// broker is told to disable it after. The removal is recorded before either, so that nothing that fails later loses it.
func TestRemovingEndsTheDraftsFirst(t *testing.T) {
	var w *world
	d := &drafts{}
	w = newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
	c := w.create("work", gen.ShortcutReadOnly, nil)
	acts := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	d.end = func(cons []core.ConnectionID) (core.KeptEnded, error) {
		if !slices.Equal(cons, []core.ConnectionID{core.ConnectionID(c.Id)}) {
			t.Errorf("ended %v", cons)
		}
		if got := w.broker.records[c.Id].Status; got != brokerlocal.StatusActive {
			t.Errorf("the broker's connection while the drafts are deleted: %s", got)
		}
		if got := w.connection(c.Id).Status; got != "removed" || !slices.Contains(w.events(), "connection.removed") {
			t.Errorf("the gateway's connection while the drafts are deleted: %s, audited %v", got, w.events())
		}
		return core.KeptEnded{Ended: 2, Left: []core.KeptLeft{{Connection: core.ConnectionID(c.Id), Item: "Q1", Channel: "C0KELSO0001",
			ActsAt: acts, Code: "timeout"}}}, nil
	}
	v := w.remove("work")
	if v.Status != gen.ConnectionStatusRemoved || w.broker.records[c.Id].Status != brokerlocal.StatusDisabled ||
		v.DisabledAtBroker == nil || !*v.DisabledAtBroker {
		t.Fatalf("status %s, at the broker %s, answered %v", v.Status, w.broker.records[c.Id].Status, v.DisabledAtBroker)
	}
	got := v.Drafts
	if got == nil || got.Deleted == nil || *got.Deleted != 2 || got.Waiting != 1 || got.Left == nil || len(*got.Left) != 1 {
		t.Fatalf("drafts %+v", got)
	}
	if l := (*got.Left)[0]; l.Id == nil || *l.Id != "Q1" || l.PostsAt == nil || !l.PostsAt.Equal(acts) || l.Code != "timeout" || l.Retrying {
		t.Fatalf("left %+v", l)
	}
	if d.lim != keeper.RequestLimits {
		t.Fatalf("limits %+v", d.lim)
	}
}

// Removing works whatever becomes of the drafts. While they are still tried, the broker keeps the connection, since its
// credential deletes them, and the answer says so; it is told once the keeper is through (TellBroker), and only once.
func TestRemovingWhileDraftsAreTried(t *testing.T) {
	for name, answer := range map[string]func(con core.ConnectionID) (core.KeptEnded, error){
		"left to retry": func(con core.ConnectionID) (core.KeptEnded, error) {
			return core.KeptEnded{Left: []core.KeptLeft{{Connection: con, Item: "Q1", Code: "timeout", Retrying: true}}}, nil
		},
		"an error": func(core.ConnectionID) (core.KeptEnded, error) { return core.KeptEnded{}, errors.New("no database") },
	} {
		t.Run(name, func(t *testing.T) {
			d := &drafts{end: func(cons []core.ConnectionID) (core.KeptEnded, error) { return answer(cons[0]) }}
			w := newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
			c := w.create("work", gen.ShortcutReadOnly, nil)
			w.keep(c.Id, "Q1", time.Now().Add(30*24*time.Hour))
			if v := w.remove("work"); v.Status != gen.ConnectionStatusRemoved || v.DisabledAtBroker == nil || *v.DisabledAtBroker {
				t.Fatalf("status %s, disabled at the broker %v", v.Status, v.DisabledAtBroker)
			}
			if got := w.broker.records[c.Id].Status; got != brokerlocal.StatusActive {
				t.Fatalf("at the broker before the drafts are deleted: %s", got)
			}
			w.q(func(q *store.Queries) error {
				held, err := q.KeptHoldsStop(w.ctx, string(w.wsp), c.Id)
				if err == nil && !held {
					err = errors.New("the broker isn't kept from disabling the connection")
				}
				return err
			})
			w.admin.TellBroker(w.ctx, w.wsp, core.ConnectionID(c.Id))
			if got := w.broker.records[c.Id].Status; got != brokerlocal.StatusDisabled {
				t.Fatalf("at the broker after: %s", got)
			}
			n := len(w.events())
			w.admin.TellBroker(w.ctx, w.wsp, core.ConnectionID(c.Id))
			if len(w.events()) != n {
				t.Fatal("the broker was told twice")
			}
		})
	}
}

// Removing a provider's connection never waits. But its broker keeps the credential until no browser is left there, since nothing
// else can end one. Whoever disables the connection doesn't wait for that.
func TestRemovingAProviderWithABrowser(t *testing.T) {
	for name, c := range map[string]struct {
		disable bool
		freedBy *string // the profile, before the browser has ended
		over    *time.Time
	}{
		"the browser ends":               {},
		"disabled after that":            {disable: true},
		"freed, and there is no limit":   {freedBy: new("usr_x")},
		"freed, and it outlived a limit": {freedBy: new("usr_x"), over: new(time.Now().Add(-time.Hour))},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			con := w.create("work", gen.ShortcutReadOnly, nil)
			run := store.BrowserRun{WorkspaceID: string(w.wsp), ID: "brr_1", State: "ending", ExternalID: new("x")}
			w.q(func(q *store.Queries) error {
				_, err := q.BrowserRunInsert(w.ctx, store.BrowserRunInsertParams{WorkspaceID: run.WorkspaceID, ID: run.ID, ProviderID: con.Id,
					Root: string(w.owner), State: run.State, ExternalID: run.ExternalID, SentAt: time.Now(), NextTry: time.Now(), OverAt: c.over})
				return err
			})
			becomes := func(state string) {
				w.q(func(q *store.Queries) error {
					return q.BrowserRunSet(w.ctx, store.BrowserRunSetParams{WorkspaceID: run.WorkspaceID, ID: run.ID, State: state, ExternalID: run.ExternalID, FreedBy: c.freedBy})
				})
			}
			becomes("ending")
			if v := w.remove("work"); v.Status != gen.ConnectionStatusRemoved {
				t.Fatalf("it is %s", v.Status)
			}
			if w.admin.TellBroker(w.ctx, w.wsp, core.ConnectionID(con.Id)) || w.broker.records[con.Id].Status != brokerlocal.StatusActive {
				t.Fatal("the broker was told while a browser still runs")
			}
			if c.disable {
				if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: con.Id}); err != nil {
					t.Fatal(err)
				}
			} else {
				becomes("ended")
				if w.admin.TellBroker(w.ctx, w.wsp, core.ConnectionID(con.Id)) {
					t.Fatal("the broker was told before the profile was saved")
				}
				becomes("saved")
				w.admin.TellBroker(w.ctx, w.wsp, core.ConnectionID(con.Id))
			}
			if got := w.broker.records[con.Id].Status; got != brokerlocal.StatusDisabled {
				t.Fatalf("at the broker: %s", got)
			}
		})
	}
}

// TellBroker never touches a connection that is in use.
func TestTellBrokerLeavesAnActiveConnection(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	w.admin.TellBroker(w.ctx, w.wsp, core.ConnectionID(c.Id))
	if got := w.broker.records[c.Id].Status; got != brokerlocal.StatusActive {
		t.Fatalf("at the broker: %s", got)
	}
}

// The background work serves every workspace: the broker of another one than the gateway's own is told just the same, and
// what is recorded is recorded there.
func TestTellBrokerOfAnotherWorkspace(t *testing.T) {
	var cfg admin.Config
	d := &drafts{end: func(cons []core.ConnectionID) (core.KeptEnded, error) {
		return core.KeptEnded{Left: []core.KeptLeft{{Connection: cons[0], Item: "Q1", Code: "timeout", Retrying: true}}}, nil
	}}
	w := newWorldWith(t, func(c *admin.Config) { c.Drafts = d; cfg = *c })
	c := w.create("work", gen.ShortcutReadOnly, nil)
	w.remove("work")
	cfg.Workspace = core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	elsewhere, err := admin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !elsewhere.TellBroker(w.ctx, w.wsp, core.ConnectionID(c.Id)) || w.broker.records[c.Id].Status != brokerlocal.StatusDisabled {
		t.Fatalf("at the broker: %s", w.broker.records[c.Id].Status)
	}
	if got := w.connection(c.Id); got.StopsConfirmed != got.Stops || got.ConfirmedStop != got.Stops || got.ConfirmedRun != got.RecordRun || got.ConfirmedRevision != got.RecordRevision {
		t.Fatalf("confirmed %d of %d, at run %d, revision %d", got.StopsConfirmed, got.Stops, got.ConfirmedRun, got.ConfirmedRevision)
	}
	if es := w.events(); es[len(es)-1] != "connection.disabled_at_broker" {
		t.Fatalf("audited %v", es)
	}
}

// The caller goes away while the drafts are deleted. The connection is removed, its broker told and all of it recorded; only
// the answer reaches nobody.
func TestRemovingGoesOnWithoutTheCaller(t *testing.T) {
	for _, gone := range []bool{false, true} {
		d := &drafts{}
		w := newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
		c := w.create("work", gen.ShortcutReadOnly, nil)
		ctx, cancel := context.WithCancel(w.as())
		d.end = func([]core.ConnectionID) (core.KeptEnded, error) {
			if gone {
				cancel()
			}
			return core.KeptEnded{}, nil
		}
		changed := w.changed
		if _, err := w.admin.RemoveConnection(ctx, gen.RemoveConnectionRequestObject{Connection: "work"}); err != nil {
			t.Fatal(err)
		}
		cancel()
		if got := w.connection(c.Id); got.Status != "removed" || got.StopsConfirmed != got.Stops ||
			w.broker.records[c.Id].Status != brokerlocal.StatusDisabled || w.changed == changed {
			t.Errorf("caller gone %v: status %s, stops %d of %d, at the broker %s", gone, got.Status, got.StopsConfirmed, got.Stops, w.broker.records[c.Id].Status)
		}
		es := w.events()
		if n := len(es); n < 2 || !slices.Equal(es[n-2:], []string{"connection.removed", "connection.disabled_at_broker"}) {
			t.Errorf("caller gone %v: audited %v", gone, es)
		}
	}
}

// The broker is away when a connection is removed, or disabled first and then removed. It is told when it is back; the
// earlier disabling doesn't wait for drafts then.
func TestRemovingWhileTheBrokerIsAway(t *testing.T) {
	for _, first := range []bool{false, true} {
		d := &drafts{}
		w := newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
		c := w.create("work", gen.ShortcutReadOnly, nil)
		w.keep(c.Id, "Q1", time.Now().Add(30*24*time.Hour))
		w.broker.online = false
		if first {
			if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "work"}); err != nil {
				t.Fatal(err)
			}
		}
		d.end = func(cons []core.ConnectionID) (core.KeptEnded, error) {
			w.broker.online = true // it connects while the drafts are looked at
			return core.KeptEnded{Left: []core.KeptLeft{{Connection: cons[0], Item: "Q1", Code: "broker_unavailable", Retrying: true}}}, nil
		}
		if v := w.remove("work"); v.DisabledAtBroker == nil || *v.DisabledAtBroker {
			t.Errorf("disabled first %v: the answer says the broker has disabled it", first)
		}
		w.q(func(q *store.Queries) error {
			owed, err := q.ConnectionsOwed(w.ctx, store.ConnectionsOwedParams{WorkspaceID: string(w.wsp), Before: time.Now().Add(time.Hour),
				Brokers: []string{string(w.broker.brk)}, Lim: 10})
			if err == nil && (len(owed) == 1) != first {
				t.Errorf("disabled first %v: owed to the broker by now: %v", first, owed)
			}
			return err
		})
		if !w.admin.TellBroker(w.ctx, w.wsp, core.ConnectionID(c.Id)) || w.broker.records[c.Id].Status != brokerlocal.StatusDisabled {
			t.Errorf("disabled first %v: at the broker %s", first, w.broker.records[c.Id].Status)
		}
	}
}

// A stop somebody made before the removal, which the broker hasn't confirmed, goes out before anything is asked for the
// drafts: whoever suspects the credential relies on that.
func TestRemovingTellsOfAnEarlierStopFirst(t *testing.T) {
	d := &drafts{}
	w := newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
	c := w.create("work", gen.ShortcutReadOnly, nil)
	w.keep(c.Id, "Q1", time.Now().Add(30*24*time.Hour))
	w.broker.online = false
	if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "work"}); err != nil {
		t.Fatal(err)
	}
	w.broker.online = true
	d.end = func(cons []core.ConnectionID) (core.KeptEnded, error) {
		if got := w.broker.records[c.Id].Status; got != brokerlocal.StatusDisabled {
			t.Errorf("at the broker while the drafts are deleted: %s", got)
		}
		return core.KeptEnded{Left: []core.KeptLeft{{Connection: cons[0], Item: "Q1", Code: "timeout", Retrying: true}}}, nil
	}
	if v := w.remove("work"); d.runs != 1 || v.DisabledAtBroker == nil || !*v.DisabledAtBroker {
		t.Errorf("%d runs, disabled at the broker %v", d.runs, v.DisabledAtBroker)
	}
}

// A broker is connected and never answers. Removing and disabling don't wait for it for long: the connection is stopped here,
// and the answer says that its broker hasn't confirmed it, and what became of the drafts.
func TestSilentBroker(t *testing.T) {
	d := &drafts{end: func(cons []core.ConnectionID) (core.KeptEnded, error) {
		return core.KeptEnded{Left: []core.KeptLeft{{Connection: cons[0], Item: "Q1", Code: "source_forbidden"}}}, nil
	}}
	w := newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
	c, other := w.create("work", gen.ShortcutReadOnly, nil), w.create("other", gen.ShortcutReadOnly, nil)
	w.broker.silent = true
	start := time.Now()
	v := w.remove("work")
	if v.Status != gen.ConnectionStatusRemoved || v.DisabledAtBroker == nil || *v.DisabledAtBroker || v.Drafts == nil || v.Drafts.Left == nil {
		t.Errorf("removing: status %s, disabled at the broker %v, drafts %+v", v.Status, v.DisabledAtBroker, v.Drafts)
	}
	res, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "other"})
	if err != nil {
		t.Fatal(err)
	}
	if v := gen.Connection(res.(gen.DisableConnection200JSONResponse)); v.Status != gen.ConnectionStatusDisabled || v.DisabledAtBroker == nil || *v.DisabledAtBroker {
		t.Errorf("disabling: status %s, disabled at the broker %v", v.Status, v.DisabledAtBroker)
	}
	if took := time.Since(start); took > 2*keeper.FollowUpTime {
		t.Errorf("both took %s", took)
	}
	w.broker.silent = false
	for _, id := range []string{c.Id, other.Id} { // still owed
		if !w.admin.TellBroker(w.ctx, w.wsp, core.ConnectionID(id)) || w.broker.records[id].Status != brokerlocal.StatusDisabled {
			t.Errorf("at the broker afterwards: %s", w.broker.records[id].Status)
		}
	}
}

// Whoever suspects the credential after removing the connection can still stop it at the broker at once, by its id, until
// the broker has confirmed; the connection stays removed.
func TestDisablingARemovedConnection(t *testing.T) {
	d := &drafts{end: func(cons []core.ConnectionID) (core.KeptEnded, error) {
		return core.KeptEnded{Left: []core.KeptLeft{{Connection: cons[0], Item: "Q1", Code: "timeout", Retrying: true}}}, nil
	}}
	w := newWorldWith(t, func(c *admin.Config) { c.Drafts = d })
	c := w.create("work", gen.ShortcutReadOnly, nil)
	w.keep(c.Id, "Q1", time.Now().Add(30*24*time.Hour))
	w.remove("work")
	disable := func(ref string) (gen.Connection, error) {
		res, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: ref})
		if err != nil {
			return gen.Connection{}, err
		}
		return gen.Connection(res.(gen.DisableConnection200JSONResponse)), nil
	}
	if _, err := disable("work"); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("by its label: %v", err)
	}
	v, err := disable(c.Id)
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != gen.ConnectionStatusRemoved || v.DisabledAtBroker == nil || !*v.DisabledAtBroker || v.Drafts == nil || v.Drafts.Waiting != 1 ||
		w.broker.records[c.Id].Status != brokerlocal.StatusDisabled || w.connection(c.Id).Status != "removed" {
		t.Errorf("status %s, disabled at the broker %v, drafts %+v", v.Status, v.DisabledAtBroker, v.Drafts)
	}
	if _, err := disable(c.Id); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("once the broker has confirmed: %v", err)
	}
}

// The broker's host deleted the connection before it is disabled or removed: once the broker says that it has none,
// the answer says so and names no command that would fail, and nothing is owed: the broker isn't asked again, and the removed
// one can't be disabled any more. From a broker that only refuses, the stop stays owed.
func TestEndingAConnectionDeletedOnTheHost(t *testing.T) {
	for _, old := range []bool{false, true} {
		w := newWorld(t)
		one, two := w.create("one", gen.ShortcutReadOnly, nil), w.create("two", gen.ShortcutReadOnly, nil)
		delete(w.broker.records, one.Id)
		delete(w.broker.records, two.Id)
		w.broker.old = old
		before := len(w.audit.Entries())
		res, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "two"})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []gen.Connection{w.remove("one"), gen.Connection(res.(gen.DisableConnection200JSONResponse))} {
			if v.DisabledAtBroker == nil || *v.DisabledAtBroker == old || (v.DeletedAtBroker != nil) == old ||
				(v.LocalDeleteCommand == nil) == old || (v.LocalEnableCommand == nil) == old {
				t.Errorf("old broker %v: %s, disabled at the broker %v, deleted %v, commands %v %v", old, v.Status, *v.DisabledAtBroker,
					v.DeletedAtBroker, v.LocalDeleteCommand, v.LocalEnableCommand)
			}
			if c := w.connection(v.Id); routing.StopOwed(c) != old || c.StopsConfirmed == c.Stops || w.admin.TellBroker(w.ctx, w.wsp, core.ConnectionID(v.Id)) == old {
				t.Errorf("old broker %v: deleted %v, %d of %d stops confirmed", old, c.DeletedAtBroker(), c.StopsConfirmed, c.Stops)
			}
		}
		asked := 0
		w.broker.answered = func() { asked++ }
		for _, id := range []string{one.Id, two.Id} {
			w.admin.TellBroker(w.ctx, w.wsp, core.ConnectionID(id))
		}
		if want := map[bool]int{true: 2}[old]; asked != want {
			t.Errorf("old broker %v: asked %d times more", old, asked)
		}
		_, err = w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: one.Id})
		if (kelso.CodeOf(err) == problem.NotFound) == old || (err == nil) != old {
			t.Errorf("old broker %v: disabling the removed one: %v", old, err)
		}
		n := map[string]int{}
		for _, e := range w.audit.Entries()[before:] {
			n[e.Event]++
		}
		want := 2
		if old {
			want = 0
		}
		if n["connection.deleted_at_broker"] != want || n["connection.disabled_at_broker"] != 0 {
			t.Errorf("old broker %v: entries %v", old, n)
		}
	}
}

// The broker's host deleted an active connection: narrowing its ceiling is refused, and from then on the connection says why
// and names no command that would fail there. It stays active, and disabling it then owes the broker nothing.
func TestNarrowingAConnectionDeletedOnTheHost(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	delete(w.broker.records, c.Id)
	narrower := *c.StoredCeiling
	narrower.Rate.Rps--
	for range 2 {
		_, err := w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: "work", Body: &narrower})
		var refused *kelso.Error
		if !errors.As(err, &refused) || refused.Refusal != brokerlocal.CodeConnectionUnknown {
			t.Fatal(err)
		}
	}
	res, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	v := res.(gen.GetConnection200JSONResponse).Body
	if v.Status != gen.ConnectionStatusActive || v.DeletedAtBroker == nil || !*v.DeletedAtBroker || v.LocalCeilingCommand != nil || v.LocalCredentialCommand != nil {
		t.Errorf("status %s, deleted %v, commands %v %v", v.Status, v.DeletedAtBroker, v.LocalCeilingCommand, v.LocalCredentialCommand)
	}
	n := 0
	for _, e := range w.audit.Entries() {
		if e.Event == routing.EventDeletedAtBroker {
			n++
		}
	}
	if n != 1 {
		t.Errorf("audited %d times", n)
	}
	if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "work"}); err != nil {
		t.Fatal(err)
	}
	if c := w.connection(c.Id); c.Status != "disabled" || routing.StopOwed(c) {
		t.Errorf("status %s, owed %v", c.Status, routing.StopOwed(c))
	}
}
