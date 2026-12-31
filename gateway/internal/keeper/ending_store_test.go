package keeper_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/clock"
)

const renewOp = "slack.draft.renew"

// dbWorld is a workspace in Postgres with a connection at a broker, for several keepers on the same items.
type dbWorld struct {
	t     *testing.T
	db    *testkit.DB
	st    *store.Store
	s     keeper.Store
	wsp   core.WorkspaceID
	owner string
	con   string
	brk   string
	clk   *clock.Fake
}

func newDBWorld(t *testing.T) *dbWorld {
	t.Helper()
	ctx := t.Context()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner",
		Provision: keys.New(st, fakes.NewKeyWrapper()).Provision})
	if err != nil {
		t.Fatal(err)
	}
	w := &dbWorld{t: t, db: db, st: st, s: keeper.Store{Tx: st.WithWorkspace}, wsp: core.WorkspaceID(res.WorkspaceID), owner: string(res.OwnerID),
		con: ids.New(ids.PrefixConnection), brk: ids.New(ids.PrefixBroker), clk: clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))}
	group, now := ids.New(ids.PrefixBrokerGroup), w.clk.Now()
	w.tx(func(q *store.Queries) error {
		if _, err := q.BrokerGroupInsert(ctx, store.BrokerGroupInsertParams{WorkspaceID: string(w.wsp), ID: group,
			Name: "default", Labels: json.RawMessage(`{}`), RequiredAssurance: "none", Now: now}); err != nil {
			return err
		}
		if _, err := q.BrokerInsert(ctx, store.BrokerInsertParams{WorkspaceID: string(w.wsp), ID: w.brk, GroupID: group,
			IdentityPub: []byte{1}, SealingPub: []byte{2}, SealingPubSig: []byte{3}, Status: "active", Assurance: "none",
			Version: "v1.2.3", Sas: "apple-banana-cherry", HostClaims: json.RawMessage(`{}`), JoinTokenID: ids.New(ids.PrefixJoinToken),
			JoinGid: []byte{4}, Now: now}); err != nil {
			return err
		}
		_, err := q.ConnectionInsert(ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: w.con, Label: "work",
			Connector: "slack", ConnectorMajor: 1, Scope: "shared", BrokerGroupID: &group, BrokerID: &w.brk,
			Config: json.RawMessage(`{}`), Status: "active", Health: "ok", Origin: "tunnel", Now: now})
		return err
	})
	return w
}

func (w *dbWorld) tx(fn func(q *store.Queries) error) {
	w.t.Helper()
	if err := w.st.WithWorkspace(context.WithoutCancel(w.t.Context()), w.wsp, fn); err != nil {
		w.t.Fatal(err)
	}
}

func (w *dbWorld) params(item string, renewAt time.Time) store.KeptPutParams {
	acts := renewAt.Add(7 * 24 * time.Hour)
	return store.KeptPutParams{WorkspaceID: string(w.wsp), ConnectionID: w.con, Op: renewOp, Item: item,
		Input: json.RawMessage(`{"channel":"C1","id":"` + item + `"}`), RenewAt: renewAt, ActsAt: &acts, CallID: "call_1",
		Chain: []string{w.owner}, Now: w.clk.Now()}
}

func (w *dbWorld) keep(item string, renewAt time.Time) {
	w.t.Helper()
	w.tx(func(q *store.Queries) error { return w.s.Keep(w.t.Context(), q, w.params(item, renewAt)) })
}

// remove removes the connection as the admin does, in its first transaction.
func (w *dbWorld) remove() {
	w.t.Helper()
	w.tx(func(q *store.Queries) error {
		if rows, err := q.ConnectionEnd(w.t.Context(), w.clk.Now(), string(w.wsp), w.con); err != nil || len(rows) != 1 {
			return fmt.Errorf("removing: %d rows, %w", len(rows), err)
		}
		return keeper.MarkEnding(w.t.Context(), q, w.wsp, []string{w.con}, w.clk.Now())
	})
}

func (w *dbWorld) rows() []store.KeptItem {
	w.t.Helper()
	rows, err := w.s.Of(w.t.Context(), w.wsp, []core.ConnectionID{core.ConnectionID(w.con)})
	if err != nil {
		w.t.Fatal(err)
	}
	return rows
}

func (w *dbWorld) owed(before time.Time) ([]keeper.Owing, error) {
	return w.s.Owed(w.t.Context(), w.wsp, before, []core.BrokerID{core.BrokerID(w.brk)}, "", 10)
}

func (w *dbWorld) held() (held bool) {
	w.t.Helper()
	w.tx(func(q *store.Queries) (err error) {
		held, err = q.KeptHoldsStop(w.t.Context(), string(w.wsp), w.con)
		return err
	})
	return held
}

// dbRenewer ends items as the pipeline does: the record goes when the service has deleted the item.
type dbRenewer struct {
	w     *dbWorld
	fail  error
	pause time.Duration
	renew func(rn pipeline.Renewal) error

	mu  sync.Mutex
	got map[string]int
}

func (r *dbRenewer) Renew(_ context.Context, rn pipeline.Renewal) (pipeline.RenewResult, error) {
	if r.renew == nil {
		return pipeline.RenewResult{}, errors.New("nothing is to be renewed")
	}
	return pipeline.RenewResult{Executed: true}, r.renew(rn)
}

func (r *dbRenewer) End(ctx context.Context, rn pipeline.Renewal) (pipeline.RenewResult, error) {
	r.mu.Lock()
	r.got[rn.Item]++
	r.mu.Unlock()
	time.Sleep(r.pause)
	if r.fail != nil {
		return pipeline.RenewResult{Executed: true}, r.fail
	}
	return pipeline.RenewResult{Executed: true}, r.w.st.WithWorkspace(ctx, r.w.wsp, func(q *store.Queries) error {
		return r.w.s.Unkeep(ctx, q, r.w.wsp, rn.Connection, rn.Op, rn.Item, nil)
	})
}

// gateways are n keepers on the world's database, as n gateways run them. All audit into entries and notify n.
type gateways struct {
	ks []*keeper.Keeper
	r  *dbRenewer
	n  *notices

	mu      sync.Mutex
	entries []map[string]any
	told    int
}

func (w *dbWorld) gateways(n int) *gateways {
	w.t.Helper()
	return w.gatewaysOn(n, w.s)
}

func (w *dbWorld) gatewaysOn(n int, s keeper.Items) *gateways {
	w.t.Helper()
	g := &gateways{r: &dbRenewer{w: w, got: map[string]int{}}, n: &notices{}}
	for range n {
		k, err := keeper.New(keeper.Config{Items: s, Renewer: g.r, Lineage: lineage{}, Notifier: g.n, Clock: w.clk, InUse: core.AlwaysInUse, MayEnd: core.AlwaysInUse, MayKeep: core.AlwaysUsable,
			Audit: func(_ context.Context, _ *store.Queries, e core.AuditEntry) error {
				g.mu.Lock()
				defer g.mu.Unlock()
				g.entries = append(g.entries, e.Fields)
				return nil
			},
			TellBroker: func(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) bool {
				g.mu.Lock()
				g.told++
				g.mu.Unlock()
				return w.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
					_, err := q.ConnectionStopConfirmed(ctx, store.ConnectionStopConfirmedParams{Stop: 1, WorkspaceID: string(wsp), ID: string(con), BrokerID: w.brk})
					return err
				}) == nil
			},
			Connected: func(core.WorkspaceID) []core.BrokerID { return []core.BrokerID{core.BrokerID(w.brk)} }})
		if err != nil {
			w.t.Fatal(err)
		}
		g.ks = append(g.ks, k)
	}
	return g
}

// Several gateways end the items of one connection at the same time, one of them for the request that removed it. Each item
// is ended once, and though every run finds some in another's hands, the broker is told in the end.
func TestSeveralGatewaysEnd(t *testing.T) {
	w := newDBWorld(t)
	const items = 40
	for i := range items {
		w.keep(fmt.Sprintf("Q%02d", i), w.clk.Now().Add(24*time.Hour))
	}
	w.remove()
	g := w.gateways(3)
	g.r.pause = 2 * time.Millisecond
	var wg sync.WaitGroup
	wg.Go(func() {
		if _, err := g.ks[0].End(t.Context(), w.wsp, []core.ConnectionID{core.ConnectionID(w.con)}, limits); err != nil {
			t.Error(err)
		}
	})
	for _, k := range g.ks {
		wg.Go(func() {
			if _, err := k.Sweep(t.Context(), w.wsp); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := len(w.rows()); n != 0 || len(g.r.got) != items {
		t.Fatalf("%d items left, %d ended", n, len(g.r.got))
	}
	for it, n := range g.r.got {
		if n != 1 {
			t.Errorf("%s was ended %d times", it, n)
		}
	}
	w.clk.Advance(time.Minute)
	for _, k := range g.ks {
		if _, err := k.Sweep(t.Context(), w.wsp); err != nil {
			t.Fatal(err)
		}
	}
	if g.told != 1 {
		t.Fatalf("the broker was told %d times", g.told)
	}
}

// readTogether has every gateway read the items before any goes on, so that all decide on the same state.
type readTogether struct {
	keeper.Store
	all *sync.WaitGroup
}

func (s readTogether) Of(ctx context.Context, wsp core.WorkspaceID, cons []core.ConnectionID) ([]store.KeptItem, error) {
	rows, err := s.Store.Of(ctx, wsp, cons)
	s.all.Done()
	s.all.Wait()
	return rows, err
}

// Gateways that give the same items up name each of them once, in the log and to its user.
func TestSeveralGatewaysGiveUp(t *testing.T) {
	w := newDBWorld(t)
	w.keep("Q1", w.clk.Now().Add(-8*24*time.Hour)) // its time has come: given up without a claim
	w.keep("Q2", w.clk.Now().Add(-8*24*time.Hour))
	w.remove()
	var all sync.WaitGroup
	all.Add(3)
	first := w.gatewaysOn(3, readTogether{w.s, &all})
	g := w.gateways(3)
	var wg sync.WaitGroup
	for _, k := range first.ks {
		wg.Go(func() {
			if _, err := k.End(t.Context(), w.wsp, []core.ConnectionID{core.ConnectionID(w.con)}, keeper.RequestLimits); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for _, k := range g.ks { // whichever is first tells of them
		wg.Go(func() {
			if _, err := k.Sweep(t.Context(), w.wsp); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	var named []string
	for _, e := range slices.Concat(first.entries, g.entries) {
		for _, it := range e["items"].([]map[string]any) {
			named = append(named, it["item"].(string))
		}
	}
	slices.Sort(named)
	slices.Sort(g.n.got)
	if !slices.Equal(named, []string{"Q1", "Q2"}) || !slices.Equal(g.n.got, []string{w.owner + ": Q1 left acted", w.owner + ": Q2 left acted"}) || len(w.rows()) != 0 {
		t.Fatalf("audited %v, notices %v, %d rows", g.entries, g.n.got, len(w.rows()))
	}
}

// A renewal is under way when the connection is removed, and the gateway that removes it stops there. Whatever the renewal
// still writes, the item it leaves is ended before the broker is told: a draft renewed for another 120 days would post
// after the credential has gone.
func TestRemovalOutlivesARenewal(t *testing.T) {
	for name, write := range map[string]func(w *dbWorld, claimed store.KeptItem) error{
		"it replaces the item": func(w *dbWorld, it store.KeptItem) error {
			return w.st.WithWorkspace(w.t.Context(), w.wsp, func(q *store.Queries) error {
				if err := w.s.Keep(w.t.Context(), q, w.params("QCOPY", w.clk.Now().Add(100*24*time.Hour))); err != nil {
					return err
				}
				return w.s.Unkeep(w.t.Context(), q, w.wsp, core.ConnectionID(w.con), renewOp, it.Item, nil)
			})
		},
		"it keeps the item under its id": func(w *dbWorld, it store.KeptItem) error {
			return w.st.WithWorkspace(w.t.Context(), w.wsp, func(q *store.Queries) error {
				return w.s.Keep(w.t.Context(), q, w.params(it.Item, w.clk.Now().Add(100*24*time.Hour)))
			})
		},
		"it fails": func(w *dbWorld, it store.KeptItem) error {
			return w.s.Failed(w.t.Context(), w.wsp, it, "transient", w.clk.Now().Add(time.Hour), nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newDBWorld(t)
			w.keep("Q1", w.clk.Now().Add(-time.Minute))
			due, err := w.s.Due(t.Context(), w.wsp, w.clk.Now(), 10)
			if err != nil || len(due) != 1 {
				t.Fatalf("due %v %v", due, err)
			}
			if ok, err := w.s.Claim(t.Context(), w.wsp, due[0], w.clk.Now().Add(5*time.Minute)); !ok || err != nil {
				t.Fatal(ok, err)
			}
			w.remove()
			if err := write(w, due[0]); err != nil {
				t.Fatal(err)
			}
			if !w.held() {
				t.Fatal("the broker would be told while the item is still to be ended")
			}
			w.clk.Advance(5 * time.Minute)
			if due, err := w.s.Due(t.Context(), w.wsp, w.clk.Now().Add(200*24*time.Hour), 10); err != nil || len(due) != 0 {
				t.Fatalf("to renew: %+v %v", due, err)
			}
			g := w.gateways(1)
			if _, err := g.ks[0].Sweep(t.Context(), w.wsp); err != nil {
				t.Fatal(err)
			}
			if len(g.r.got) != 1 || len(w.rows()) != 0 || g.told != 1 {
				t.Fatalf("ended %v, rows %+v, told %d", g.r.got, w.rows(), g.told)
			}
		})
	}
}

// The workspace is closed while calls are under way. What the service answers is recorded, in the order the pipeline writes it:
// for a call's tentative item, and for a renewal that made a copy under a new id. A call that hasn't asked yet is refused.
func TestLateAnswersInAClosedWorkspace(t *testing.T) {
	w := newDBWorld(t)
	ctx, con, later := t.Context(), core.ConnectionID(w.con), w.clk.Now().Add(100*24*time.Hour)
	of := func(item, call string) store.KeptPutParams {
		p := w.params(item, later)
		p.CallID = call
		return p
	}
	if err := w.s.Tentative(ctx, w.wsp, of("tentative:call_a", "call_a")); err != nil {
		t.Fatal(err)
	}
	w.keep("QOLD", w.clk.Now())
	if err := w.st.CloseWorkspace(ctx, w.wsp, 1, time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if err := w.s.Tentative(ctx, w.wsp, of("tentative:call_b", "call_b")); !store.IsDeleting(err) {
		t.Errorf("a new call's record: %v", err)
	}
	for _, c := range []struct {
		was, item, call string
		renewed         bool
	}{{"tentative:call_a", "QNEW", "call_a", false}, {"QOLD", "QCOPY", "call_c", true}} {
		w.tx(func(q *store.Queries) error {
			if c.renewed {
				if err := w.s.Renewed(ctx, q, w.wsp, con, renewOp, c.was, core.CallID(c.call)); err != nil {
					return err
				}
			}
			if err := w.s.Keep(ctx, q, of(c.item, c.call)); err != nil {
				return fmt.Errorf("%s: %w", c.item, err)
			}
			return w.s.Unkeep(ctx, q, w.wsp, con, renewOp, c.was, nil)
		})
	}
	var got []string
	for _, r := range w.rows() {
		got = append(got, r.Item)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"QCOPY", "QNEW"}) {
		t.Fatalf("recorded %v", got)
	}
}

// A person deletes a draft while a renewal is at work on it, and the workspace is closed. The record stays for the renewal: the
// database takes the copy only for a record that is there, and nothing else would tell of a copy whose renewal was cut off.
func TestADraftDeletedDuringItsRenewal(t *testing.T) {
	w := newDBWorld(t)
	ctx, con := t.Context(), core.ConnectionID(w.con)
	taken := func(item string) {
		w.tx(func(q *store.Queries) error { return w.s.Taken(ctx, q, w.wsp, con, renewOp, item, nil) })
	}
	claim := func(it store.KeptItem) {
		if ok, err := w.s.Claim(ctx, w.wsp, it, w.clk.Now().Add(5*time.Minute)); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	w.keep("QDUE", w.clk.Now().Add(-time.Minute))
	taken("QDUE") // due, and no renewal has it
	if rows := w.rows(); len(rows) != 0 {
		t.Fatalf("a deleted draft is still recorded: %+v", rows)
	}
	w.keep("QOLD", w.clk.Now().Add(-time.Minute))
	due, err := w.s.Due(ctx, w.wsp, w.clk.Now(), 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("due %v %v", due, err)
	}
	claim(due[0])
	taken("QOLD")
	if err := w.st.CloseWorkspace(ctx, w.wsp, 1, time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	taken("QOLD") // one that was under way
	w.tx(func(q *store.Queries) error {
		if err := w.s.Renewed(ctx, q, w.wsp, con, renewOp, "QOLD", "call_r"); err != nil {
			return err
		}
		p := w.params("QCOPY", w.clk.Now().Add(100*24*time.Hour))
		p.CallID = "call_r"
		if err := w.s.Keep(ctx, q, p); err != nil {
			return err
		}
		return w.s.Unkeep(ctx, q, w.wsp, con, renewOp, "QOLD", nil)
	})
	rows := w.rows()
	if len(rows) != 1 || rows[0].Item != "QCOPY" {
		t.Fatalf("recorded %+v", rows)
	}
	// One that was given up is renewed no more, so its record goes.
	claim(rows[0])
	if err := storetest.TryAdmin(t, w.db, `UPDATE kept_items SET left_code = 'transient' WHERE item = 'QCOPY'`); err != nil {
		t.Fatal(err)
	}
	taken("QCOPY")
	if rows := w.rows(); len(rows) != 0 {
		t.Fatalf("a given-up draft that was deleted is still recorded: %+v", rows)
	}
}

// Once a connection ends nothing is made at the service that would have to be ended: a renewal stops before it makes a
// copy, and a call that makes a new item before it asks the service.
func TestNothingNewOnAnEndingConnection(t *testing.T) {
	w := newDBWorld(t)
	w.keep("Q1", w.clk.Now().Add(-time.Minute))
	was := w.rows()[0].Input
	w.remove()
	con := core.ConnectionID(w.con)
	if err := w.s.Pend(t.Context(), w.wsp, con, renewOp, "Q1", was, json.RawMessage(`{"pending_at":"2027-04-13T09:00:00Z"}`)); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("a renewal that is about to make a copy: %v", err)
	}
	if err := w.s.Tentative(t.Context(), w.wsp, w.params(pipeline.TentativeItem("call_2"), w.clk.Now())); kelso.CodeOf(err) != problem.SourceForbidden {
		t.Errorf("a call that is about to make an item: %v", err)
	}
	if rows := w.rows(); len(rows) != 1 || rows[0].Item != "Q1" {
		t.Errorf("rows %+v", rows)
	}
}

// Hundreds of old stops that can't be delivered, because their broker is away or refuses them, don't keep a later one of
// another broker from being told.
func TestManyOwedStops(t *testing.T) {
	for name, away := range map[string]bool{"their broker is away": true, "their broker refuses them": false} {
		t.Run(name, func(t *testing.T) {
			w := newDBWorld(t)
			ctx, wsp, other := t.Context(), string(w.wsp), ids.New(ids.PrefixBroker)
			w.tx(func(q *store.Queries) error {
				own, err := q.BrokerGet(ctx, wsp, w.brk)
				if err != nil || len(own) != 1 {
					return fmt.Errorf("the broker: %d, %w", len(own), err)
				}
				if _, err := q.BrokerInsert(ctx, store.BrokerInsertParams{WorkspaceID: wsp, ID: other, GroupID: own[0].GroupID,
					IdentityPub: []byte{5}, SealingPub: []byte{6}, SealingPubSig: []byte{7}, Status: "active", Assurance: "none",
					Version: "v1.2.3", Sas: "cherry-banana-apple", HostClaims: json.RawMessage(`{}`), JoinTokenID: ids.New(ids.PrefixJoinToken),
					JoinGid: []byte{8}, Now: w.clk.Now()}); err != nil {
					return err
				}
				for i := range 500 {
					id := fmt.Sprintf("con_0%03d", i) // before any other, by id and by time
					if _, err := q.ConnectionInsert(ctx, store.ConnectionInsertParams{WorkspaceID: wsp, ID: id, Label: fmt.Sprintf("old-%d", i),
						Connector: "slack", ConnectorMajor: 1, Scope: "shared", BrokerGroupID: &own[0].GroupID, BrokerID: &other,
						Config: json.RawMessage(`{}`), Status: "active", Health: "ok", Origin: "tunnel", Now: w.clk.Now()}); err != nil {
						return err
					}
					if _, err := q.ConnectionStop(ctx, w.clk.Now(), wsp, id); err != nil {
						return err
					}
				}
				return nil
			})
			w.clk.Advance(time.Minute)
			w.remove()
			w.clk.Advance(2 * time.Minute)
			var told []core.ConnectionID
			k, err := keeper.New(keeper.Config{Items: w.s, Renewer: &dbRenewer{w: w, got: map[string]int{}}, Lineage: lineage{}, Clock: w.clk,
				InUse: core.AlwaysInUse, MayEnd: core.AlwaysInUse, MayKeep: core.AlwaysUsable,
				Connected: func(core.WorkspaceID) []core.BrokerID {
					if away {
						return []core.BrokerID{core.BrokerID(w.brk)}
					}
					return []core.BrokerID{core.BrokerID(w.brk), core.BrokerID(other)}
				},
				TellBroker: func(_ context.Context, _ core.WorkspaceID, con core.ConnectionID) bool {
					if string(con) != w.con {
						return false
					}
					told = append(told, con)
					return true
				}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := k.Sweep(ctx, w.wsp); err != nil || len(told) != 1 {
				t.Fatalf("told %v, %v", told, err)
			}
		})
	}
}

// Only the stop that ended a connection waits for its items. One somebody made before it, or makes after it, does not; an
// ordinary disabling never does, and ends nothing.
func TestWhichStopIsHeld(t *testing.T) {
	stop := func(w *dbWorld) {
		w.tx(func(q *store.Queries) error {
			_, err := q.ConnectionStop(w.t.Context(), w.clk.Now(), string(w.wsp), w.con)
			return err
		})
	}
	for name, c := range map[string]struct {
		run          func(w *dbWorld)
		held, ending bool
	}{
		"disabled":               {stop, false, false},
		"removed":                {(*dbWorld).remove, true, true},
		"disabled, then removed": {func(w *dbWorld) { stop(w); w.remove() }, false, true},
		"removed, then disabled": {func(w *dbWorld) { w.remove(); stop(w) }, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newDBWorld(t)
			w.keep("Q1", w.clk.Now().Add(24*time.Hour))
			c.run(w)
			if got := w.held(); got != c.held {
				t.Errorf("held %v", got)
			}
			ending, err := w.s.Ending(t.Context(), w.wsp)
			if err != nil || (len(ending) == 1) != c.ending {
				t.Errorf("ending %v %v", ending, err)
			}
			owed, err := w.owed(w.clk.Now())
			if err != nil || (len(owed) == 0) != c.held {
				t.Errorf("owed %v %v", owed, err)
			}
			if owed, err := w.owed(w.clk.Now().Add(-time.Second)); err != nil || len(owed) != 0 {
				t.Errorf("a stop somebody is telling the broker of: %v %v", owed, err)
			}
		})
	}
}
