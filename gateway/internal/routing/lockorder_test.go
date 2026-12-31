package routing_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// meetingLog holds a report at its first entry, which it writes with its first change stored, until the other report is
// there too or waits for a lock.
type meetingLog struct {
	fakes.AuditLog
	locks *storetest.DB
	mu    sync.Mutex
	here  int
	both  chan struct{}
}

func (l *meetingLog) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	l.mu.Lock()
	if l.here++; l.here == 2 {
		close(l.both)
	}
	l.mu.Unlock()
	blocked := make(chan struct{})
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		if l.locks.WaitBlocked(wctx) {
			close(blocked)
		}
	}()
	select {
	case <-l.both:
	case <-blocked:
	case <-ctx.Done():
		return ctx.Err()
	}
	return l.AuditLog.Append(ctx, q, e)
}

// Two gateways store a report of one broker each. The first begins with a change of one connection, the second with one of
// the other, and both name both. Locked as they come, they wait for each other and one report is lost.
func TestReportsLockConnectionsInOneOrder(t *testing.T) {
	w := newRecordWorld(t)
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	other := ids.New(ids.PrefixConnection)
	w.report(change("applied_locally", other, record(t, other)))
	log := &meetingLog{locks: storetest.Open(t, w.db.AppDSN), both: make(chan struct{})}
	reports := []*brokerv1.StateReport{
		change("applied_locally", w.con, narrowed(t, w.con)),
		change("applied_locally", other, narrowed(t, other)),
	}
	reports[0].Objects = append(reports[0].Objects, holds(other, record(t, other)).GetObjects()...)
	reports[1].Objects = append(reports[1].Objects, holds(w.con, record(t, w.con)).GetObjects()...)
	errs := make(chan error, len(reports))
	var tries atomic.Int32
	for _, r := range reports {
		go func() {
			_, err := sendReport(w.countingState(&tries).WithAudit(log), ctx, w.wsp, w.brk, 1, r)
			errs <- err
		}()
	}
	for range reports {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if n := tries.Load(); n != 2 {
		t.Errorf("two reports took %d transactions: one was ended", n)
	}
}

// A report that brings a new connection, while the broker is moved: both need the broker's row and those of its
// connections.
func TestAReportLocksItsBrokerFirst(t *testing.T) {
	w := newRecordWorld(t)
	added := ids.New(ids.PrefixConnection)
	r := change("applied_locally", w.con, narrowed(t, w.con))
	r.Changes = append(r.Changes, change("applied_locally", added, record(t, added)).GetChanges()...)
	w.against(w.brk, r, func(ctx context.Context, q *store.Queries) error {
		_, err := q.BrokerGetForUpdate(ctx, string(w.wsp), string(w.brk))
		return err
	}, func(ctx context.Context, q *store.Queries) error {
		_, err := q.ConnectionMoveWithBroker(ctx, &w.group, time.Now(), string(w.wsp), string(w.brk))
		return err
	})
}

// A move of a broker, while another transaction (a member's leaving) locks two of its connections by id.
func TestAMoveLocksConnectionsByID(t *testing.T) {
	w := newRecordWorld(t)
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	// The table has w.con first; lower than any id, the second one comes last there and first by id.
	first := "con_22222222222222222222222222"
	if err := ids.Check(ids.PrefixConnection, first); err != nil {
		t.Fatal(err)
	}
	w.report(change("applied_locally", first, record(t, first)))
	locks, moved := storetest.Open(t, w.db.AppDSN), make(chan error, 1)
	if err := w.world.st.WithWorkspace(ctx, w.wsp, func(q *store.Queries) error {
		if _, err := q.ConnectionGetForUpdate(ctx, string(w.wsp), first); err != nil {
			return err
		}
		go func() {
			moved <- w.world.st.WithWorkspace(ctx, w.wsp, func(q *store.Queries) error {
				_, err := q.ConnectionMoveWithBroker(ctx, &w.group, time.Now(), string(w.wsp), string(w.brk))
				return err
			})
		}()
		if !locks.WaitBlocked(ctx) {
			t.Error("the move didn't wait")
		}
		_, err := q.ConnectionGetForUpdate(ctx, string(w.wsp), w.con)
		return err
	}); err != nil {
		t.Errorf("the other transaction: %v", err)
	}
	if err := <-moved; err != nil {
		t.Errorf("the move: %v", err)
	}
}

// against runs a report while a transaction that has done first waits for it, and then does second.
func (w *recordWorld) against(brk core.BrokerID, r *brokerv1.StateReport, first, second func(ctx context.Context, q *store.Queries) error) {
	w.t.Helper()
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	locks, stored := storetest.Open(w.t, w.db.AppDSN), make(chan error, 1)
	var tries atomic.Int32
	st := w.countingState(&tries)
	if err := w.world.st.WithWorkspace(ctx, w.wsp, func(q *store.Queries) error {
		if err := first(ctx, q); err != nil {
			return err
		}
		go func() {
			_, err := sendReport(st, ctx, w.wsp, brk, 1, r)
			stored <- err
		}()
		if !locks.WaitBlocked(ctx) {
			w.t.Error("the report didn't wait")
		}
		return second(ctx, q)
	}); err != nil {
		w.t.Errorf("the other transaction: %v", err)
	}
	if err := <-stored; err != nil {
		w.t.Errorf("the report: %v", err)
	}
	if n := tries.Load(); n != 1 {
		w.t.Errorf("the report took %d transactions: the first was ended", n)
	}
}

// countingState is a State that counts its transactions.
func (w *recordWorld) countingState(n *atomic.Int32) *routing.State {
	return routing.NewState(func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		n.Add(1)
		return w.world.st.WithWorkspace(ctx, wsp, fn)
	}, nil)
}

// personal is record as owner's own.
func personal(t *testing.T, id string, owner string) []byte {
	t.Helper()
	rec, err := brokerlocal.DecodeRecord(record(t, id))
	if err != nil {
		t.Fatal(err)
	}
	rec.Scope, rec.Owner = "personal", owner
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

func (w *recordWorld) user() (id string) {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		us, err := q.TeamListUsers(w.ctx, string(w.wsp), "", 1)
		if err == nil {
			id = us[0].ID
		}
		return err
	})
	return id
}

// A member leaves, which locks their row and then their connections, while a report has one of these and adds another.
func TestAReportLocksOwnersBeforeConnections(t *testing.T) {
	w := newRecordWorld(t)
	owner, added := w.user(), ids.New(ids.PrefixConnection)
	r := change("applied_locally", added, personal(t, added, owner))
	r.Objects = append(r.Objects, holds(w.con, w.original).GetObjects()...)
	w.against(w.brk, r, func(ctx context.Context, q *store.Queries) error {
		_, err := q.TeamLockUser(ctx, string(w.wsp), owner)
		return err
	}, func(ctx context.Context, q *store.Queries) error {
		_, err := q.MemberDisableConnection(ctx, time.Now(), string(w.wsp), w.con)
		return err
	})
}

// A broker is moved to the group of another one, whose report adds a connection and names one that the moved broker holds.
func TestAReportLocksItsGroupBeforeConnections(t *testing.T) {
	w := newRecordWorld(t)
	added := ids.New(ids.PrefixConnection)
	r := change("applied_locally", added, record(t, added))
	r.Credentials = []*brokerv1.CredentialSlotState{{ConnectionId: w.con, Slot: brokerlocal.SlotDefault}}
	w.against(core.BrokerID(w.broker()), r, func(ctx context.Context, q *store.Queries) error {
		_, err := q.BrokerGroupGetForUpdate(ctx, string(w.wsp), w.group)
		return err
	}, func(ctx context.Context, q *store.Queries) error {
		_, err := q.ConnectionMoveWithBroker(ctx, &w.group, time.Now(), string(w.wsp), string(w.brk))
		return err
	})
}

// A report that begins with the higher of two ids, while another transaction (the sweep, a leave, a move) locks them by id.
func TestAReportLocksConnectionsByID(t *testing.T) {
	w := newRecordWorld(t)
	const low = "con_22222222222222222222222222"
	w.report(change("applied_locally", low, record(t, low)))
	r := change("applied_locally", w.con, narrowed(t, w.con))
	r.Objects = append(r.Objects, holds(low, record(t, low)).GetObjects()...)
	lock := func(con string) func(ctx context.Context, q *store.Queries) error {
		return func(ctx context.Context, q *store.Queries) error {
			_, err := q.ConnectionGetForUpdate(ctx, string(w.wsp), con)
			return err
		}
	}
	w.against(w.brk, r, lock(low), lock(w.con))
}

// addition is a report with new connections under these labels, and their ids.
func addition(t *testing.T, labels ...string) (*brokerv1.StateReport, []string) {
	t.Helper()
	r, cons := &brokerv1.StateReport{}, []string(nil)
	for _, label := range labels {
		con := ids.New(ids.PrefixConnection)
		c := change("applied_locally", con, record(t, con)).GetChanges()[0]
		c.Label = label
		r.Changes, cons = append(r.Changes, c), append(cons, con)
	}
	return r, cons
}

// takes has another broker add a connection with this label.
func (w *recordWorld) takes(ctx context.Context, q *store.Queries, brk, label string) error {
	_, err := q.ConnectionInsert(ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: ids.New(ids.PrefixConnection),
		Label: label, Connector: "github", ConnectorMajor: 1, Scope: "shared", BrokerGroupID: &w.group, BrokerID: &brk,
		Config: []byte(`{}`), Status: "pending", Health: "unknown", Origin: "local", Now: time.Now()})
	return err
}

func (w *recordWorld) wantAll(cons []string) {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		for i, con := range cons {
			if rows, err := q.ConnectionGet(w.ctx, string(w.wsp), con); err != nil || len(rows) != 1 {
				w.t.Errorf("the new connection %d is missing, %v", i, err)
			}
		}
		return nil
	})
}

// Two brokers add connections with the same labels in opposite orders. No order of locks covers that, so Postgres ends one
// of the transactions. If that is the report's, it is stored once more, with the changes after the one that failed: the
// broker doesn't name the connections again.
func TestAReportEndedByADeadlockIsStoredAgain(t *testing.T) {
	w := newRecordWorld(t)
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	var tries atomic.Int32
	st := w.countingState(&tries)
	locks, other := storetest.Open(t, w.db.AppDSN), string(w.broker())
	// Postgres ends the one that finds the deadlock, mostly the one that waited first. Again until that was the report.
	for n := 0; tries.Load() < 2; n++ {
		tries.Store(0)
		a, b := fmt.Sprintf("a%d", n), fmt.Sprintf("b%d", n)
		r, cons := addition(t, b, a, fmt.Sprintf("c%d", n), fmt.Sprintf("d%d", n))
		stored := make(chan error, 1)
		if err := w.world.st.WithWorkspace(ctx, w.wsp, func(q *store.Queries) error {
			if err := w.takes(ctx, q, other, a); err != nil {
				return err
			}
			go func() {
				_, err := sendReport(st, ctx, w.wsp, w.brk, 1, r)
				stored <- err
			}()
			if !locks.WaitBlocked(ctx) {
				t.Error("the report didn't wait")
			}
			return w.takes(ctx, q, other, b)
		}); err != nil && !store.IsDeadlock(err) {
			t.Fatal(err)
		}
		if err := <-stored; err != nil {
			t.Fatalf("the report: %v", err)
		}
		w.wantAll(cons)
	}
}

// whileTaken has st store r while another broker's new connection takes the label that r waits for.
func (w *recordWorld) whileTaken(ctx context.Context, label string, st *routing.State, r *brokerv1.StateReport) {
	w.t.Helper()
	locks, other, stored := storetest.Open(w.t, w.db.AppDSN), string(w.broker()), make(chan error, 1)
	if err := w.world.st.WithWorkspace(ctx, w.wsp, func(q *store.Queries) error {
		if err := w.takes(ctx, q, other, label); err != nil {
			return err
		}
		go func() {
			_, err := sendReport(st, ctx, w.wsp, w.brk, 1, r)
			stored <- err
		}()
		if !locks.WaitBlocked(ctx) {
			w.t.Error("the report didn't wait")
		}
		return nil
	}); err != nil {
		w.t.Fatal(err)
	}
	if err := <-stored; err != nil {
		w.t.Fatalf("the report: %v", err)
	}
}

// Another broker's connection takes the label of a report's first new connection after the report looked: the report is
// stored once more, and that connection gets its id for a label.
func TestAReportWhoseLabelIsTakenIsStoredAgain(t *testing.T) {
	w := newRecordWorld(t)
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	var tries atomic.Int32
	st := w.countingState(&tries)
	r, cons := addition(t, "taken", "second", "third")
	w.whileTaken(ctx, "taken", st, r)
	if n := tries.Load(); n != 2 {
		t.Errorf("%d transactions, want 2", n)
	}
	w.wantAll(cons)
	w.q(func(q *store.Queries) error {
		if rows, err := q.ConnectionGet(ctx, string(w.wsp), cons[0]); err != nil || len(rows) == 1 && rows[0].Label != cons[0] {
			t.Errorf("label %q, %v", rows[0].Label, err)
		}
		return nil
	})
}

// The second try loses its next label the same way: one more try is not enough for a report with several new connections.
func TestAReportIsStoredAfterTwoCollisions(t *testing.T) {
	w := newRecordWorld(t)
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	locks, other := storetest.Open(t, w.db.AppDSN), string(w.broker())
	var tries atomic.Int32
	st := routing.NewState(func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		if tries.Add(1) != 2 {
			return w.world.st.WithWorkspace(ctx, wsp, fn)
		}
		second := make(chan error, 1)
		if err := w.world.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			if err := w.takes(ctx, q, other, "second"); err != nil {
				return err
			}
			go func() { second <- w.world.st.WithWorkspace(ctx, wsp, fn) }()
			if !locks.WaitBlocked(ctx) {
				t.Error("the second try didn't wait")
			}
			return nil
		}); err != nil {
			return err
		}
		return <-second
	}, nil)
	r, cons := addition(t, "first", "second", "third")
	w.whileTaken(ctx, "first", st, r)
	if n := tries.Load(); n != 3 {
		t.Errorf("%d transactions, want 3", n)
	}
	w.wantAll(cons)
}

// Another gateway stores a newer report between the two tries of an older one: the second try leaves its record alone.
func TestASecondTryDoesNotUndoANewerReport(t *testing.T) {
	w := newRecordWorld(t)
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	narrow := narrowed(t, w.con)
	var tries atomic.Int32
	st := routing.NewState(func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		if tries.Add(1) == 2 {
			if _, err := sendReport(w.st, ctx, wsp, w.brk, 1, at(7, change("applied_locally", w.con, narrow))); err != nil {
				return err
			}
		}
		return w.world.st.WithWorkspace(ctx, wsp, fn)
	}, nil)
	r, cons := addition(t, "taken")
	older := change("applied_locally", w.con, w.original)
	r.Changes, r.Objects = append(r.Changes, older.GetChanges()...), older.GetObjects()
	w.whileTaken(ctx, "taken", st, at(6, r))
	if n := tries.Load(); n != 2 {
		t.Errorf("%d transactions, want 2", n)
	}
	w.wantAll(cons)
	w.wantRecord("after the second try", narrow)
	if n := w.row().RecordRevision; n != 7 {
		t.Errorf("revision %d, want 7", n)
	}
}

// Only what another transaction can have caused is tried again, and not for ever: a tunnel handles one frame at a time, so
// a collision that lasted would hold up everything its broker sends.
func TestHowOftenAReportIsStored(t *testing.T) {
	con := ids.New(ids.PrefixConnection)
	obj := record(t, con)
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"deadlock":         {storetest.PostgresError("40P01"), 5},
		"unique violation": {storetest.PostgresError("23505"), 5},
		"check violation":  {storetest.PostgresError("23514"), 1},
		"another error":    {errors.New("the database is away"), 1},
	} {
		tries := 0
		st := routing.NewState(func(context.Context, core.WorkspaceID, func(*store.Queries) error) error {
			if tries++; tries > 100 {
				t.Fatalf("%s: no end", name)
			}
			return tc.err
		}, nil)
		if _, err := st.BrokerState(t.Context(), "wsp_a", "brk_a", 1, change("applied_locally", con, obj)); !errors.Is(err, tc.err) || tries != tc.want {
			t.Errorf("%s: a report has %d tries, want %d: %v", name, tries, tc.want, err)
		}
		tries = 0
		if _, err := st.BrokerRecord(t.Context(), "wsp_a", "brk_a", con, obj, core.PlaceOf(1, 1)); !errors.Is(err, tc.err) || tries != tc.want {
			t.Errorf("%s: an answer has %d tries, want %d: %v", name, tries, tc.want, err)
		}
	}
}
