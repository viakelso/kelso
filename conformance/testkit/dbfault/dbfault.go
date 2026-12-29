// Package dbfault is the database side of the end-to-end fault tests (conformance/e2e/apps): it holds a watch batch
// between its receipt and its commit, ends the backends of a killed gateway, and reads what a subscription has queued.
// It lives in testkit, the one surface besides the store that may touch SQL (gateway/internal/store/sqlguard): the
// tests call these functions, never the pools.
package dbfault

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
)

// Stall holds the event queue: an EXCLUSIVE lock on event_queue blocks a batch transaction's inserts (the batch is
// received and not yet committed, so not yet acked) and lets reads through.
type Stall struct {
	tx pgx.Tx
}

// StallIntake takes the lock.
func StallIntake(ctx context.Context, db *testkit.DB) (*Stall, error) {
	tx, err := db.Admin.Begin(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, "LOCK TABLE event_queue IN EXCLUSIVE MODE"); err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	return &Stall{tx: tx}, nil
}

// Release drops the lock; the blocked batches go on. It is safe to call more than once.
func (s *Stall) Release() {
	if s.tx != nil {
		_ = s.tx.Rollback(context.Background())
		s.tx = nil
	}
}

// Blocked returns the backends of the gateway's batch transactions that wait on the lock (none yet: empty). It finds
// them by the query text: sqlc sends each query with its "-- name: EventInsert" comment, so a rename of that query in
// gateway/internal/store (or a sqlc that drops the comment) leaves Blocked finding nothing, and the fault tests fail
// waiting for a blocked batch rather than passing vacuously.
func Blocked(ctx context.Context, db *testkit.DB) ([]int32, error) {
	rows, err := db.Admin.Query(ctx, `SELECT DISTINCT a.pid FROM pg_locks l
		JOIN pg_class c ON c.oid = l.relation JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_stat_activity a ON a.pid = l.pid
		WHERE NOT l.granted AND c.relname = 'event_queue' AND n.nspname = $1 AND a.query LIKE '%EventInsert%'`,
		db.Schema)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int32])
}

// Terminate ends backends: a killed gateway's batch transactions, so they can't commit after the lock goes.
func Terminate(ctx context.Context, db *testkit.DB, pids []int32) error {
	for _, pid := range pids {
		var ok bool
		if err := db.Admin.QueryRow(ctx, "SELECT pg_terminate_backend($1)", pid).Scan(&ok); err != nil {
			return err
		}
		if ok {
			continue
		}
		// false: the backend is gone already (fine) or wasn't signalled.
		var live bool
		if err := db.Admin.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)",
			pid).Scan(&live); err != nil {
			return err
		}
		if live {
			return fmt.Errorf("dbfault: backend %d was not terminated", pid)
		}
	}
	return nil
}

// Queued counts a subscription's queued events (acked events are deleted).
func Queued(ctx context.Context, db *testkit.DB, sub string) (int, error) {
	var n int
	err := db.Admin.QueryRow(ctx, "SELECT count(*) FROM event_queue WHERE subscription_id = $1", sub).Scan(&n)
	return n, err
}

// Batches counts the watch batches the gateway accepted for the sources of a subscription's watches. The intake
// records a batch in the transaction that queues its events, so a new row means a batch was queued (or deduped)
// in full.
func Batches(ctx context.Context, db *testkit.DB, sub string) (int, error) {
	var n int
	err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM watch_batches b
		WHERE EXISTS (SELECT 1 FROM watches w
			WHERE w.workspace_id = b.workspace_id AND w.source_id = b.source_id AND w.subscription_id = $1)`, sub).Scan(&n)
	return n, err
}

// Busy describes the database sessions that aren't idle, one line each, for a failure's diagnosis.
func Busy(ctx context.Context, db *testkit.DB) ([]string, error) {
	rows, err := db.Admin.Query(ctx, `SELECT pid, state, coalesce(wait_event_type,''), coalesce(wait_event,''),
		now() - coalesce(xact_start, now()), left(query, 160) FROM pg_stat_activity
		WHERE datname = current_database() AND pid <> pg_backend_pid() AND state <> 'idle'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var pid int32
		var state, wt, we, q string
		var age time.Duration
		if err := rows.Scan(&pid, &state, &wt, &we, &age, &q); err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("pid %d %s wait %s/%s for %v: %s", pid, state, wt, we, age, q))
	}
	return out, rows.Err()
}
