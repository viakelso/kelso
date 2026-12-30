package storetest

import (
	"context"
	"time"
)

// WaitBlocked returns once a transaction in this test's schema waits for a lock that another one holds. A test that
// forces an interleaving goes on from there instead of sleeping. It reports whether one did within a minute.
func (d *DB) WaitBlocked(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for {
		var blocked bool
		err := d.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks w WHERE NOT w.granted AND EXISTS (
			SELECT 1 FROM pg_locks r JOIN pg_class c ON c.oid = r.relation JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE r.pid = w.pid AND n.nspname = current_schema()
			  AND r.database = (SELECT oid FROM pg_database WHERE datname = current_database())))`).Scan(&blocked)
		if err != nil {
			return false
		}
		if blocked {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
}
