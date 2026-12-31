package storetest

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
)

// AgeBrokerRuns lets d pass for the runs of every broker in db: each was last seen d earlier. Their times are the
// database's, so a test can't move them with a gateway's clock.
func AgeBrokerRuns(t *testing.T, db *testkit.DB, d time.Duration) {
	t.Helper()
	if _, err := db.Admin.Exec(t.Context(), `UPDATE broker_runs SET seen_at = seen_at - make_interval(secs => $1)`, d.Seconds()); err != nil {
		t.Fatal(err)
	}
}

// BrokerRunSeenAt is when the run that names itself runID was last seen.
func BrokerRunSeenAt(t *testing.T, db *testkit.DB, runID string) (at time.Time) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT seen_at FROM broker_runs WHERE run_id = $1`, runID).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// ChangeBrokerStatus gives the broker its new status in a transaction that stays open, its row locked, until commit is
// called.
func ChangeBrokerStatus(t testing.TB, db *testkit.DB, id, status string) (commit func()) {
	t.Helper()
	ctx := context.Background()
	tx, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) }) // nothing to do after commit
	if _, err := tx.Exec(ctx, `UPDATE brokers SET status = $2 WHERE id = $1`, id, status); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
