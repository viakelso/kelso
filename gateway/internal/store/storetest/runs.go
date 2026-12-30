package storetest

import (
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
