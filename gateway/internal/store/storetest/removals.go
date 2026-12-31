package storetest

import (
	"testing"

	"viakelso.com/kelso/conformance/testkit"
)

// SetFinal records that the deletion of a workspace is final, with a record of its own if there is none, and returns what takes
// the record away.
func SetFinal(t testing.TB, db *testkit.DB, wsp string) (undo func()) {
	t.Helper()
	table := identityTable(db, "workspace_removals")
	execAdmin(t, db, `INSERT INTO `+table+` (workspace_id, generation, state, asked_by, closed_at, rows_after, log_after, final_at)
		VALUES ($1, 1, 'closed', 'test', now(), now(), now(), now())
		ON CONFLICT (workspace_id) DO UPDATE SET final_at = now()`, wsp)
	return func() {
		t.Helper()
		execAdmin(t, db, `DELETE FROM `+table+` WHERE workspace_id = $1`, wsp)
	}
}
