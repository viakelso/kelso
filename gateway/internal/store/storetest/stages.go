package storetest

import (
	"context"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
)

// Staged uploads: tampering with a stage's rows the way a database attacker could, and counting what is left. Both run
// as the migrating role on the test's own schema (db.Admin), outside row-level security.

// TamperStages runs one statement on file_stages or file_stage_chunks.
func TamperStages(t testing.TB, db *testkit.DB, stmt string) {
	t.Helper()
	if _, err := db.Admin.Exec(context.Background(), stmt); err != nil {
		t.Fatal(err)
	}
}

// StageRows counts the rows of file_stages (chunks false) or file_stage_chunks (chunks true), in any workspace.
func StageRows(t testing.TB, db *testkit.DB, chunks bool, status string) int {
	t.Helper()
	q := `SELECT count(*) FROM file_stages WHERE $1 = '' OR status = $1`
	if chunks {
		q = `SELECT count(*) FROM file_stage_chunks WHERE $1 = $1`
	}
	var n int
	if err := db.Admin.QueryRow(context.Background(), q, status).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
