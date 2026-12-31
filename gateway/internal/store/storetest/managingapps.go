package storetest

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
)

// TryAdmin runs a statement with the rights of the schema's owner and returns what the database says to it.
func TryAdmin(t testing.TB, db *testkit.DB, stmt string) error {
	t.Helper()
	_, err := db.Admin.Exec(t.Context(), stmt)
	return err
}

// Count returns how many rows a table has, of whatever workspace.
func Count(t testing.TB, db *testkit.DB, table string) (n int) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT count(*) FROM `+pgx.Identifier{table}.Sanitize()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
