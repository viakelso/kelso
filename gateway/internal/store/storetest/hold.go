package storetest

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
)

// HoldRows keeps rows of a table locked until release, which leaves them as they were.
func HoldRows(t testing.TB, db *testkit.DB, table string, ids ...string) (release func()) {
	t.Helper()
	tx, err := db.Admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	tag, err := tx.Exec(t.Context(), `SELECT 1 FROM `+pgx.Identifier{table}.Sanitize()+` WHERE id = ANY($1) FOR UPDATE`, ids)
	if err != nil || tag.RowsAffected() != int64(len(ids)) {
		t.Fatalf("locked %d rows of %d: %v", tag.RowsAffected(), len(ids), err)
	}
	return func() {
		t.Helper()
		if err := tx.Rollback(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}
