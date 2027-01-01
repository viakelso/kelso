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
	return hold(t, db, pgx.Identifier{table}, "id", ids)
}

// HoldUnreachable does so for the rows of accounts nobody can reach.
func HoldUnreachable(t testing.TB, db *testkit.DB, accounts ...string) (release func()) {
	t.Helper()
	return hold(t, db, pgx.Identifier{db.IdentitySchema, "unreachable_accounts"}, "account_id", accounts)
}

func hold(t testing.TB, db *testkit.DB, table pgx.Identifier, column string, ids []string) (release func()) {
	t.Helper()
	tx, err := db.Admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	tag, err := tx.Exec(t.Context(), `SELECT 1 FROM `+table.Sanitize()+` WHERE `+column+` = ANY($1) FOR UPDATE`, ids)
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
