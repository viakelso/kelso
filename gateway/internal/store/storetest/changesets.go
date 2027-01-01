package storetest

import (
	"context"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
)

// SetItemPath rewrites the path of one item of a proposed change set, which no request can do.
func SetItemPath(t testing.TB, db *testkit.DB, set string, idx int, path string) {
	t.Helper()
	oneItem(t, db, `UPDATE change_set_items SET path = $3 WHERE change_set_id = $1 AND idx = $2`, set, idx, path)
}

// SetItemField rewrites one text field of an item's body.
func SetItemField(t testing.TB, db *testkit.DB, set string, idx int, field, value string) {
	t.Helper()
	oneItem(t, db, `UPDATE change_set_items SET body = jsonb_set(body, ARRAY[$3::text], to_jsonb($4::text))
		WHERE change_set_id = $1 AND idx = $2`, set, idx, field, value)
}

// oneItem fails the test unless exactly one row changed: a test on an unchanged item would prove nothing.
func oneItem(t testing.TB, db *testkit.DB, sql string, args ...any) {
	t.Helper()
	tag, err := db.Admin.Exec(context.Background(), sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	if n := tag.RowsAffected(); n != 1 {
		t.Fatalf("%d change set items changed, want 1", n)
	}
}
