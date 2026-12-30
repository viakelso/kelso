package storetest

import (
	"testing"

	"viakelso.com/kelso/conformance/testkit"
)

// TryAdmin runs a statement with the rights of the schema's owner and returns what the database says to it.
func TryAdmin(t testing.TB, db *testkit.DB, stmt string) error {
	t.Helper()
	_, err := db.Admin.Exec(t.Context(), stmt)
	return err
}
