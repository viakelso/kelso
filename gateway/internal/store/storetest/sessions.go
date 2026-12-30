package storetest

import (
	"testing"

	"viakelso.com/kelso/conformance/testkit"
)

// SetFamilySession puts a token family into a work session ("" for none), as no grant would.
func SetFamilySession(t testing.TB, db *testkit.DB, family, session string) {
	t.Helper()
	if _, err := db.Admin.Exec(t.Context(), `UPDATE token_families SET wsid = NULLIF($1, '') WHERE id = $2`, session, family); err != nil {
		t.Fatal(err)
	}
}
