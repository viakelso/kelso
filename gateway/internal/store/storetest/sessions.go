package storetest

import (
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
)

// SetFamilySession puts a token family into a work session ("" for none), as no grant would.
func SetFamilySession(t testing.TB, db *testkit.DB, family, session string) {
	t.Helper()
	if _, err := db.Admin.Exec(t.Context(), `UPDATE token_families SET wsid = NULLIF($1, '') WHERE id = $2`, session, family); err != nil {
		t.Fatal(err)
	}
}

// EndSessionAt sets the end of a work session's lifetime.
func EndSessionAt(t testing.TB, db *testkit.DB, session string, at time.Time) {
	t.Helper()
	if _, err := db.Admin.Exec(t.Context(), `UPDATE work_sessions SET expires_at = $1 WHERE id = $2`, at, session); err != nil {
		t.Fatal(err)
	}
}

// SetSessionConf sets the confidentiality mark of a work session.
func SetSessionConf(t testing.TB, db *testkit.DB, session, conf string) {
	t.Helper()
	if _, err := db.Admin.Exec(t.Context(), `UPDATE work_sessions SET conf_max = $1 WHERE id = $2`, conf, session); err != nil {
		t.Fatal(err)
	}
}
