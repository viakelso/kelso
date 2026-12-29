package storetest

import (
	"context"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
)

// ChallengesHolding counts the confirm_challenges rows of the test's schema and those whose bound_request or summary
// contains needle (the "no secret stored" check of a step-up's write-only values). It reads as the migrating role (db.Admin),
// outside row-level security.
func ChallengesHolding(t testing.TB, db *testkit.DB, needle string) (rows, holding int) {
	t.Helper()
	err := db.Admin.QueryRow(context.Background(), `SELECT count(*),
		count(*) FILTER (WHERE position(convert_to($1, 'UTF8') in bound_request) > 0 OR strpos(summary, $1) > 0)
		FROM confirm_challenges`,
		needle).Scan(&rows, &holding)
	if err != nil {
		t.Fatal(err)
	}
	return rows, holding
}
