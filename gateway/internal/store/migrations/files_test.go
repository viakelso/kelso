package migrations_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// TestFileHandlesOneAttemptOneSuccess: the conditional updates the migration documents for file_handles allow one open
// attempt at a time, finish only the open attempt and only once, and the table's CHECKs refuse a second success
// whatever an UPDATE tries.
func TestFileHandlesOneAttemptOneSuccess(t *testing.T) {
	db := testkit.NewMigratedDB(t, migrations.FS)
	ctx := context.Background()
	const wsp = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := db.Admin.Exec(ctx, `INSERT INTO workspaces (workspace_id, name, slug) VALUES ($1, $1, replace($1, '_', '-'))`, wsp); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Admin.Exec(ctx, `INSERT INTO file_handles (workspace_id, id, call_id, chain_hash, input_sealed,
		fingerprint, policy_version, expires_at) VALUES ($1, 'fh_1', 'call_1', '\x01', '\x02', '{"size":3}', 1,
		now() + interval '10 minutes')`, wsp); err != nil {
		t.Fatal(err)
	}
	claim := func() (attempt int, ok bool) {
		err := db.Admin.QueryRow(ctx, `UPDATE file_handles SET attempts = attempts + 1, open_attempt = attempts + 1
			WHERE workspace_id = $1 AND id = 'fh_1' AND open_attempt IS NULL AND finished_at IS NULL AND attempts < 3
			AND expires_at > now() RETURNING open_attempt`, wsp).Scan(&attempt)
		return attempt, err == nil
	}
	finish := func(attempt int, outcome string) int64 {
		tag, err := db.Admin.Exec(ctx, `UPDATE file_handles SET open_attempt = NULL, outcome = $3,
			finished_at = CASE WHEN $3 = 'delivered' THEN now() END
			WHERE workspace_id = $1 AND id = 'fh_1' AND open_attempt = $2 AND finished_at IS NULL`, wsp, attempt, outcome)
		if err != nil {
			t.Fatal(err)
		}
		return tag.RowsAffected()
	}
	a1, ok := claim()
	if !ok || a1 != 1 {
		t.Fatalf("first claim: %d %v", a1, ok)
	}
	if _, ok := claim(); ok {
		t.Fatal("a second claim while attempt 1 is open")
	}
	if finish(2, "delivered") != 0 {
		t.Fatal("finished an attempt that isn't open")
	}
	if finish(a1, "failed") != 1 || finish(a1, "failed") != 0 {
		t.Fatal("attempt 1 did not finish exactly once")
	}
	a2, ok := claim()
	if !ok || a2 != 2 || finish(a2, "delivered") != 1 {
		t.Fatalf("attempt 2: %d %v", a2, ok)
	}
	if _, ok := claim(); ok {
		t.Fatal("a claim after the delivery")
	}
	// The CHECKs: a delivered handle can't be reopened, and finished_at needs outcome delivered.
	if _, err := db.Admin.Exec(ctx, `UPDATE file_handles SET open_attempt = attempts WHERE id = 'fh_1'`); err == nil {
		t.Fatal("reopened a delivered handle")
	}
	if _, err := db.Admin.Exec(ctx, `UPDATE file_handles SET outcome = 'failed' WHERE id = 'fh_1'`); err == nil {
		t.Fatal("a finished handle with outcome failed")
	}
}
