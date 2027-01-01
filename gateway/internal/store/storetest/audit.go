package storetest

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
)

// Audit time filters (12 API: since, until): moving entries in time and reading the list's query plan. They run as
// the migrating role on the test's own schema (db.Admin), with the log's immutability triggers off for the writes.

// BackdateAuditEntries sets the time written (created_at) of the sequenced entries of workspace ten to at[seq].
func BackdateAuditEntries(t testing.TB, db *testkit.DB, wsp string, at map[uint64]time.Time) {
	t.Helper()
	adminTx(t, db, func(ctx context.Context, tx pgx.Tx) error {
		for seq, when := range at {
			if _, err := tx.Exec(ctx, `UPDATE audit_entries SET created_at = $3 WHERE workspace_id = $1 AND seq = $2`, wsp, seq, when); err != nil {
				return err
			}
		}
		return nil
	})
}

// SeedAuditEntries adds n sequenced call entries to workspace ten from seq first on, written step apart from start on
// (bodies, salts and hashes left empty), then refreshes the planner's statistics.
func SeedAuditEntries(t testing.TB, db *testkit.DB, wsp string, first uint64, n int, start time.Time, step time.Duration) {
	t.Helper()
	adminTx(t, db, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO audit_entries (workspace_id, id, seq, kind, commit_hash, leaf_hash, created_at, sequenced_at)
			SELECT $1, 'aud_seed' || g, $2::bigint + g, 'call', '\x00', '\x00', $3::timestamptz + g * $4::interval,
			       $3::timestamptz + g * $4::interval
			FROM generate_series(0, $5::int - 1) g`, wsp, first, start, step, n)
		return err
	})
	if _, err := db.Admin.Exec(context.Background(), `ANALYZE audit_entries`); err != nil {
		t.Fatal(err)
	}
}

// ExplainAuditRange returns the plan of the audit list's query (ListAuditEntries) for workspace ten's first page of
// the entries written in [since, until).
func ExplainAuditRange(t testing.TB, db *testkit.DB, wsp string, since, until time.Time) string {
	t.Helper()
	ctx := context.Background()
	rows, err := db.Admin.Query(ctx, `EXPLAIN SELECT * FROM audit_entries WHERE workspace_id = $1 AND seq IS NOT NULL
		AND seq > 0 AND created_at >= $2 AND created_at < $3 ORDER BY seq LIMIT 101`, wsp, since, until)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

func adminTx(t testing.TB, db *testkit.DB, fn func(ctx context.Context, tx pgx.Tx) error) {
	t.Helper()
	ctx := context.Background()
	err := pgx.BeginFunc(ctx, db.Admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		return fn(ctx, tx)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// StallAudit is StallTable for the audit log.
func StallAudit(t testing.TB, db *testkit.DB) (resume func()) {
	t.Helper()
	return StallTable(t, db, "audit_entries")
}

// StallTable makes every statement on the table wait, as a stalled database does, until the returned function is
// called (or the test ends). Other statements run on.
func StallTable(t testing.TB, db *testkit.DB, table string) (resume func()) {
	t.Helper()
	ctx := context.Background()
	tx, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	resume = sync.OnceFunc(func() { _ = tx.Rollback(ctx) })
	t.Cleanup(resume)
	if _, err := tx.Exec(ctx, "LOCK TABLE "+db.QuotedSchema()+"."+pgx.Identifier{table}.Sanitize()+" IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	return resume
}

// HoldRow makes whoever wants to lock the rows of a table with this value wait until the returned function is called. The table is
// one of the identity side.
func HoldRow(t testing.TB, db *testkit.DB, table, column, value string) (release func()) {
	t.Helper()
	ctx := context.Background()
	tx, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	release = sync.OnceFunc(func() { _ = tx.Rollback(ctx) })
	t.Cleanup(release)
	tag, err := tx.Exec(ctx, "SELECT 1 FROM "+pgx.Identifier{db.IdentitySchema, table}.Sanitize()+" WHERE "+pgx.Identifier{column}.Sanitize()+" = $1 FOR UPDATE", value)
	if err != nil || tag.RowsAffected() == 0 {
		t.Fatalf("%d rows of %s held: %v", tag.RowsAffected(), table, err)
	}
	return release
}

// LoseCheckpoints removes every stored checkpoint, as if none had been stored after it was signed.
func LoseCheckpoints(t testing.TB, db *testkit.DB) {
	t.Helper()
	adminTx(t, db, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `ALTER TABLE audit_checkpoints DISABLE TRIGGER USER; DELETE FROM audit_checkpoints; ALTER TABLE audit_checkpoints ENABLE TRIGGER USER`)
		return err
	})
}

// ChangeAuditEntry changes what the entry seq says, past the triggers that keep entries as they are, and not its hashes.
func ChangeAuditEntry(t testing.TB, db *testkit.DB, seq uint64) {
	t.Helper()
	adminTx(t, db, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE audit_entries SET body = convert_to(replace(convert_from(body, 'UTF8'), '"event":"', '"event":"x.'), 'UTF8') WHERE seq = $1`, seq)
		if err == nil && tag.RowsAffected() != 1 {
			t.Errorf("%d entries changed", tag.RowsAffected())
		}
		return err
	})
}

// LoseTreeHashes removes the stored hashes of the audit log's tree, or only the last one.
func LoseTreeHashes(t testing.TB, db *testkit.DB, last bool) {
	t.Helper()
	adminTx(t, db, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM audit_tree_hashes WHERE NOT $1 OR idx = (SELECT max(idx) FROM audit_tree_hashes)`, last)
		return err
	})
}
