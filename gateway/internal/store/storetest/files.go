package storetest

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
)

// File downloads: seeding an approval's file step statement and searching every table for a file's bytes. Both run as
// the migrating role on the test's own schema (db.Admin), outside row-level security.

// SeedFileApproval writes approval id of workspace ten in status with one statement consumed at now (broker brk_1,
// n grants until exp), as the approvals service leaves it after the decision. Its dh is 0x0707 and its bind
// {"id":"F1"}. The rows it references (connection, family, call) are left out: the foreign keys are skipped for this
// transaction.
func SeedFileApproval(t testing.TB, db *testkit.DB, wsp, id, status string, n int, now, exp time.Time) {
	t.Helper()
	ctx := context.Background()
	err := pgx.BeginFunc(ctx, db.Admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root,
			chain, chain_hash, family_id, connection_id, op, tier, dh, bind, n, summary, policy_version, approvers, status,
			expires_at) VALUES ($1, $2, 'call_1', 'usr_a', 'usr_a', '{usr_a}', '\x00', 'fam_1', 'con_demo',
			'demo.file.download@1', 'op', '\x0707', '{"id":"F1"}', $3, 'Download F1', '\x00', '{}', $4, $5)`,
			wsp, id, n, status, exp.Add(time.Hour)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO approval_statements (workspace_id, approval_id, nonce, statement, broker_id,
			iat, exp, n, consumed_at) VALUES ($1, $2, '\x01', '\x00', 'brk_1', $3, $4, $5, $3)`, wsp, id, now, exp, n)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TablesContaining returns the tables of the test's schema with a row whose text form contains needle (the
// "no bytes stored" check: a canary file's content searched in every row).
func TablesContaining(t testing.TB, db *testkit.DB, needle string) []string {
	t.Helper()
	ctx := context.Background()
	rows, err := db.Admin.Query(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema = $1`, db.Schema)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if len(tables) == 0 {
		t.Fatal("storetest: no tables in the test schema")
	}
	var out []string
	for _, tb := range tables {
		var n int
		// A bytea column is hex in the row's text.
		q := fmt.Sprintf(`SELECT count(*) FROM %s.%s t WHERE strpos(t::text, $1) > 0
			OR strpos(t::text, encode(convert_to($1, 'UTF8'), 'hex')) > 0`, db.QuotedSchema(),
			pgx.Identifier{tb}.Sanitize())
		if err := db.Admin.QueryRow(ctx, q, needle).Scan(&n); err != nil {
			t.Fatalf("%s: %v", tb, err)
		}
		if n > 0 {
			out = append(out, tb)
		}
	}
	return out
}
