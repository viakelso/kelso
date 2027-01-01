package migrations_test

import (
	"context"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// The migrations apply to an empty schema, and as kelso_app without kelso.workspace every table reads zero rows.
// Every table must have RLS enabled and forced, the workspace policy, and workspace_id first in its primary key.
func TestWorkspaceIsolation(t *testing.T) {
	db := testkit.NewMigratedDB(t, migrations.FS)
	ctx := context.Background()

	// Two workspaces with a user each, inserted by the owner.
	for _, wsp := range []string{"wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb"} {
		if _, err := db.Admin.Exec(ctx, `INSERT INTO workspaces (workspace_id, name, slug) VALUES ($1, $1, replace($1, '_', '-'))`, wsp); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Admin.Exec(ctx, `INSERT INTO users (workspace_id, id, handle) VALUES ($1, 'usr_aaaaaaaaaaaaaaaaaaaaaaaaaa', 'alice')`, wsp); err != nil {
			t.Fatal(err)
		}
	}

	rows, err := db.Admin.Query(ctx, `
		SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
		       EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = 'workspace_isolation'),
		       coalesce((SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
		                 WHERE i.indrelid = c.oid AND i.indisprimary), '')
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') ORDER BY c.relname`, db.Schema)
	if err != nil {
		t.Fatal(err)
	}
	type table struct {
		name               string
		rls, force, policy bool
		pkFirst            string
	}
	var tables []table
	for rows.Next() {
		var tb table
		if err := rows.Scan(&tb.name, &tb.rls, &tb.force, &tb.policy, &tb.pkFirst); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, tb)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(tables) < 30 {
		t.Fatalf("only %d tables", len(tables))
	}
	for _, tb := range tables {
		if !tb.rls || !tb.force || !tb.policy {
			t.Errorf("%s: rls=%v force=%v policy=%v", tb.name, tb.rls, tb.force, tb.policy)
		}
		if tb.pkFirst != "workspace_id" {
			t.Errorf("%s: primary key starts with %q, want workspace_id", tb.name, tb.pkFirst)
		}
		var n int
		if err := db.App.QueryRow(ctx, "SELECT count(*) FROM "+pgx.Identifier{tb.name}.Sanitize()).Scan(&n); err != nil {
			t.Errorf("%s: as kelso_app: %v", tb.name, err)
		} else if n != 0 {
			t.Errorf("%s: kelso_app without kelso.workspace reads %d rows", tb.name, n)
		}
	}

	// Positive control and WITH CHECK: with a workspace set, kelso_app sees only that workspace and can't write another's.
	tx, err := db.App.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var n int
	if err := tx.QueryRow(ctx, "SELECT set_config('kelso.workspace', 'wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa', true)").Scan(new(string)); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&n); err != nil || n != 1 {
		t.Fatalf("users with workspace set: %d %v", n, err)
	}
	if _, err := tx.Exec(ctx, "SAVEPOINT s"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO users (workspace_id, id, handle) VALUES ('wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb', 'usr_bbbbbbbbbbbbbbbbbbbbbbbbbb', 'mallory')`); err == nil {
		t.Fatal("kelso_app wrote a row of another workspace")
	}
}

// Every table with workspace_id has exactly one policy, workspace_isolation, reading kelso.workspace in both its USING
// and its WITH CHECK, with RLS forced: a second, permissive policy would widen it.
func TestOneWorkspacePolicy(t *testing.T) {
	db := testkit.NewMigratedDB(t, migrations.FS)
	rows, err := db.Admin.Query(context.Background(), `
		SELECT 'policy ' || p.polname || ' on ' || c.relname FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
		 WHERE c.relnamespace = $1::regnamespace
		   AND (p.polname <> 'workspace_isolation'
		        OR pg_get_expr(p.polqual, p.polrelid) NOT LIKE '%current_setting(''kelso.workspace''%'
		        OR pg_get_expr(p.polwithcheck, p.polrelid) NOT LIKE '%current_setting(''kelso.workspace''%')
		UNION ALL
		SELECT 'table ' || c.relname || ' without exactly one forced workspace policy' FROM pg_class c
		  JOIN pg_attribute a ON a.attrelid = c.oid
		 WHERE c.relnamespace = $1::regnamespace AND c.relkind IN ('r', 'p') AND a.attname = 'workspace_id'
		   AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity
		        OR (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) <> 1)`, db.Schema)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wrong {
		t.Error(w)
	}
}

// A workspace id has the wsp_ prefix, and a role binding covers the whole workspace unless its scope names a connection.
func TestWorkspaceIDsAndRoleScope(t *testing.T) {
	db := testkit.NewMigratedDB(t, migrations.FS)
	ctx := context.Background()
	if _, err := db.Admin.Exec(ctx, `
		INSERT INTO workspaces (workspace_id, name, slug) VALUES ('wsp_a', 'a', 'a');
		INSERT INTO users (workspace_id, id, handle) VALUES ('wsp_a', 'usr_a', 'alice');
		INSERT INTO roles (workspace_id, id, name) VALUES ('wsp_a', 'rol_a', 'owner')`); err != nil {
		t.Fatal(err)
	}
	var scope string
	if err := db.Admin.QueryRow(ctx, `INSERT INTO role_bindings (workspace_id, id, user_id, role_id)
		VALUES ('wsp_a', 'rbd_a', 'usr_a', 'rol_a') RETURNING scope`).Scan(&scope); err != nil || scope != "workspace" {
		t.Fatalf("default role scope %q, %v; want workspace", scope, err)
	}
	for _, q := range []string{
		`INSERT INTO workspaces (workspace_id, name, slug) VALUES ('usr_b', 'b', 'b')`,
		`INSERT INTO role_bindings (workspace_id, id, user_id, role_id, scope) VALUES ('wsp_a', 'rbd_b', 'usr_a', 'rol_a', 'instance')`,
	} {
		if _, err := db.Admin.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "check constraint") {
			t.Errorf("%s: %v, want a check constraint violation", q, err)
		}
	}
}

// kelso_app can't delete audit rows or rewrite an entry's commitment.
func TestAuditAppendOnly(t *testing.T) {
	db := testkit.NewMigratedDB(t, migrations.FS)
	ctx := context.Background()
	for _, q := range []string{
		"DELETE FROM audit_entries",
		"DELETE FROM audit_checkpoints",
		"DELETE FROM audit_cosignatures",
		"DELETE FROM audit_heads",
		"UPDATE audit_entries SET commit_hash = '\\x00'",
		"UPDATE audit_entries SET leaf_hash = '\\x00'",
	} {
		if _, err := db.App.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s as kelso_app: %v, want permission denied", q, err)
		}
	}
	if _, err := db.App.Exec(ctx, "UPDATE audit_entries SET seq = seq, prev_hash = prev_hash, entry = NULL, salt = NULL"); err != nil {
		t.Errorf("sequencer and pruning columns: %v", err)
	}
}

// dml finds a statement that changes rows: UPDATE ... SET, INSERT INTO, DELETE FROM, MERGE INTO or TRUNCATE,
// anywhere in a line, so a schema-qualified table, UPDATE ONLY, a statement after WITH or one built for EXECUTE
// (format('UPDATE %I SET ...')) counts too.
var dml = regexp.MustCompile(`(?i)\b(UPDATE\s+(ONLY\s+)?[\w."%$]+\s+(\w+\s+)?SET|INSERT\s+INTO|DELETE\s+FROM|MERGE\s+INTO|TRUNCATE)\b`)

// dmlUnderRLS lists the migrations that change rows without lifting FORCE, with why each is sound.
var dmlUnderRLS = map[string]string{
	"0046_workspace_deletion_begins.sql": "as 0020: every change is in a function that runs later, on the identity side",
	"0001_init.sql":                      "the one DELETE is in a trigger function, which runs as kelso_app with the workspace set",
	"0020_workspace_removal.sql": "every change is in a function that runs later, as the owner; those of the workspace's tables refuse " +
		"unless kelso.workspace is the workspace they were given, and the identity schema has no row-level security",
	"0040_removal_from_the_catalog.sql":       "as 0020: the one DELETE is in a function that runs later",
	"0045_workspace_removal_job.sql":          "as 0020: every change is in a function that runs later",
	"0067_sealed_log_content.sql":             "as 0020: the one UPDATE is in a function that runs later",
	"0074_removal_credentials.sql":            "as 0020: every change is in a function that runs later, on the identity side",
	"0079_browser_hosts_profiles_deleted.sql": "as 0074",
	"0086_workspace_removal_unsigned.sql":     "as 0020: every change is in a function that runs later",
	"0090_removal_scheduled_left.sql":         "as 0074",
	"0092_former_store_confirmations.sql":     "only identity-side rows, which have no row-level security",
	"0101_removal_service_endings.sql":        "only identity-side rows, which have no row-level security",
	"0097_removal_service_access.sql":         "only identity-side rows, which have no row-level security",
	"0096_removal_seal_confirmations.sql":     "only identity-side rows, which have no row-level security",
}

// A migration runs as the owner, under forced row-level security, with no workspace set, so a statement that reads or
// changes rows sees none: one that changes rows must lift FORCE for its transaction (ALTER TABLE ... NO FORCE ROW
// LEVEL SECURITY, then FORCE again), or be listed in dmlUnderRLS with why it is sound. A test that migrates as a
// superuser doesn't see the difference.
func TestDataMigrationsLiftForce(t *testing.T) {
	ents, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := fs.ReadFile(migrations.FS, e.Name())
		if err != nil {
			t.Fatal(err)
		}
		up := string(b)
		if i := strings.Index(up, "-- +goose Down"); i >= 0 {
			up = up[:i]
		}
		var code []string
		for _, l := range strings.Split(up, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "--") {
				code = append(code, l)
			}
		}
		up = strings.Join(code, "\n")
		_, listed := dmlUnderRLS[e.Name()]
		changes := dml.MatchString(up)
		switch {
		case changes && !listed && !strings.Contains(up, "NO FORCE ROW LEVEL SECURITY"):
			t.Errorf("%s changes rows without lifting FORCE: as the owner under forced RLS it sees none (see TestDataMigrationsLiftForce)", e.Name())
		case listed && !changes:
			t.Errorf("%s is listed in dmlUnderRLS but changes no rows", e.Name())
		}
	}
}
