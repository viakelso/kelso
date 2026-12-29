package store_test

import (
	"context"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// RootKeyUsage sees the stored keys of every workspace, which nothing else kelso_app runs does, and reports only
// counts by workspace and root reference: destroyed keys don't count. It works with the production owner, a role that
// is neither superuser nor BYPASSRLS and so is bound by FORCE like kelso_app, and leaves the table forced.
func TestRootKeyUsageAcrossWorkspaces(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 2)
	a, b := newWorkspace(), newWorkspace()
	if a > b {
		a, b = b, a
	}
	r1, r2 := `{"backend":"localfile","key_id":"key_r","version":1}`, `{"backend":"localfile","key_id":"key_r","version":2}`
	insert := func(wsp ids.WorkspaceID, purpose string, version int, root string, destroyed bool) {
		t.Helper()
		var wrapped []byte
		state := "destroyed"
		if !destroyed {
			wrapped, state = []byte("wrapped-secret"), "active"
		}
		if _, err := db.Admin.Exec(ctx, `INSERT INTO workspace_key_material (workspace_id, purpose, version, key_id, alg, wrapped,
			root_ref, state, created_at) VALUES ($1, $2, $3, 'wk_x', 'A256GCM', $4, $5, $6, now())`, wsp, purpose, version, wrapped, root, state); err != nil {
			t.Fatal(err)
		}
	}
	insert(a, "data", 1, r1, false)
	insert(a, "data", 2, r2, false)
	insert(a, "mac", 1, r2, false)
	insert(b, "data", 1, r1, false)
	insert(b, "mac", 1, r1, true) // destroyed: holds nothing

	want := []store.RootKeyUse{{string(a), r1, 1}, {string(a), r2, 2}, {string(b), r1, 1}}
	check := func(name string) {
		t.Helper()
		got, err := s.RootKeyUsage(ctx)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: usage %+v, want %+v", name, got, want)
		}
		var forced bool
		if err := db.Admin.QueryRow(ctx, `SELECT relforcerowsecurity FROM pg_class WHERE oid = 'workspace_key_material'::regclass`).Scan(&forced); err != nil || !forced {
			t.Fatalf("%s: FORCE after the call: %v %v", name, forced, err)
		}
		// kelso_app itself still sees nothing without a workspace.
		var n int
		if err := db.App.QueryRow(ctx, `SELECT count(*) FROM workspace_key_material`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: kelso_app reads %d rows without a workspace (%v)", name, n, err)
		}
	}
	check("superuser owner (the test default)")

	// The production shape: the schema's tables and functions belong to a role bound by FORCE.
	if _, err := db.Admin.Exec(ctx, `DO $$ BEGIN
		  CREATE ROLE kelso_test_key_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
		EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
		END $$`); err != nil {
		t.Fatal(err)
	}
	schema := pgx.Identifier{db.Schema}.Sanitize()
	for _, stmt := range []string{
		`GRANT USAGE ON SCHEMA ` + schema + ` TO kelso_test_key_owner`,
		`ALTER TABLE workspace_key_material OWNER TO kelso_test_key_owner`,
		`ALTER FUNCTION kelso_root_key_usage() OWNER TO kelso_test_key_owner`,
	} {
		if _, err := db.Admin.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	check("an owner bound by FORCE")

	// Only kelso_app may call it.
	var can bool
	if err := db.Admin.QueryRow(ctx, `SELECT has_function_privilege('public', 'kelso_root_key_usage()', 'EXECUTE')`).Scan(&can); err != nil || can {
		t.Fatalf("PUBLIC may execute kelso_root_key_usage: %v %v", can, err)
	}
}
