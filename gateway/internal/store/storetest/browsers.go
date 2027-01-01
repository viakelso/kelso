package storetest

import (
	"context"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// SeedBrowserHost adds an active browser host to a workspace and returns its id.
func SeedBrowserHost(t testing.TB, db *testkit.DB, wsp ids.WorkspaceID, name string) string {
	t.Helper()
	id := ids.New(ids.PrefixBrowserHost)
	if _, err := db.Admin.Exec(t.Context(), `INSERT INTO browser_hosts (workspace_id, id, name) VALUES ($1, $2, $3)`, string(wsp), id, name); err != nil {
		t.Fatal(err)
	}
	return id
}

// SeedProvidedProfile adds the connection of a shared browser profile at a provider, which is a connection too, and returns its id.
func SeedProvidedProfile(t testing.TB, db *testkit.DB, wsp ids.WorkspaceID, provider string) string {
	t.Helper()
	id := ids.New(ids.PrefixConnection)
	if _, err := db.Admin.Exec(t.Context(), `INSERT INTO connections (workspace_id, id, label, connector, connector_major, scope, status, origin, browser_provider_id)
		VALUES ($1, $2, 'provided', 'browser', 1, 'shared', 'active', 'tunnel', $3)`, string(wsp), id, provider); err != nil {
		t.Fatal(err)
	}
	return id
}

// SeedBrowserRun adds a browser that runs at a provider in a workspace, with the provider's connection, and returns its id.
func SeedBrowserRun(t testing.TB, db *testkit.DB, wsp ids.WorkspaceID, root string) string {
	t.Helper()
	group, provider, id := ids.New(ids.PrefixBrokerGroup), ids.New(ids.PrefixConnection), ids.New(ids.PrefixBrowserRun)
	for _, st := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, 'browsers')`, []any{string(wsp), group}},
		{`INSERT INTO connections (workspace_id, id, label, connector, connector_major, scope, status, origin, broker_group_id)
			VALUES ($1, $2, 'acme', 'acme', 1, 'shared', 'active', 'tunnel', $3)`, []any{string(wsp), provider, group}},
		{`INSERT INTO browser_runs (workspace_id, id, provider_id, root, external_id, state, holds, sent_at)
			VALUES ($1, $2, $3, $4, 'there', 'ending', false, now())`, []any{string(wsp), id, provider, root}},
	} {
		if _, err := db.Admin.Exec(t.Context(), st.sql, st.args...); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// SeedBrowserWorkers makes three of kelso's own workers: brh_lost with the profiles "shop" and "bank" and brh_other with "mail", of
// which nobody can tell whether a browser runs there, and brh_idle with "news", which has none.
func SeedBrowserWorkers(t testing.TB, db *testkit.DB, wsp ids.WorkspaceID) {
	t.Helper()
	for _, sql := range []string{
		`INSERT INTO browser_hosts (workspace_id, id, name) VALUES ($1, 'brh_lost', 'den'), ($1, 'brh_other', 'attic'), ($1, 'brh_idle', 'cellar')`,
		`INSERT INTO connections (workspace_id, id, label, connector, connector_major, browser_host_id, status, origin) VALUES
			($1, 'con_a', 'shop', 'browser', 1, 'brh_lost', 'active', 'tunnel'), ($1, 'con_b', 'bank', 'browser', 1, 'brh_lost', 'active', 'tunnel'),
			($1, 'con_c', 'mail', 'browser', 1, 'brh_other', 'active', 'tunnel'), ($1, 'con_d', 'news', 'browser', 1, 'brh_idle', 'active', 'tunnel')`,
		`INSERT INTO browser_profiles (workspace_id, connection_id, hosts, max_file_bytes, uncertain_since) VALUES
			($1, 'con_a', '{a.example}', 0, now()), ($1, 'con_b', '{b.example}', 0, now()), ($1, 'con_c', '{c.example}', 0, now()),
			($1, 'con_d', '{d.example}', 0, NULL)`,
	} {
		if _, err := db.Admin.Exec(t.Context(), sql, string(wsp)); err != nil {
			t.Fatal(err)
		}
	}
}

// Rows is how many rows a table has, in all workspaces.
func Rows(t testing.TB, db *testkit.DB, table string) (n int) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT count(*) FROM `+pgx.Identifier{table}.Sanitize()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Column is what a query for one text column gives.
func Column(t testing.TB, db *testkit.DB, sql string, args ...any) []string {
	t.Helper()
	rows, err := db.Admin.Query(t.Context(), sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// ParentFamily is the token family that a family was made from.
func ParentFamily(t testing.TB, db *testkit.DB, family string) (parent string) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT parent_family_id FROM token_families WHERE id = $1`, family).Scan(&parent); err != nil {
		t.Fatal(err)
	}
	return parent
}

// WaitsForLock reports whether something waits for a lock in the test's database.
func WaitsForLock(t testing.TB, db *testkit.DB) bool {
	t.Helper()
	var n int
	if err := db.Admin.QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// HoldWorkspaceRow locks the row of a workspace table with this id until release, as a transaction under way would.
func HoldWorkspaceRow(t testing.TB, db *testkit.DB, table, id string) (release func()) {
	t.Helper()
	return Uncommitted(t, db, "SELECT 1 FROM "+pgx.Identifier{db.Schema, table}.Sanitize()+" WHERE id = $1 FOR UPDATE", id).Rollback
}

// OpenTx is a transaction that a test keeps open.
type OpenTx struct{ Commit, Rollback func() }

// Uncommitted runs sql in a transaction that stays open, with its locks, until the test commits or rolls it back. sql
// must change or lock a row.
func Uncommitted(t testing.TB, db *testkit.DB, sql string, args ...any) OpenTx {
	t.Helper()
	ctx := context.WithoutCancel(t.Context())
	tx, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rollback := sync.OnceFunc(func() { _ = tx.Rollback(ctx) })
	t.Cleanup(rollback)
	tag, err := tx.Exec(ctx, sql, args...)
	if err != nil || tag.RowsAffected() == 0 {
		rollback()
		t.Fatalf("%d rows: %v", tag.RowsAffected(), err)
	}
	return OpenTx{Rollback: rollback, Commit: func() {
		if err := tx.Commit(ctx); err != nil {
			t.Error(err)
		}
	}}
}

// Exec runs sql in the test's database, as somebody with all rights does, and returns why it failed.
func Exec(t testing.TB, db *testkit.DB, sql string, args ...any) error {
	t.Helper()
	_, err := db.Admin.Exec(context.WithoutCancel(t.Context()), sql, args...)
	return err
}

// Waiting is how many statements that name table wait for a lock in the test's database.
func Waiting(t testing.TB, db *testkit.DB, table string) (n int) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
		AND wait_event_type = 'Lock' AND position($1 IN query) > 0`, table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// KeyRoles are the keys that have a role (key_roles on the identity side), with their role.
func KeyRoles(t testing.TB, db *testkit.DB) map[string]string {
	t.Helper()
	rows, err := db.Admin.Query(t.Context(), `SELECT key_id, role FROM `+pgx.Identifier{db.IdentitySchema, "key_roles"}.Sanitize())
	if err != nil {
		t.Fatal(err)
	}
	type claim struct{ Key, Role string }
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[claim])
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]string{}
	for _, c := range all {
		roles[c.Key] = c.Role
	}
	return roles
}
