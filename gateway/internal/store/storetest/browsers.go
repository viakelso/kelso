package storetest

import (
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
