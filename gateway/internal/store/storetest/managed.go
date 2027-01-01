package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// ManagingApp adds an active managing app.
func ManagingApp(t testing.TB, db *testkit.DB, app string) {
	t.Helper()
	execAdmin(t, db, `INSERT INTO `+identityTable(db, "managing_apps")+` (id, name, status, automation, mint_taint_floor, steering, scopes, connectors,
		operations, raw_http, raw_graphql, mcp_tools, loosest_read, loosest_write, loosest_outward, loosest_high_risk, users_per_hour,
		destructions_per_hour, without_grace, created_at, changed_at)
		VALUES ($1, 'Board', 'active', 'interactive', 'none', 'off', '{}', '{}', '{}', false, false, false, 'allow', 'allow', 'ask', 'ask', -1, -1, false,
			now(), now())`, app)
}

// RetiringKey retires a key of a managing app in a transaction that stays open until done is called, as package managed does:
// with the app's row held.
func RetiringKey(t testing.TB, db *testkit.DB, app, kid string) (done func()) {
	t.Helper()
	tx, err := db.Admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if _, err = tx.Exec(t.Context(), `SELECT 1 FROM `+identityTable(db, "managing_apps")+` WHERE id = $1 FOR UPDATE`, app); err == nil {
		_, err = tx.Exec(t.Context(), `UPDATE `+identityTable(db, "managing_app_keys")+` SET retired_at = now() WHERE app_id = $1 AND kid = $2`, app, kid)
	}
	if err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

// OutboxEvents are the events of the audit entries that wait on the identity side, in their order.
func OutboxEvents(t testing.TB, db *testkit.DB) []string {
	t.Helper()
	rows, err := db.Admin.Query(t.Context(), `SELECT entry->>'event' FROM `+identityTable(db, "audit_outbox")+` ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// OutboxFields are the fields of those entries that are of one event.
func OutboxFields(t testing.TB, db *testkit.DB, event string) []map[string]any {
	t.Helper()
	rows, err := db.Admin.Query(t.Context(), `SELECT entry->'fields' FROM `+identityTable(db, "audit_outbox")+` WHERE entry->>'event' = $1 ORDER BY id`, event)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[map[string]any])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Manage makes the managing app app run the workspace, on both sides, as an active one.
func Manage(t testing.TB, db *testkit.DB, wsp, app string) {
	t.Helper()
	execAdmin(t, db, `INSERT INTO workspace_manager (workspace_id, app_id) VALUES ($1, $2)`, wsp, app)
	execAdmin(t, db, `INSERT INTO `+identityTable(db, "managed_workspaces")+` (workspace_id, app_id, external_id, state, created_at, changed_at,
		policy_read, policy_write, policy_outward, policy_high_risk) VALUES ($1, $2, 'customer-' || $1, 'active', now(), now(), 'allow', 'allow', 'ask', 'ask')`, wsp, app)
}

// ConnectFor makes a connection the personal one of a managing app's user, whom it adds if they aren't there, with this account.
func ConnectFor(t testing.TB, db *testkit.DB, wsp, con, external, account string) {
	t.Helper()
	execAdmin(t, db, `INSERT INTO users (workspace_id, id, handle, display_name, external_id)
		SELECT $1, $3, $3, $3, $2 WHERE NOT EXISTS (SELECT 1 FROM users WHERE workspace_id = $1 AND external_id = $2)`, wsp, external, ids.New(ids.PrefixUser))
	adminTx(t, db, func(ctx context.Context, tx pgx.Tx) error { // past the trigger: the gateway never changes whose connection it is
		_, err := tx.Exec(ctx, `UPDATE connections SET scope = 'personal', account_id = $4, account_label = $4,
			owner_user_id = (SELECT id FROM users WHERE workspace_id = $1 AND external_id = $3) WHERE workspace_id = $1 AND id = $2`, wsp, con, external, account)
		return err
	})
}

// ForgetAccount takes the account from the connection with this label, as before its first sign-in.
func ForgetAccount(t testing.TB, db *testkit.DB, wsp, label string) {
	t.Helper()
	execAdmin(t, db, `UPDATE connections SET account_id = NULL, account_label = NULL WHERE workspace_id = $1 AND label = $2`, wsp, label)
}

// RenameUser gives a workspace's user another name of the app's, in a transaction that stays open until commit is called.
func RenameUser(t testing.TB, db *testkit.DB, wsp, from, to string) (commit func()) {
	t.Helper()
	ctx := context.Background()
	tx, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) }) // nothing to do after commit
	if _, err := tx.Exec(ctx, `UPDATE users SET external_id = $3 WHERE workspace_id = $1 AND external_id = $2`, wsp, from, to); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := tx.Commit(ctx); err != nil {
			t.Error(err)
		}
	}
}

// SetManaged changes the identity side's row of a managed workspace; set is what stands after SET.
func SetManaged(t testing.TB, db *testkit.DB, wsp, set string) {
	t.Helper()
	execAdmin(t, db, `UPDATE `+identityTable(db, "managed_workspaces")+` SET `+set+` WHERE workspace_id = $1`, wsp)
}

// CreationsDue returns how many managed workspaces that are being created the next round takes up.
func CreationsDue(t testing.TB, db *testkit.DB) (n int) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT count(*) FROM `+identityTable(db, "managed_workspaces")+`
		WHERE state = 'creating' AND next_settle < now() + interval '1 minute'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// LoseManager removes what one side knows of who runs the workspace, and returns the statement's undoing.
func LoseManager(t testing.TB, db *testkit.DB, wsp string, identity bool) (undo func()) {
	t.Helper()
	table, lost := "workspace_manager", "lost_manager"
	if identity {
		table, lost = identityTable(db, "managed_workspaces"), "lost_managed"
	}
	execAdmin(t, db, `CREATE TEMP TABLE `+lost+` AS SELECT * FROM `+table+` WHERE workspace_id = '`+wsp+`'`)
	execAdmin(t, db, `DELETE FROM `+table+` WHERE workspace_id = $1`, wsp)
	return func() {
		t.Helper()
		execAdmin(t, db, `INSERT INTO `+table+` SELECT * FROM `+lost)
		execAdmin(t, db, `DROP TABLE `+lost)
	}
}

// HideManaged takes the managed workspaces from the gateway's identity role; everything else there can still be read.
func HideManaged(t testing.TB, db *testkit.DB) (undo func()) {
	t.Helper()
	of := identityTable(db, "managed_workspaces")
	role := pgx.Identifier{db.IdentitySchema}.Sanitize()
	execAdmin(t, db, `REVOKE SELECT ON `+of+` FROM `+role)
	return func() { t.Helper(); execAdmin(t, db, `GRANT SELECT ON `+of+` TO `+role) }
}

// SetAppStatus puts every managing app in a state that this version of the schema may not know.
func SetAppStatus(t testing.TB, db *testkit.DB, status string) {
	t.Helper()
	apps := identityTable(db, "managing_apps")
	execAdmin(t, db, `ALTER TABLE `+apps+` DROP CONSTRAINT managing_apps_status_check`)
	execAdmin(t, db, `UPDATE `+apps+` SET status = $1`, status)
}

// SetFamilyKey says which act key the workspace's first families were issued with.
func SetFamilyKey(t testing.TB, db *testkit.DB, wsp, kid string) {
	t.Helper()
	execAdmin(t, db, `UPDATE token_families SET managed_kid = $2 WHERE workspace_id = $1 AND parent_family_id IS NULL`, wsp, kid)
}

// SetHistory gives one side of the database another history, as a restore of that side alone does.
func SetHistory(t testing.TB, db *testkit.DB, identity bool, history string) {
	t.Helper()
	schema := db.Schema
	if identity {
		schema = db.IdentitySchema
	}
	execAdmin(t, db, `CREATE OR REPLACE FUNCTION `+pgx.Identifier{schema, "kelso_history"}.Sanitize()+
		`() RETURNS text LANGUAGE sql STABLE AS $q$SELECT '`+history+`'::text$q$`)
}

func identityTable(db *testkit.DB, name string) string {
	return pgx.Identifier{db.IdentitySchema, name}.Sanitize()
}

func execAdmin(t testing.TB, db *testkit.DB, sql string, args ...any) {
	t.Helper()
	if _, err := db.Admin.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// HoldRemoval runs fn while the record of the workspace's deletion is locked, as a change of it does.
func HoldRemoval(ctx context.Context, idn *store.Identity, wsp core.WorkspaceID, fn func() error) error {
	return idn.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		if err := q.RemovalHold(ctx, string(wsp)); err != nil {
			return err
		}
		return fn()
	})
}

// SetManagedRestoreCutoff gives the live managed verifiers a declared restore time without changing other app state.
func SetManagedRestoreCutoff(t testing.TB, db *testkit.DB, at time.Time) {
	t.Helper()
	execAdmin(t, db, `CREATE OR REPLACE FUNCTION `+identityTable(db, "kelso_restored_at")+
		`() RETURNS timestamptz LANGUAGE sql STABLE AS $q$SELECT '`+at.UTC().Format(time.RFC3339Nano)+`'::timestamptz$q$`)
}
