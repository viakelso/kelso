package store_test

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// The update to 0051 doesn't know who read a subscription. It takes the owner's living access that was used last, so that the
// watches of one that has ended go to that: of the same person and client, and an agent's only to the agent itself.
func TestTheUpdateFindsWhoReadsASubscription(t *testing.T) {
	ctx := t.Context()
	db := emptyDB(t)
	owner := ownerPool(t, db)
	if _, err := store.Migrate(ctx, owner, migrationsBefore(t, "0051")); err != nil {
		t.Fatal(err)
	}
	const wsp = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Admin.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO workspaces (workspace_id, name, slug) VALUES ($1, 'w', 'w')`, wsp)
	for _, f := range []struct {
		id, holder, root, client string
		app, parent              any
		days                     int // since the last use
		revoked                  bool
	}{
		{id: "old", holder: "dev_a", root: "usr_a", client: "cli", days: 9},
		{id: "new", holder: "dev_b", root: "usr_a", client: "cli", days: 2},
		{id: "over", holder: "dev_c", root: "usr_a", client: "cli", days: 1, revoked: true},
		{id: "idle", holder: "dev_d", root: "usr_b", client: "cli", days: 40},
		{id: "app", holder: "usr_a", root: "usr_a", client: "app_x", app: "app_x", days: 5},
		{id: "agent", holder: "agt_a", root: "usr_a", client: "cli", days: 0},
		{id: "lent", holder: "agt_b", root: "usr_a", client: "cli", parent: "fam_new", days: 0},
	} {
		exec(`INSERT INTO token_families (workspace_id, id, principal_id, parent_family_id, root_principal_id, level, depth, dpop_jkt, refreshable, client_id, app_id)
			VALUES ($1, $2, $3, $4, $5, 'standard', 0, 'key', true, $6, $7)`, wsp, "fam_"+f.id, f.holder, f.parent, f.root, f.client, f.app)
		exec(`UPDATE token_families SET last_used_at = clock_timestamp() - make_interval(days => $2),
			revoked_at = CASE WHEN $3 THEN now() END WHERE id = $1`, "fam_"+f.id, f.days, f.revoked)
	}
	subs := []struct{ id, root, client, want string }{
		{"cli", "usr_a", "cli", "fam_new"},
		{"idle", "usr_b", "cli", ""},
		{"app", "usr_a", "app_x", "fam_app"},
		{"agent", "usr_a", "agt_a", "fam_agent"},
		{"lent", "usr_a", "agt_b", ""},
	}
	for _, s := range subs {
		exec(`INSERT INTO subscriptions (workspace_id, id, root_principal_id, client, key_wdek, key_kref) VALUES ($1, $2, $3, $4, '\x00', 'k')`,
			wsp, "sub_"+s.id, s.root, s.client)
	}
	if _, err := store.Migrate(ctx, owner, migrations.FS); err != nil {
		t.Fatal(err)
	}
	for _, s := range subs {
		var got string
		if err := db.Admin.QueryRow(ctx, `SELECT coalesce(read_by, '') FROM subscriptions WHERE id = $1`, "sub_"+s.id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != s.want {
			t.Errorf("%s: %q, want %q", s.id, got, s.want)
		}
	}
}
