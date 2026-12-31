package migrations_test

import (
	"context"
	"io/fs"
	"testing"
	"testing/fstest"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// TestKeyRolesOfWhatIsThere: the brokers and pools that are there when key_roles comes keep their keys. Without a claim
// a pool's or a broker's key could register as a browser host, and the broker or pool could no longer register with it.
func TestKeyRolesOfWhatIsThere(t *testing.T) {
	const file = "0062_browser_host_enrolment.sql"
	before, only := fstest.MapFS{}, fstest.MapFS{}
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		b, err := fs.ReadFile(migrations.FS, n)
		if err != nil {
			t.Fatal(err)
		}
		if n < file {
			before[n] = &fstest.MapFile{Data: b}
		}
		if n == file {
			only[n] = &fstest.MapFile{Data: b}
		}
	}
	db := testkit.NewMigratedDB(t, before)
	fx := team.New(t, db)
	home, other := fx.Workspace("home"), fx.Workspace("other")
	broker := func(wsp, id string) {
		group := team.NewID("bgr_")
		fx.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $2)`, wsp, group)
		fx.Exec(`INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, sas, join_token_id)
			VALUES ($1, $2, $3, '\x01', '\x02', '\x03', 'code', $4)`, wsp, id, group, team.NewID("join_"))
	}
	pool := func(wsp, id string) {
		fx.Exec(`INSERT INTO `+fx.Ident("broker_pools")+` (join_token_id, workspace_id, secret_hash, trust_bundle_hash, expires_at,
			status, id, identity_pub, sealing_pub, sas, created_at) VALUES ($1, $2, '\x01', '\x02', now(), 'active', $3, '\x03', '\x04', 'code', now())`,
			team.NewID("join_"), wsp, id)
	}
	twice, alone, both := team.NewID("brk_"), team.NewID("brk_"), team.NewID("brk_")
	broker(home, twice)
	broker(other, twice)
	pool(home, alone)
	pool(home, both)
	broker(other, both)

	if _, err := store.MigrateDSN(context.Background(), db.OwnerDSN, store.Options{}, only); err != nil {
		t.Fatal(err)
	}
	roles := fx.Ident("key_roles")
	for _, key := range []string{twice, alone, both} {
		if n := fx.Count(`SELECT count(*) FROM `+roles+` WHERE key_id = $1 AND role = 'broker' AND record_id = key_id`, key); n != 1 {
			t.Errorf("%s: %d claims", key, n)
		}
	}
	if n := fx.Count(`SELECT count(*) FROM ` + roles); n != 3 {
		t.Errorf("%d claims, want 3", n)
	}
	// A claim stays as it was made: the gateway may add one, and change none.
	if n := fx.Count(`SELECT count(*) FROM (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE')) p(priv)
		WHERE has_table_privilege($1, $2, p.priv)`, db.IdentityRole, roles); n != 2 {
		t.Errorf("the identity role has %d of SELECT, INSERT, UPDATE, DELETE, TRUNCATE", n)
	}
	if n := fx.Count(`SELECT count(*) FROM pg_class WHERE relname IN ('brokers', 'browser_hosts', 'workspaces')
		AND relnamespace = current_schema()::regnamespace AND NOT relforcerowsecurity`); n != 0 {
		t.Errorf("%d tables are left without forced row-level security", n)
	}
}
