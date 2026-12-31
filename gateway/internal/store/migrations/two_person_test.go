package migrations_test

import (
	"context"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgxpool"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// upgradeTo gives a database as it was before file, and what applies file to it. It runs as the schema's owner, as in an install,
// so a migration of rows that row-level security hides changes nothing.
func upgradeTo(t *testing.T, file string) (fx *team.T, upgrade func()) {
	t.Helper()
	before := fstest.MapFS{}
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if n >= file {
			continue
		}
		b, err := fs.ReadFile(migrations.FS, n)
		if err != nil {
			t.Fatal(err)
		}
		before[n] = &fstest.MapFile{Data: b}
	}
	db := testkit.NewMigratedDB(t, before)
	return team.New(t, db), func() {
		t.Helper()
		all, err := store.ParseMigrations(migrations.FS)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		owner, err := pgxpool.New(ctx, db.OwnerDSN)
		if err != nil {
			t.Fatal(err)
		}
		defer owner.Close()
		for _, m := range all {
			if m.Name == file {
				if _, err := owner.Exec(ctx, m.SQL()); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

// TestTwoPersonRuleKeptByUpgrade: a workspace whose two-person rule was in effect without being stored (two owners or
// admins) keeps it when the rule becomes a choice; one with a single admin, or with a choice of its own, is left alone.
// The migration runs as the schema's owner, as in an install, so it also fails if row-level security hides the rows.
func TestTwoPersonRuleKeptByUpgrade(t *testing.T) {
	fx, upgrade := upgradeTo(t, "0034_two_person_chosen.sql")
	want := map[string]string{}
	workspace := func(slug, settings, rule string, roles ...string) (wsp string, users []string) {
		wsp = fx.Workspace(slug)
		fx.Exec(`UPDATE workspaces SET settings = $2::jsonb WHERE workspace_id = $1`, wsp, settings)
		for i, r := range roles {
			users = append(users, fx.ManagedUser(wsp, r+string(rune('a'+i)), r))
		}
		want[wsp] = rule
		return wsp, users
	}
	workspace("two", `{"confirmations": {"method": "passkey"}}`, "on", "owner", "admin")
	workspace("alone", `{}`, "", "owner", "member")
	workspace("chosen-off", `{"team": {"two_person": "off"}}`, "off", "owner", "admin")
	workspace("chosen-on", `{"team": {"two_person": "on"}}`, "on", "owner")
	wsp, users := workspace("one-disabled", `{}`, "on", "owner", "admin")
	fx.Disable(wsp, users[1])
	wsp, users = workspace("one-left", `{}`, "", "owner", "admin")
	fx.Exec(`UPDATE users SET status = 'left' WHERE workspace_id = $1 AND id = $2`, wsp, users[1])

	upgrade()
	for wsp, rule := range want {
		if got := fx.Scalar(`SELECT coalesce(settings->'team'->>'two_person', '') FROM workspaces WHERE workspace_id = $1`, wsp); got != rule {
			t.Errorf("%s: two_person %q, want %q", fx.Scalar(`SELECT slug FROM workspaces WHERE workspace_id = $1`, wsp), got, rule)
		}
	}
	if n := fx.Count(`SELECT count(*) FROM workspaces WHERE slug = 'two' AND settings->'confirmations'->>'method' = 'passkey'`); n != 1 {
		t.Error("the workspace's other settings were lost")
	}
}
