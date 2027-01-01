package testkit_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"pgregory.net/rapid"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
)

func TestClock(t *testing.T) {
	c := testkit.NewClock(time.Time{})
	if !c.Now().Equal(testkit.Epoch) {
		t.Fatal(c.Now())
	}
	if got := c.Advance(time.Minute); !got.Equal(testkit.Epoch.Add(time.Minute)) || !c.Now().Equal(got) {
		t.Fatal(got)
	}
}

func TestGolden(t *testing.T) {
	dir := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	t.Setenv(testkit.EnvUpdateGolden, "1")
	testkit.GoldenJSON(t, "x", map[string]any{"b": 1, "a": "<&>"})
	b, err := os.ReadFile(filepath.Join("testdata", "x.golden"))
	if err != nil || string(b) != "{\n  \"a\": \"<&>\",\n  \"b\": 1\n}\n" {
		t.Fatalf("%q %v", b, err)
	}
	t.Setenv(testkit.EnvUpdateGolden, "")
	testkit.GoldenJSON(t, "x", map[string]any{"a": "<&>", "b": 1})
}

// Any canary embedded in arbitrary text is found, and text without the marker yields nothing.
func TestCanaryFindProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		name := rapid.StringMatching(`[a-z0-9-]{1,12}`).Draw(t, "name")
		kind := rapid.IntRange(0, 4).Draw(t, "kind")
		secret := []func(string) string{canary.New, canary.GitHubPAT, canary.SlackBot, canary.GoogleAccess, canary.Refresh}[kind](name)
		pre := rapid.StringMatching(`[ \n:"=]{0,3}[ -~]{0,20}[ \n:"=]`).Draw(t, "pre")
		post := rapid.StringMatching(`[ \n",;][ -~]{0,20}`).Draw(t, "post")
		if strings.Contains(pre+post, canary.Marker) {
			t.Skip()
		}
		got := canary.Find(pre + secret + post)
		if len(got) != 1 || got[0] != secret {
			t.Fatalf("Find(%q) = %q, want %q", pre+secret+post, got, secret)
		}
		if canary.Find(pre+post) != nil {
			t.Fatal("false positive")
		}
	})
}

// NewDB gives each test its own schema, and kelso_app sees no row of a forced-RLS table without kelso.workspace.
func TestNewDB(t *testing.T) {
	migrations := fstest.MapFS{
		"0001_t.sql": {Data: []byte(`-- +goose Up
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kelso_app') THEN CREATE ROLE kelso_app NOLOGIN NOBYPASSRLS; END IF;
  EXECUTE format('GRANT USAGE ON SCHEMA %I TO kelso_app', current_schema());
END $$;
CREATE TABLE things (workspace_id text NOT NULL, v text NOT NULL);
ALTER TABLE things ENABLE ROW LEVEL SECURITY;
ALTER TABLE things FORCE ROW LEVEL SECURITY;
CREATE POLICY p ON things USING (workspace_id = current_setting('kelso.workspace', true));
GRANT SELECT ON things TO kelso_app;
-- +goose Down
DROP TABLE things;
`)},
	}
	db := testkit.NewDB(t, migrations)
	ctx := context.Background()
	if err := testkit.Seed(ctx, db.Admin, fstest.MapFS{"seed.sql": {Data: []byte(`-- +goose Up
INSERT INTO things VALUES ('wsp_a', 'x')`)}}); err != nil {
		t.Fatal(err)
	}
	var user, schema string
	var n int
	if err := db.App.QueryRow(ctx, "SELECT current_user, current_schema(), (SELECT count(*) FROM things)").Scan(&user, &schema, &n); err != nil {
		t.Fatal(err)
	}
	if user != testkit.AppRole || schema != db.Schema || n != 0 {
		t.Fatalf("user %s schema %s rows %d", user, schema, n)
	}
	tx, err := db.App.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := tx.QueryRow(ctx, "SELECT set_config('kelso.workspace', 'wsp_a', true), (SELECT count(*) FROM things)").Scan(new(string), &n); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM things").Scan(&n); err != nil || n != 1 {
		t.Fatalf("with workspace: %d %v", n, err)
	}
}

// The migrations run as the owner a real install uses, not as the superuser: forced row-level security applies to
// them, so a data change that doesn't lift FORCE sees no row here as it sees none on a real install.
func TestNewDBMigratesAsOwner(t *testing.T) {
	migrations := fstest.MapFS{
		"0001_t.sql": {Data: []byte(`-- +goose Up
CREATE TABLE things (workspace_id text NOT NULL, v text NOT NULL);
ALTER TABLE things ENABLE ROW LEVEL SECURITY;
ALTER TABLE things FORCE ROW LEVEL SECURITY;
CREATE POLICY p ON things USING (workspace_id = current_setting('kelso.workspace', true));
CREATE TABLE who (role text NOT NULL, super boolean NOT NULL, bypass boolean NOT NULL);
INSERT INTO who SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user;
-- +goose Down
`)},
	}
	db := testkit.NewDB(t, migrations)
	ctx := context.Background()
	var role, owner string
	var super, bypass bool
	if err := db.Admin.QueryRow(ctx, `SELECT role, super, bypass, (SELECT tableowner FROM pg_tables WHERE schemaname = $1 AND tablename = 'things') FROM who`,
		db.Schema).Scan(&role, &super, &bypass, &owner); err != nil {
		t.Fatal(err)
	}
	if role != testkit.OwnerRole || super || bypass || owner != testkit.OwnerRole {
		t.Fatalf("migrated as %s (superuser %v, bypassrls %v), table owner %s", role, super, bypass, owner)
	}
	if err := testkit.Seed(ctx, db.Admin, fstest.MapFS{"seed.sql": {Data: []byte(`-- +goose Up
INSERT INTO things VALUES ('wsp_a', 'x')`)}}); err != nil {
		t.Fatal(err)
	}
	upd := fstest.MapFS{"0002_t.sql": {Data: []byte("-- +goose Up\nCREATE TABLE n AS SELECT count(*) AS n FROM things;\n")}}
	if err := testkit.Migrate(ctx, db.Admin, upd); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.Admin.QueryRow(ctx, `SELECT n FROM n`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a migration read %d rows of a forced-RLS table without a workspace (%v), want 0", n, err)
	}
}
