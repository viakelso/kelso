package testkit

import (
	"context"
	"crypto/rand"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"
)

// identityMigration creates an identity schema the way the gateway's migrations do. Its text is unique, so its
// template isn't built yet.
func identityMigration(t *testing.T) fstest.MapFS {
	t.Helper()
	m := fstest.MapFS{"0001_t.sql": {Data: []byte("-- +goose Up\n-- " + rand.Text() + `
CREATE TABLE things (v text);
DO $$ DECLARE ids text := current_schema() || '_identity';
BEGIN
  EXECUTE format('CREATE SCHEMA %I', ids);
  EXECUTE format('CREATE TABLE %I.accounts (v text)', ids);
  EXECUTE format('GRANT USAGE ON SCHEMA %1$I TO %1$I', ids);
  EXECUTE format('GRANT SELECT ON %1$I.accounts TO %1$I', ids);
END $$;
`)}}
	dropTemplate(t, m)
	return m
}

func adminConn(t *testing.T) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), adminDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func dropTemplate(t *testing.T, m fstest.MapFS) {
	t.Helper()
	tmpl, err := templateFor(m)
	if err != nil {
		t.Fatal(err)
	}
	conn := adminConn(t)
	t.Cleanup(func() {
		for _, q := range []string{"DROP DATABASE IF EXISTS " + tmpl.database, "DROP ROLE IF EXISTS " + IdentityRoleOf(tmpl.schema)} {
			if _, err := conn.Exec(context.Background(), q); err != nil {
				t.Error(err) // a clone still depends on the template's role
			}
		}
	})
}

// A changed, renamed or added migration gets another template: a test never runs on the schema of an older one.
func TestTemplateNameFollowsTheMigrations(t *testing.T) {
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	seen := map[string]int{}
	for i, m := range []fstest.MapFS{
		{"0001_a.sql": file("SELECT 1;")},
		{"0001_a.sql": file("SELECT 2;")},
		{"0001_b.sql": file("SELECT 1;")},
		{"0001_a.sql": file("SELECT 1;"), "0002_b.sql": file("")},
	} {
		tmpl, err := templateFor(m)
		if err != nil {
			t.Fatal(err)
		}
		if j, ok := seen[tmpl.database]; ok {
			t.Errorf("migrations %d and %d share the template %s", j, i, tmpl.database)
		}
		seen[tmpl.database] = i
	}
}

// Test processes start at once and all need the template: one builds it, also when an earlier builder was killed
// halfway, and none sees it half-built.
func TestConcurrentClonesOfANewTemplate(t *testing.T) {
	m := identityMigration(t)
	ctx := context.Background()
	tmpl, err := templateFor(m)
	if err != nil {
		t.Fatal(err)
	}
	conn := adminConn(t)
	for _, q := range []string{"CREATE DATABASE " + tmpl.database + "_build", "CREATE ROLE " + IdentityRoleOf(tmpl.schema)} {
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	dbs := make([]*DB, 8)
	errs := make([]error, len(dbs))
	var wg sync.WaitGroup
	for i := range dbs {
		wg.Go(func() {
			var drop func() error
			if dbs[i], drop, errs[i] = cloneDB(ctx, adminDSN(t), schemaName(t.Name()), m); errs[i] == nil {
				t.Cleanup(func() { _ = drop() })
			}
		})
	}
	wg.Wait()
	for i, db := range dbs {
		if errs[i] != nil {
			t.Fatalf("clone %d: %v", i, errs[i])
		}
		if _, err := db.Admin.Exec(ctx, "INSERT INTO things VALUES ('x')"); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.Admin.QueryRow(ctx, "SELECT count(*) FROM things").Scan(&n); err != nil || n != 1 {
			t.Fatalf("clone %d has %d rows (%v), want its own one", i, n, err)
		}
	}
}

// Roles are cluster-wide, so clones must not share the identity role of their template: a login of one test would
// read another's accounts, and a test that grants its role something would change every other test's.
func TestClonesHaveTheirOwnIdentityRole(t *testing.T) {
	ctx := context.Background()
	m := identityMigration(t)
	one, two := NewDB(t, m), NewDB(t, m)
	if one.IdentityRole == two.IdentityRole {
		t.Fatalf("both clones use the role %s", one.IdentityRole)
	}
	read := func(login, target *DB) error {
		t.Helper()
		u, err := url.Parse(login.IdentityDSN)
		if err != nil {
			t.Fatal(err)
		}
		u.Path = "/" + target.Schema // a clone's database is named like its schema
		conn, err := pgx.Connect(ctx, u.String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(ctx) }()
		_, err = conn.Exec(ctx, "SELECT * FROM "+pgx.Identifier{target.IdentitySchema, "accounts"}.Sanitize())
		return err
	}
	if err := read(two, two); err != nil {
		t.Errorf("a clone's identity login on its own accounts: %v", err)
	}
	if err := read(one, two); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("a clone's identity login on another's accounts: %v, want permission denied", err)
	}
	var n int
	if err := two.Admin.QueryRow(ctx, `SELECT count(*) FROM pg_roles WHERE rolname LIKE '%\_identity' AND rolname <> $1
		AND has_table_privilege(oid, $2::regclass, 'SELECT')`, two.IdentityRole,
		two.IdentitySchema+".accounts").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d other identity roles may read the clone's accounts (%v)", n, err)
	}
}

// The clone's rename knows the kinds of grants the migrations use today. A migration that grants the identity role
// something of another kind must fail the tests, not leave clones where the shared role of the template has it.
func TestCloneRefusesAGrantItCannotMove(t *testing.T) {
	m := fstest.MapFS{"0001_t.sql": {Data: []byte("-- +goose Up\n-- " + rand.Text() + `
CREATE TABLE things (v text);
DO $$ BEGIN EXECUTE format('GRANT SELECT (v) ON things TO %I', current_schema() || '_identity'); END $$;
`)}}
	dropTemplate(t, m)
	_, _, err := cloneDB(context.Background(), adminDSN(t), schemaName(t.Name()), m)
	if err == nil || !strings.Contains(err.Error(), "still refers to the template's identity role") {
		t.Fatalf("a column grant to the template's role: %v", err)
	}
}
