package store_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// open returns a migrated schema and a Store on it as kelso_app.
func open(t *testing.T, maxConns int32) (*testkit.DB, *store.Store) {
	t.Helper()
	return openOn(t, testkit.NewDB(t, migrations.FS), maxConns)
}

// openMigrated is open on a schema the migrations ran in, not a copy, for the tests of roles, grants and isolation.
// All of them are in one database, so a statement can name two.
func openMigrated(t *testing.T, maxConns int32) (*testkit.DB, *store.Store) {
	t.Helper()
	return openOn(t, testkit.NewMigratedDB(t, migrations.FS), maxConns)
}

func openOn(t *testing.T, db *testkit.DB, maxConns int32) (*testkit.DB, *store.Store) {
	t.Helper()
	s, err := store.Open(context.Background(), db.AppDSN, store.Options{MaxConns: maxConns})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return db, s
}

func newWorkspace() ids.WorkspaceID { return ids.WorkspaceID(ids.New(ids.PrefixWorkspace)) }

func TestWithWorkspaceSetsWorkspaceForTheTransactionOnly(t *testing.T) {
	ctx := context.Background()
	_, s := open(t, 1) // one connection: every call reuses it
	a, b := newWorkspace(), newWorkspace()
	for _, wsp := range []ids.WorkspaceID{a, b, a} {
		err := s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			got, err := q.CurrentWorkspace(ctx)
			if err != nil || got != string(wsp) {
				t.Fatalf("inside WithWorkspace(%s): %q %v", wsp, got, err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		// The same pooled connection, outside any WithWorkspace: nothing set.
		if got, err := s.Unscoped().CurrentWorkspace(ctx); err != nil || got != "" {
			t.Fatalf("after WithWorkspace: kelso.workspace = %q, %v", got, err)
		}
	}
}

func TestWithWorkspaceRejectsMalformedWorkspace(t *testing.T) {
	_, s := open(t, 1)
	for _, wsp := range []ids.WorkspaceID{"", "wsp_", "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa' OR '1'='1", "wsp_AAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		called := false
		err := s.WithWorkspace(context.Background(), wsp, func(*store.Queries) error { called = true; return nil })
		if !errors.Is(err, store.ErrBadWorkspace) || called {
			t.Errorf("%q: err = %v, called = %v", wsp, err, called)
		}
	}
}

func TestWithWorkspaceRollsBack(t *testing.T) {
	ctx := context.Background()
	_, s := open(t, 2)
	wsp := newWorkspace()
	boom := errors.New("boom")
	create := func(q *store.Queries) error {
		_, err := q.CreateWorkspace(ctx, string(wsp), "t", strings.ReplaceAll(string(wsp), "_", "-"))
		return err
	}
	exists := func() bool {
		var found bool
		_ = s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			_, err := q.GetWorkspace(ctx, string(wsp))
			found = err == nil
			return nil
		})
		return found
	}

	// An error from fn is returned unchanged and nothing is committed.
	err := s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := create(q); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) || exists() {
		t.Fatalf("err = %v, exists = %v", err, exists())
	}

	// A panic rolls back and propagates.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("panic swallowed")
			}
		}()
		_ = s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			if err := create(q); err != nil {
				return err
			}
			panic("inside fn")
		})
	}()
	if exists() {
		t.Fatal("committed despite panic")
	}

	// A cancelled context rolls back too.
	cctx, cancel := context.WithCancel(ctx)
	err = s.WithWorkspace(cctx, wsp, func(q *store.Queries) error {
		if err := create(q); err != nil {
			return err
		}
		cancel()
		return nil
	})
	if err == nil || exists() {
		t.Fatalf("cancelled: err = %v, exists = %v", err, exists())
	}

	if err := s.WithWorkspace(ctx, wsp, create); err != nil || !exists() {
		t.Fatalf("commit: %v", err)
	}
}

// Open refuses roles that bypass RLS and never repeats the connection string in its errors.
func TestOpenRefusesPrivilegedRolesAndRedacts(t *testing.T) {
	ctx := context.Background()
	db, _ := openMigrated(t, 1)
	if _, err := store.Open(ctx, os.Getenv(testkit.EnvPG), store.Options{}); !errors.Is(err, store.ErrPrivilegedRole) {
		t.Fatalf("superuser: err = %v, want ErrPrivilegedRole", err)
	}
	for _, dsn := range []string{
		"postgres://kelso_app:KELSOCANARY-dsn-secret@[::1/x", // unparsable
		"definitely not a dsn KELSOCANARY-dsn-secret=",
	} {
		_, err := store.Open(ctx, dsn, store.Options{})
		if !errors.Is(err, store.ErrBadDSN) || strings.Contains(err.Error(), "KELSOCANARY") {
			t.Errorf("%q: %v", dsn, err)
		}
	}
	wrong := strings.Replace(db.AppDSN, "kelso-app-test-only", "KELSOCANARY-wrong-password", 1)
	_, err := store.Open(ctx, wrong, store.Options{})
	if err == nil || strings.Contains(err.Error(), "KELSOCANARY") || strings.Contains(err.Error(), "kelso_app") {
		t.Fatalf("wrong password: %v", err)
	}
}

// The storage suite runs as kelso_app (17 Testing, Conformance: storage): the role the store tests connect with is
// kelso_app, it owns no table, and row-level security applies to it.
func TestSuiteRunsAsApp(t *testing.T) {
	ctx := context.Background()
	db, _ := openMigrated(t, 1)
	var user string
	var super, bypass bool
	if err := db.App.QueryRow(ctx, `SELECT current_user::text, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&user, &super, &bypass); err != nil {
		t.Fatal(err)
	}
	if user != testkit.AppRole || super || bypass || !strings.Contains(db.AppDSN, testkit.AppRole+":") {
		t.Fatalf("store tests connect as %q (super=%v bypassrls=%v)", user, super, bypass)
	}
	var owned int
	if err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname = $1 AND tableowner = $2`, db.Schema, testkit.AppRole).Scan(&owned); err != nil || owned != 0 {
		t.Fatalf("kelso_app owns %d tables: %v", owned, err)
	}
}

// Open refuses roles that could switch RLS off even though they are neither superuser nor BYPASSRLS: the owner of a
// table in the schema (FORCE RLS binds it, but it can ALTER TABLE … NO FORCE or DROP POLICY), the schema owner, and
// a member of a BYPASSRLS role (SET ROLE).
func TestOpenRefusesOwnersAndPrivilegedMembers(t *testing.T) {
	ctx := context.Background()
	db, _ := openMigrated(t, 1)
	suffix := strings.ToLower(ids.New(ids.PrefixWorkspace)[4:16])
	role := func(name, opts string) string {
		t.Helper()
		name = name + "_" + suffix
		if _, err := db.Admin.Exec(ctx, "CREATE ROLE "+name+" "+opts); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = db.Admin.Exec(context.Background(), "DROP OWNED BY "+name)
			_, _ = db.Admin.Exec(context.Background(), "DROP ROLE "+name)
		})
		return name
	}
	dsnFor := func(name string) string {
		return strings.Replace(db.AppDSN, "kelso_app:kelso-app-test-only", name+":pw-test-only", 1)
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := db.Admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}

	owner := role("s1_owner", "LOGIN PASSWORD 'pw-test-only' NOSUPERUSER NOBYPASSRLS")
	exec("GRANT USAGE ON SCHEMA " + db.Schema + " TO " + owner)
	exec("ALTER TABLE users OWNER TO " + owner)

	inheritsOwner := role("s1_inherits_owner", "LOGIN PASSWORD 'pw-test-only' NOSUPERUSER NOBYPASSRLS")
	exec("GRANT " + owner + " TO " + inheritsOwner)

	bypass := role("s1_bypass", "NOLOGIN NOSUPERUSER BYPASSRLS")
	member := role("s1_member", "LOGIN PASSWORD 'pw-test-only' NOSUPERUSER NOBYPASSRLS")
	exec("GRANT " + bypass + " TO " + member)
	exec("GRANT USAGE ON SCHEMA " + db.Schema + " TO " + member)

	for _, name := range []string{owner, inheritsOwner, member} {
		if _, err := store.Open(ctx, dsnFor(name), store.Options{}); !errors.Is(err, store.ErrPrivilegedRole) {
			t.Errorf("%s: err = %v, want ErrPrivilegedRole", name, err)
		}
	}

	// Control: a plain login role with only DML grants is accepted.
	plain := role("s1_plain", "LOGIN PASSWORD 'pw-test-only' NOSUPERUSER NOBYPASSRLS")
	exec("GRANT kelso_app TO " + plain)
	s, err := store.Open(ctx, dsnFor(plain), store.Options{})
	if err != nil {
		t.Fatalf("plain role refused: %v", err)
	}
	s.Close()
}
