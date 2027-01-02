package testkit

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// EnvPG names the environment variable with the admin DSN of the test Postgres (`make pg-up` prints it,
// `make check` exports it).
const EnvPG = "KELSO_TEST_PG"

// AppRole is the role the gateway runs as: not the owner, no BYPASSRLS.
const AppRole = "kelso_app"

// OwnerRole owns each test schema and runs the migrations, as kelso_owner does on a real install: not a superuser, no
// BYPASSRLS.
const OwnerRole = "kelso_owner"

// ownerPassword is the kelso_owner password on the throwaway test server only.
const ownerPassword = "kelso-owner-test-only"

// appPassword is the kelso_app password on the throwaway test server only.
const appPassword = "kelso-app-test-only" //nolint:gosec // password of the loopback throwaway test server only

// identityPassword is the password of each test schema's identity role on the throwaway test server only.
const identityPassword = "kelso-identity-test-only" // password of the loopback throwaway test server only

// IdentitySchemaOf is the identity schema the migrations create next to a workspace schema.
func IdentitySchemaOf(schema string) string { return schema + "_identity" }

// IdentityRoleOf is the install's identity role the gateway's identity pool runs as (29 The identity schema;
// store.IdentityRoleFor): one per workspace schema, named like its identity schema and granted only that schema.
// NewDB creates it with a login before migrating, as the installer does, and drops it with the schema.
func IdentityRoleOf(schema string) string { return schema + "_identity" }

// DB is a fresh schema with the migrations applied, private to one test: in a database of its own (NewDB) or in the
// one of the admin DSN (NewMigratedDB).
type DB struct {
	Schema   string        // the test's schema; search_path of both pools
	Admin    *pgxpool.Pool // a superuser: for setup and inspection, bypasses RLS (the migrations ran as OwnerRole)
	App      *pgxpool.Pool // logged in as kelso_app with no kelso.workspace set: what the gateway sees
	AppDSN   string        // DSN of App, for code under test that opens its own pool
	OwnerDSN string        // DSN of OwnerRole on the schema, for code under test that migrates as a real install does
	// IdentitySchema is the test's identity schema (IdentitySchemaOf(Schema)), IdentityRole its own role
	// (IdentityRoleOf(Schema)), and IdentityDSN logs in as that role with the schema as the search path: the
	// gateway's identity pool (store.OpenIdentity).
	IdentitySchema string
	IdentityRole   string
	IdentityDSN    string
}

// QuotedSchema is Schema quoted as an SQL identifier, for statements that name it.
func (d *DB) QuotedSchema() string { return pgx.Identifier{d.Schema}.Sanitize() }

// Holding returns the tables of the schema in which a row's text contains s, also inside JSON and, as UTF-8, in bytes.
func (d *DB) Holding(ctx context.Context, s string) ([]string, error) {
	rows, err := d.Admin.Query(ctx, `SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1 AND c.relkind = 'r' ORDER BY 1`, d.Schema)
	if err != nil {
		return nil, err
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	var found []string
	for _, t := range tables {
		var n int
		// Bytes show as hexadecimal digits in a row's text.
		err := d.Admin.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{d.Schema, t}.Sanitize()+` t WHERE strpos(t::text, $1) > 0 OR strpos(t::text, encode(convert_to($1, 'UTF8'), 'hex')) > 0`, s).Scan(&n)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t, err)
		}
		if n > 0 {
			found = append(found, t)
		}
	}
	return found, nil
}

// Columns lists the "table.column" names of the schema's columns whose name matches the POSIX regular expression re,
// for tests outside the store that check the migrated schema (only the store and testkit touch SQL).
func (d *DB) Columns(ctx context.Context, re string) ([]string, error) {
	rows, err := d.Admin.Query(ctx, `SELECT table_name::text || '.' || column_name::text FROM information_schema.columns
		WHERE table_schema = $1 AND column_name ~ $2 ORDER BY 1`, d.Schema, re)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// NewDB returns a schema named after the test with the goose "Up" sections of every *.sql file in migrations applied in
// name order (pass gateway/internal/store/migrations.FS), and drops it when the test ends.
//
// It is a copy: the first test to need a set of migrations applies them to a template database, and each test gets a
// database cloned from it, with a schema and an identity role of its own (cloneDB). A test of the migrations
// themselves, or of what keeps two installs on one database apart, needs NewMigratedDB.
//
// Without KELSO_TEST_PG the test is skipped under -short and fails otherwise, so `go test -short` works without
// Docker but `make check` can't silently skip database tests.
func NewDB(t testing.TB, migrations fs.FS) *DB {
	t.Helper()
	return newTestDB(t, migrations, cloneDB)
}

// NewMigratedDB is NewDB without the copy: it applies the migrations to a new schema in the database of the admin DSN,
// as an install does, next to the schemas of every other test that uses it.
func NewMigratedDB(t testing.TB, migrations fs.FS) *DB {
	t.Helper()
	return newTestDB(t, migrations, migrateDB)
}

func newTestDB(t testing.TB, migrations fs.FS,
	create func(ctx context.Context, dsn, schema string, migrations fs.FS) (*DB, func() error, error)) *DB {
	t.Helper()
	dsn := adminDSN(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	db, drop, err := create(ctx, dsn, schemaName(t.Name()), migrations)
	if err != nil {
		t.Fatalf("testkit: %v", err)
	}
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Logf("testkit: drop the test database: %v", err)
		}
	})
	return db
}

// adminDSN is the DSN in KELSO_TEST_PG; without one it skips the test under -short and fails it otherwise.
func adminDSN(t testing.TB) string {
	t.Helper()
	dsn := os.Getenv(EnvPG)
	if dsn == "" {
		if testing.Short() {
			t.Skipf("%s not set: database test skipped under -short (run `make pg-up` and export %s=$(scripts/pg.sh url))", EnvPG, EnvPG)
		}
		t.Fatalf("%s not set: run `make pg-up` and export %s=$(scripts/pg.sh url), or use -short to skip database tests", EnvPG, EnvPG)
	}
	return dsn
}

// migrateDB creates a schema in the database of dsn and applies migrations to it, and returns the function that
// removes it.
func migrateDB(ctx context.Context, dsn, schema string, migrations fs.FS) (*DB, func() error, error) {
	admin, err := pool(ctx, dsn, schema)
	if err != nil {
		return nil, nil, fmt.Errorf("connect admin: %w", err)
	}
	drop := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		defer admin.Close()
		return dropSchemas(ctx, admin, schema)
	}
	if err := createSchema(ctx, admin, schema); err != nil {
		_ = drop()
		return nil, nil, fmt.Errorf("create schema: %w", err)
	}
	if err := Migrate(ctx, admin, migrations); err != nil {
		_ = drop()
		return nil, nil, fmt.Errorf("migrate: %w", err)
	}
	db, err := connectApp(ctx, dsn, schema, admin)
	if err != nil {
		_ = drop()
		return nil, nil, err
	}
	return db, func() error { db.App.Close(); return drop() }, nil
}

// connectApp opens the pool of kelso_app on schema, in the database of dsn, and returns the DB.
func connectApp(ctx context.Context, dsn, schema string, admin *pgxpool.Pool) (*DB, error) {
	appDSN, err := withUser(dsn, AppRole, appPassword)
	if err != nil {
		return nil, err
	}
	app, err := pool(ctx, appDSN, schema)
	if err != nil {
		return nil, fmt.Errorf("connect as %s: %w", AppRole, err)
	}
	ownerDSN, _ := withUser(dsn, OwnerRole, ownerPassword)                    // dsn parsed already for appDSN
	identityDSN, _ := withUser(dsn, IdentityRoleOf(schema), identityPassword) // likewise
	sp := "&search_path=" + url.QueryEscape(schema)
	ids := IdentitySchemaOf(schema)
	return &DB{Schema: schema, Admin: admin, App: app, AppDSN: appDSN + sp, OwnerDSN: ownerDSN + sp,
		IdentitySchema: ids, IdentityRole: IdentityRoleOf(schema), IdentityDSN: identityDSN + "&search_path=" + url.QueryEscape(ids)}, nil
}

// execer is what the pool, a connection and a transaction have in common.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// createSchema creates a test schema and its install's identity role, with a login, as the installer does.
func createSchema(ctx context.Context, admin *pgxpool.Pool, schema string) error {
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		return err
	}
	return createIdentityRole(ctx, admin, schema)
}

func createIdentityRole(ctx context.Context, admin execer, schema string) error {
	_, err := admin.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD '%s'",
		pgx.Identifier{IdentityRoleOf(schema)}.Sanitize(), identityPassword))
	return err
}

// dropSchemas drops a test schema, the identity schema next to it, and the install's identity role.
func dropSchemas(ctx context.Context, admin *pgxpool.Pool, schema string) error {
	var errs []error
	for _, s := range []string{schema, IdentitySchemaOf(schema)} {
		_, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{s}.Sanitize()+" CASCADE")
		errs = append(errs, err)
	}
	_, err := admin.Exec(ctx, "DROP ROLE IF EXISTS "+pgx.Identifier{IdentityRoleOf(schema)}.Sanitize())
	return errors.Join(append(errs, err)...)
}

// Migrate applies the Up sections of migrations to the pool's current schema in one transaction, as OwnerRole the way
// a real install runs them (kelso_owner: owns the schema, not a superuser, no BYPASSRLS, so the forced workspace
// policy applies to it and a data change that doesn't lift FORCE sees no row), lets kelso_app and the owner log in
// with their test passwords, and returns an error naming the file that failed. admin, a superuser, creates the roles
// the way the installer does (deploy/compose/initdb/10-kelso-roles.sh) and hands the schema to the owner first.
//
// Roles are cluster-wide, so concurrent test packages must not race on CREATE ROLE or ALTER ROLE: until a migration
// in this process has left the roles in place, Migrate holds the advisory lock gateway/internal/store's runner
// takes, for the whole transaction. Once they exist with the test passwords, a migration touches only its own schema,
// so later ones run without the lock and without the ALTER ROLE: before, every test schema of every package waited
// its turn for one lock.
func Migrate(ctx context.Context, admin *pgxpool.Pool, migrations fs.FS) error {
	return apply(ctx, admin, migrations, true)
}

// Seed applies the Up sections of files like Migrate, but as admin, the superuser, which bypasses row-level security:
// for a test's own rows, never for the gateway's migrations (a migration must hold as the owner, see Migrate).
func Seed(ctx context.Context, admin *pgxpool.Pool, files fs.FS) error {
	return apply(ctx, admin, files, false)
}

// rolesSQL creates the cluster roles the installer creates, when missing, and refuses ones that would bypass
// row-level security (a test would then pass where a real install fails).
var rolesSQL = `DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['` + OwnerRole + `', '` + AppRole + `', 'kelso_audit_ro'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE', r);
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r AND (rolsuper OR rolbypassrls)) THEN
      RAISE EXCEPTION 'testkit: role % is a superuser or bypasses row-level security', r;
    END IF;
  END LOOP;
END $$`

// grantCreate lets the owner create schemas in the database of admin, as it may in a real install, where it owns the
// database: the migrations create the identity schema. CREATE DATABASE doesn't copy this grant, so each clone needs
// its own.
func grantCreate(ctx context.Context, admin execer) error {
	_, err := admin.Exec(ctx, `DO $$ BEGIN EXECUTE format('GRANT CREATE ON DATABASE %I TO `+OwnerRole+`', current_database()); END $$`)
	return err
}

// prepareRoles creates the cluster roles in tx, under the lock Migrate describes, and lets kelso_app and the owner log
// in. tx must be in the database of the admin DSN: advisory locks are per database, so elsewhere it excludes nobody.
func prepareRoles(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(7243911)"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, rolesSQL); err != nil {
		return err
	}
	if err := grantCreate(ctx, tx); err != nil {
		return err
	}
	for role, pw := range map[string]string{AppRole: appPassword, OwnerRole: ownerPassword} {
		if _, err := tx.Exec(ctx, fmt.Sprintf("ALTER ROLE %s LOGIN PASSWORD '%s'", role, pw)); err != nil {
			return err
		}
	}
	return nil
}

// ensureRoles is prepareRoles once per process, in a transaction of its own.
func ensureRoles(ctx context.Context, base *pgx.Conn) error {
	if rolesReady.Load() {
		return nil
	}
	if err := pgx.BeginFunc(ctx, base, func(tx pgx.Tx) error { return prepareRoles(ctx, tx) }); err != nil {
		return err
	}
	rolesReady.Store(true)
	return nil
}

func apply(ctx context.Context, admin *pgxpool.Pool, migrations fs.FS, asOwner bool) error {
	names, err := fs.Glob(migrations, "*.sql")
	if err != nil {
		return err
	}
	sortMigrations(names)
	tx, err := admin.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	locked := !rolesReady.Load()
	if locked {
		if err := prepareRoles(ctx, tx); err != nil {
			return err
		}
	}
	if asOwner {
		if _, err := tx.Exec(ctx, `DO $$ BEGIN EXECUTE format('ALTER SCHEMA %I OWNER TO `+OwnerRole+`', current_schema()); END $$`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+OwnerRole); err != nil {
			return err
		}
	}
	for _, n := range names {
		b, err := fs.ReadFile(migrations, n)
		if err != nil {
			return err
		}
		up, err := upSection(string(b))
		if err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		if _, err := tx.Exec(ctx, up); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
	}
	if asOwner {
		if _, err := tx.Exec(ctx, "RESET ROLE"); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if locked {
		rolesReady.Store(true)
	}
	return nil
}

// rolesReady is set once a transaction of this process committed with the cluster roles in place and the test
// passwords set.
var rolesReady atomic.Bool

// sortMigrations orders migration files the way the gateway's runner (gateway/internal/store.Migrate) does: by the
// number their name starts with, then by name, so "0005_a.sql" comes before "00010_b.sql" in tests as in production.
func sortMigrations(names []string) {
	num := func(n string) (int64, bool) {
		i := strings.IndexFunc(n, func(r rune) bool { return r < '0' || r > '9' })
		if i <= 0 {
			return 0, false
		}
		v, err := strconv.ParseInt(n[:i], 10, 64)
		return v, err == nil
	}
	slices.SortFunc(names, func(a, b string) int {
		va, oka := num(a)
		vb, okb := num(b)
		if oka && okb && va != vb {
			return cmp.Compare(va, vb)
		}
		return cmp.Compare(a, b)
	})
}

// upSection requires the same Up section marker as the production runner; accepting an unmarked file hides broken migrations.
func upSection(s string) (string, error) {
	lines := strings.Split(s, "\n")
	start := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == "-- +goose Up" {
			start = i + 1
			break
		}
	}
	if start < 0 {
		return "", fmt.Errorf("no \"-- +goose Up\" section")
	}
	end := len(lines)
	for i := start; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "-- +goose Down" {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n"), nil
}

func pool(ctx context.Context, dsn, schema string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 4
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := p.Ping(ctx); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

func withUser(dsn, user, pass string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", fmt.Errorf("testkit: %s must be a postgres:// URL", EnvPG)
	}
	u.User = url.UserPassword(user, pass)
	if u.RawQuery == "" {
		u.RawQuery = "sslmode=disable"
	}
	return u.String(), nil
}

// schemaName derives a short, unique, valid identifier from the test name.
func schemaName(test string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(test) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") {
			b.WriteByte('_')
		}
		if b.Len() >= 40 {
			break
		}
	}
	rnd := make([]byte, 4)
	_, _ = rand.Read(rnd)
	return "t_" + strings.Trim(b.String(), "_") + "_" + hex.EncodeToString(rnd)
}
