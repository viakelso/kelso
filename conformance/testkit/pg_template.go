package testkit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// templateLock is the advisory lock, taken in the database of the admin DSN, that lets one process build a template
// while the others wait for it.
const templateLock = 7243912

// templateFormat goes into every template's name. Raise it when buildTemplate changes what a template holds: a test
// server that outlives the change (`make pg-up`) would otherwise keep serving the old one.
const templateFormat = "1"

// template is a database with the migrations applied, which test databases are copied from. Its schema, identity
// schema and identity role are named after the same hash; a clone gets its own names for all three.
type template struct {
	database string
	schema   string
}

// templateFor names the template of a set of migrations: a hash of every file's name and content, so a changed
// migration never meets a template built from the old one.
func templateFor(migrations fs.FS) (template, error) {
	names, err := fs.Glob(migrations, "*.sql")
	if err != nil {
		return template{}, err
	}
	sortMigrations(names)
	h := sha256.New()
	fmt.Fprintf(h, "%s\n", templateFormat)
	for _, n := range names {
		b, err := fs.ReadFile(migrations, n)
		if err != nil {
			return template{}, err
		}
		fmt.Fprintf(h, "%q %d\n", n, len(b))
		h.Write(b)
	}
	id := hex.EncodeToString(h.Sum(nil)[:12])
	return template{database: "kelso_tmpl_" + id, schema: "tmpl_" + id}, nil
}

// ensureTemplate returns the template of migrations, building it when this server has none yet. A template is built
// under another name and renamed when it is complete, so one that exists is never half-built, whatever became of the
// process that built it.
func ensureTemplate(ctx context.Context, base *pgx.Conn, dsn string, migrations fs.FS) (template, error) {
	tmpl, err := templateFor(migrations)
	if err != nil {
		return template{}, err
	}
	exists := func() (ok bool, err error) {
		err = base.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)", tmpl.database).Scan(&ok)
		return ok, err
	}
	if ok, err := exists(); err != nil || ok {
		return tmpl, err
	}
	// A session lock: CREATE DATABASE can't run in a transaction. It also ends with the connection.
	if _, err := base.Exec(ctx, "SELECT pg_advisory_lock($1)", templateLock); err != nil {
		return template{}, err
	}
	defer func() { _, _ = base.Exec(ctx, "SELECT pg_advisory_unlock($1)", templateLock) }()
	if ok, err := exists(); err != nil || ok {
		return tmpl, err
	}
	return tmpl, buildTemplate(ctx, base, dsn, tmpl, migrations)
}

func buildTemplate(ctx context.Context, base *pgx.Conn, dsn string, tmpl template, migrations fs.FS) error {
	building := tmpl.database + "_build"
	for _, q := range []string{
		"DROP DATABASE IF EXISTS " + building + " WITH (FORCE)", // a builder that was killed left it
		"CREATE DATABASE " + building,
		// No login: a clone's own role replaces it. It may be left from a killed builder too.
		fmt.Sprintf(`DO $$ BEGIN
		  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%[1]s') THEN
		    CREATE ROLE %[1]s NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
		  END IF;
		END $$`, IdentityRoleOf(tmpl.schema)),
	} {
		if _, err := base.Exec(ctx, q); err != nil {
			return err
		}
	}
	target, err := withDatabase(dsn, building)
	if err != nil {
		return err
	}
	admin, err := pool(ctx, target, tmpl.schema)
	if err != nil {
		return err
	}
	defer admin.Close()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+tmpl.schema); err != nil {
		return err
	}
	if err := grantCreate(ctx, admin); err != nil {
		return err
	}
	if err := Migrate(ctx, admin, migrations); err != nil {
		return err
	}
	admin.Close() // a database with connections can be neither renamed nor copied
	for _, q := range []string{
		"ALTER DATABASE " + building + " WITH ALLOW_CONNECTIONS false",
		"ALTER DATABASE " + building + " RENAME TO " + tmpl.database,
	} {
		if _, err := base.Exec(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// cloneDB creates a database copied from the template of migrations, with a schema and an identity role of its own,
// and returns the function that removes them.
func cloneDB(ctx context.Context, dsn, schema string, migrations fs.FS) (_ *DB, _ func() error, err error) {
	base, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("connect admin: %w", err)
	}
	defer func() { _ = base.Close(context.WithoutCancel(ctx)) }()
	if err := ensureRoles(ctx, base); err != nil {
		return nil, nil, fmt.Errorf("roles: %w", err)
	}
	tmpl, err := ensureTemplate(ctx, base, dsn, migrations)
	if err != nil {
		return nil, nil, fmt.Errorf("template: %w", err)
	}
	target, err := withDatabase(dsn, schema)
	if err != nil {
		return nil, nil, err
	}
	var admin *pgxpool.Pool
	drop := func() error {
		if admin != nil {
			admin.Close()
		}
		return dropClone(dsn, schema)
	}
	defer func() {
		if err != nil {
			_ = drop()
		}
	}()
	if err := createIdentityRole(ctx, base, schema); err != nil {
		return nil, nil, fmt.Errorf("create identity role: %w", err)
	}
	if _, err := base.Exec(ctx, "CREATE DATABASE "+schema+" TEMPLATE "+tmpl.database); err != nil {
		return nil, nil, fmt.Errorf("copy template: %w", err)
	}
	if admin, err = pool(ctx, target, schema); err != nil {
		return nil, nil, fmt.Errorf("connect admin: %w", err)
	}
	if err := grantCreate(ctx, admin); err != nil {
		return nil, nil, err
	}
	if _, err := admin.Exec(ctx, renameSQL(tmpl.schema, schema)); err != nil {
		return nil, nil, fmt.Errorf("rename the clone's schema and role: %w", err)
	}
	db, err := connectApp(ctx, target, schema, admin)
	if err != nil {
		return nil, nil, err
	}
	return db, func() error { db.App.Close(); return drop() }, nil
}

func dropClone(dsn, schema string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	base, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = base.Close(ctx) }()
	// FORCE: code under test may have left a connection open.
	_, dbErr := base.Exec(ctx, "DROP DATABASE IF EXISTS "+schema+" WITH (FORCE)")
	_, roleErr := base.Exec(ctx, "DROP ROLE IF EXISTS "+IdentityRoleOf(schema))
	return errors.Join(dbErr, roleErr)
}

// renameSQL gives a clone the names a migration of schema to would have left: it renames both schemas, moves the
// grants of the template's identity role to the clone's, and replaces the schema name where a function's text holds
// it. Roles are cluster-wide, so clones that kept the template's identity role would share it: a login of one test
// would reach another's accounts, and a GRANT in one test would change the others. It fails rather than leave a trace
// of the template: a privilege of the template's role on a kind of object the loop doesn't know, or its name in a
// function. Both names consist of a-z, 0-9 and _ only (schemaName, templateFor).
func renameSQL(from, to string) string {
	return strings.NewReplacer("@from", from, "@to", to).Replace(`DO $do$
DECLARE
  old_role oid := (SELECT oid FROM pg_roles WHERE rolname = '@from_identity');
  r record;
BEGIN
  ALTER SCHEMA @from RENAME TO @to;
  IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = '@from_identity') THEN
    ALTER SCHEMA @from_identity RENAME TO @to_identity;
  END IF;
  FOR r IN
    SELECT o.kind, o.name, a.privilege_type AS priv, a.is_grantable AS grantable FROM (
      SELECT 'SCHEMA' AS kind, quote_ident(nspname) AS name, nspacl AS acl FROM pg_namespace
      UNION ALL
      SELECT CASE relkind WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END, oid::regclass::text, relacl FROM pg_class
      UNION ALL
      SELECT 'ROUTINE', oid::regprocedure::text, proacl FROM pg_proc
    ) o, aclexplode(o.acl) a WHERE a.grantee = old_role
  LOOP
    EXECUTE format('GRANT %s ON %s %s TO @to_identity', r.priv, r.kind, r.name)
      || CASE WHEN r.grantable THEN ' WITH GRANT OPTION' ELSE '' END;
    EXECUTE format('REVOKE %s ON %s %s FROM @from_identity', r.priv, r.kind, r.name);
  END LOOP;
  FOR r IN SELECT replace(pg_get_functiondef(oid), '@from', '@to') AS def FROM pg_proc WHERE prokind IN ('f', 'p')
    AND (strpos(prosrc, '@from') > 0 OR strpos(array_to_string(proconfig, ' '), '@from') > 0)
  LOOP
    EXECUTE r.def;
  END LOOP;
  IF EXISTS (SELECT 1 FROM pg_shdepend WHERE refclassid = 'pg_authid'::regclass AND refobjid = old_role
      AND dbid = (SELECT oid FROM pg_database WHERE datname = current_database())) THEN
    RAISE EXCEPTION 'testkit: the clone still refers to the template''s identity role: teach renameSQL the kind of object';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_proc WHERE strpos(prosrc, '@from') > 0 OR strpos(array_to_string(proconfig, ' '), '@from') > 0) THEN
    RAISE EXCEPTION 'testkit: a function of the clone still names the template''s schema';
  END IF;
END $do$`)
}

func withDatabase(dsn, database string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", fmt.Errorf("testkit: %s must be a postgres:// URL", EnvPG)
	}
	u.Path = "/" + database
	return u.String(), nil
}
