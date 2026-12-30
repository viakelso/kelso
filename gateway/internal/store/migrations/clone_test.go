package migrations_test

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// catalogSQL describes everything the migrations leave in the schemas $1 and $2 that access or behaviour depends on,
// one line per fact. Grants are listed one by one, since the order inside an ACL carries no meaning.
const catalogSQL = `
WITH ns AS (SELECT oid, nspname, nspowner, nspacl FROM pg_namespace WHERE nspname IN ($1, $2)),
rel AS (SELECT c.*, ns.nspname || '.' || c.relname AS name FROM pg_class c JOIN ns ON ns.oid = c.relnamespace),
fn AS (SELECT p.* FROM pg_proc p JOIN ns ON ns.oid = p.pronamespace)
SELECT 'schema ' || nspname || ' owner ' || nspowner::regrole FROM ns
UNION ALL SELECT 'schema ' || nspname || ' grants ' || coalesce(a::text, 'default') FROM ns LEFT JOIN unnest(nspacl) a ON true
UNION ALL SELECT 'relation ' || name || ' ' || relkind::text || relpersistence::text || ' owner ' || relowner::regrole ||
  ' rls ' || relrowsecurity || ' forced ' || relforcerowsecurity || ' options ' || coalesce(reloptions::text, '') FROM rel
UNION ALL SELECT 'relation ' || name || ' grants ' || coalesce(a::text, 'default') FROM rel LEFT JOIN unnest(relacl) a ON true
UNION ALL SELECT 'column ' || name || '.' || attname || ' ' || format_type(atttypid, atttypmod) || ' ' || attnotnull ||
  attidentity::text || attgenerated::text || ' default ' || coalesce(pg_get_expr(adbin, adrelid), '') || ' acl ' || coalesce(attacl::text, '')
  FROM rel JOIN pg_attribute ON attrelid = rel.oid AND attnum > 0 AND NOT attisdropped
  LEFT JOIN pg_attrdef ON adrelid = attrelid AND adnum = attnum
UNION ALL SELECT 'constraint ' || name || '.' || conname || ' ' || pg_get_constraintdef(k.oid) FROM rel JOIN pg_constraint k ON conrelid = rel.oid
UNION ALL SELECT 'index ' || pg_get_indexdef(indexrelid) FROM rel JOIN pg_index ON indexrelid = rel.oid
UNION ALL SELECT 'view ' || name || ' ' || pg_get_viewdef(oid) FROM rel WHERE relkind IN ('v', 'm')
UNION ALL SELECT 'trigger ' || tgenabled::text || ' ' || pg_get_triggerdef(t.oid) FROM rel JOIN pg_trigger t ON tgrelid = rel.oid WHERE NOT tgisinternal
UNION ALL SELECT 'policy ' || name || '.' || polname || ' ' || polcmd::text || ' ' || polpermissive || ' to ' || polroles::regrole[]::text ||
  ' using ' || coalesce(pg_get_expr(polqual, polrelid), '') || ' check ' || coalesce(pg_get_expr(polwithcheck, polrelid), '')
  FROM rel JOIN pg_policy ON polrelid = rel.oid
UNION ALL SELECT 'function ' || pg_get_functiondef(oid) || ' owner ' || proowner::regrole FROM fn
UNION ALL SELECT 'function ' || proname || ' grants ' || coalesce(a::text, 'default') FROM fn LEFT JOIN unnest(proacl) a ON true
UNION ALL SELECT 'role ' || rolname || ' ' || rolsuper || rolbypassrls || rolcreaterole || rolcreatedb || rolcanlogin || rolinherit || rolreplication
  FROM pg_roles WHERE rolname = $2
UNION ALL SELECT 'owner may create schemas ' || has_database_privilege('kelso_owner', current_database(), 'CREATE')`

var history = regexp.MustCompile(`'hst_[a-z2-7]{26}'`)

func catalog(t *testing.T, db *testkit.DB) []string {
	t.Helper()
	rows, err := db.Admin.Query(context.Background(), catalogSQL, db.Schema, db.IdentitySchema)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range lines {
		// Every migrated schema has a history of its own (kelso_history), and a clone its template's.
		lines[i] = history.ReplaceAllString(strings.ReplaceAll(l, db.Schema, "SCHEMA"), "'HISTORY'")
	}
	slices.Sort(lines)
	return lines
}

// Almost every database test runs on a copy (testkit.NewDB), so a copy that had lost a grant, a policy or forced
// row-level security, or kept a wider one, would let the whole suite pass on a schema no install has.
func TestCloneEqualsMigratedSchema(t *testing.T) {
	migrated, cloned := catalog(t, testkit.NewMigratedDB(t, migrations.FS)), catalog(t, testkit.NewDB(t, migrations.FS))
	if len(migrated) < 500 {
		t.Fatalf("the catalog query found only %d facts", len(migrated))
	}
	for _, l := range migrated {
		if !slices.Contains(cloned, l) {
			t.Errorf("only migrated: %s", l)
		}
	}
	for _, l := range cloned {
		if !slices.Contains(migrated, l) {
			t.Errorf("only cloned: %s", l)
		}
	}
	if len(migrated) != len(cloned) {
		t.Errorf("%d facts migrated, %d cloned", len(migrated), len(cloned))
	}
}
