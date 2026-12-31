package migrations_test

import (
	"context"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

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
	sameCatalog(t, "migrated", testkit.NewMigratedDB(t, migrations.FS), "cloned", testkit.NewDB(t, migrations.FS))
}

// The records of calls and the marks of a deletion come out the same in either order. Otherwise an install that had one
// before the other could keep records without the fence, and nothing else would show it.
func TestCallRecordsAndRemovalInEitherOrder(t *testing.T) {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	// 0055 adds a column to the records of calls, so it comes after them in both orders.
	last := map[string]string{"0018_call_starts.sql": "9998_call_starts.sql", "0055_call_start_access.sql": "9999_call_start_access.sql"}
	later := fstest.MapFS{}
	for _, name := range names {
		b, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			t.Fatal(err)
		}
		if n := last[name]; n != "" {
			name = n
		}
		later[name] = &fstest.MapFile{Data: b}
	}
	if later["9998_call_starts.sql"] == nil || later["9999_call_start_access.sql"] == nil || later["0020_workspace_removal.sql"] == nil {
		t.Fatal("one of the migrations is missing")
	}
	sameCatalog(t, "in order", testkit.NewMigratedDB(t, migrations.FS), "calls last", testkit.NewMigratedDB(t, later))
}

// replacedRemoval are the migrations that replaced kelso_remove_rows before 0040 made that needless.
var replacedRemoval = []string{"0020_workspace_removal.sql"}

const removalFromCatalog = "0040_removal_from_the_catalog.sql"

// buildOnLate are the migrations after 0040 that change what one before it made, or use that: the columns of 0027 and the function
// of 0035. No install can have them first, so they come after the late ones.
var buildOnLate = []string{"0044_access_limits.sql", "0051_watch_handover.sql", "0052_time_switched_off.sql"}

// Migrations of open work land out of order: an install that is up to date gets a lower number after a higher one, a new
// install gets them in order. A migration that replaces kelso_remove_rows would leave different functions behind on the two.
func TestRemovalIsTheSameInEitherOrder(t *testing.T) {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	updated, late := fstest.MapFS{}, 0
	for _, name := range names {
		b, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			t.Fatal(err)
		}
		known := name == removalFromCatalog || slices.Contains(replacedRemoval, name)
		if !known && replacesRemoval.Match(b) {
			t.Errorf("%s changes kelso_remove_rows, which finds new tables and references by itself: leave it out (11 Deletion)", name)
		}
		if !known && name > "0020" {
			if name < removalFromCatalog {
				late++
			}
			// Also those after it, which can build on one that comes late.
			name = "9" + name[1:]
		}
		if slices.Contains(buildOnLate, name) {
			name = "9" + name[1:]
		}
		updated[name] = &fstest.MapFile{Data: b}
	}
	if late == 0 {
		t.Fatal("no migration comes late: this test shows nothing")
	}
	removal := func(db *testkit.DB) (out []string) {
		for _, l := range catalog(t, db) {
			if strings.Contains(l, "kelso_remove_rows") || strings.HasPrefix(l, "trigger") && strings.Contains(l, " kelso_fence ") {
				out = append(out, l)
			}
		}
		return out
	}
	a, b := removal(testkit.NewMigratedDB(t, migrations.FS)), removal(testkit.NewMigratedDB(t, updated))
	if len(a) < 80 || !slices.Equal(a, b) {
		t.Errorf("a new install and an updated one differ, or too little was found:\n%d %v\n%d %v", len(a), a, len(b), b)
	}
}

var replacesRemoval = regexp.MustCompile(`(?m)^[^-\n]*kelso_remove_rows`)

func sameCatalog(t *testing.T, nameA string, dbA *testkit.DB, nameB string, dbB *testkit.DB) {
	t.Helper()
	a, b := catalog(t, dbA), catalog(t, dbB)
	if len(a) < 500 {
		t.Fatalf("the catalog query found only %d facts", len(a))
	}
	for _, l := range a {
		if !slices.Contains(b, l) {
			t.Errorf("only %s: %s", nameA, l)
		}
	}
	for _, l := range b {
		if !slices.Contains(a, l) {
			t.Errorf("only %s: %s", nameB, l)
		}
	}
	if len(a) != len(b) {
		t.Errorf("%d facts %s, %d %s", len(a), nameA, len(b), nameB)
	}
}
