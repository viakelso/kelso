package store_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// emptyDB is a fresh schema with no migrations applied and no history table.
func emptyDB(t *testing.T) *testkit.DB {
	t.Helper()
	return testkit.NewMigratedDB(t, fstest.MapFS{}) // testkit creates the roles, as the installer does
}

// ownerPool connects to db's schema as the owner a real install migrates as (kelso_owner: not a superuser, no
// BYPASSRLS), so a migration meets forced row-level security as it does there.
func ownerPool(t *testing.T, db *testkit.DB) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(context.Background(), db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func mig(sql string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte("-- +goose Up\n" + sql + "\n-- +goose Down\nSELECT 1;\n")}
}

func fsOf(files map[string]*fstest.MapFile) fstest.MapFS {
	out := fstest.MapFS{}
	for k, v := range files {
		out[k] = v
	}
	return out
}

func names(ms []store.Migration) []string {
	out := []string{}
	for _, m := range ms {
		out = append(out, m.Name)
	}
	return out
}

func tables(t *testing.T, db *testkit.DB) []string {
	t.Helper()
	rows, err := db.Admin.Query(context.Background(),
		`SELECT table_name::text FROM information_schema.tables WHERE table_schema = $1 ORDER BY 1`, db.Schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

var (
	migA = mig(`CREATE TABLE a (id text PRIMARY KEY);`)
	migB = mig(`CREATE TABLE b (id text PRIMARY KEY);`)
	migC = mig(`CREATE TABLE c (id text PRIMARY KEY); ALTER TABLE a ADD COLUMN note text;`)
)

// Ranges of numbers are merged in any order: a migration numbered below one already applied is applied, not skipped,
// both merge orders end in the same schema, and each migration is applied once.
func TestMigrateOutOfOrder(t *testing.T) {
	ctx := context.Background()
	var finals [][]string
	for _, first := range []string{"0002_b.sql", "0003_c.sql"} {
		t.Run(first, func(t *testing.T) {
			db := emptyDB(t)
			all := fsOf(map[string]*fstest.MapFile{"0001_a.sql": migA, "0002_b.sql": migB, "0003_c.sql": migC})
			early := fsOf(map[string]*fstest.MapFile{"0001_a.sql": migA, first: all[first]})
			if _, err := store.Migrate(ctx, db.Admin, early); err != nil {
				t.Fatal(err)
			}
			res, err := store.Migrate(ctx, db.Admin, all)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"0003_c.sql"}
			if first == "0003_c.sql" {
				want = []string{"0002_b.sql"}
			}
			if got := names(res.Applied); !slices.Equal(got, want) {
				t.Fatalf("applied %v, want %v", got, want)
			}
			res, err = store.Migrate(ctx, db.Admin, all)
			if err != nil || len(res.Applied) != 0 {
				t.Fatalf("second run applied %v, %v", names(res.Applied), err)
			}
			finals = append(finals, tables(t, db))
		})
	}
	if len(finals) == 2 && !slices.Equal(finals[0], finals[1]) {
		t.Fatalf("merge orders end differently: %v vs %v", finals[0], finals[1])
	}
}

// A failing migration names its file and leaves nothing behind: neither its own earlier statements nor other
// migrations of the same run.
func TestMigrateFailureLeavesNothing(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	if _, err := store.Migrate(ctx, db.Admin, fsOf(map[string]*fstest.MapFile{"0001_a.sql": migA})); err != nil {
		t.Fatal(err)
	}
	bad := fsOf(map[string]*fstest.MapFile{
		"0001_a.sql":   migA,
		"0002_b.sql":   migB,
		"0003_bad.sql": mig(`CREATE TABLE half (id text); CREATE TABLE a (id text);`),
	})
	_, err := store.Migrate(ctx, db.Admin, bad)
	if err == nil || !strings.Contains(err.Error(), "0003_bad.sql") {
		t.Fatalf("err = %v, want one naming 0003_bad.sql", err)
	}
	if got := tables(t, db); !slices.Equal(got, []string{"a", "kelso_migrations"}) {
		t.Fatalf("tables after failed run: %v", got)
	}
}

// Applied migrations are immutable: a changed file is refused before anything else runs.
func TestMigrateChangedFileRefused(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	if _, err := store.Migrate(ctx, db.Admin, fsOf(map[string]*fstest.MapFile{"0001_a.sql": migA})); err != nil {
		t.Fatal(err)
	}
	changed := fsOf(map[string]*fstest.MapFile{
		"0001_a.sql": mig(`CREATE TABLE a (id text PRIMARY KEY, extra int);`),
		"0002_b.sql": migB,
	})
	if _, err := store.Migrate(ctx, db.Admin, changed); !errors.Is(err, store.ErrMigrationChanged) {
		t.Fatalf("err = %v, want ErrMigrationChanged", err)
	}
	if slices.Contains(tables(t, db), "b") {
		t.Fatal("0002 applied although an applied migration changed")
	}
}

// The lock comes before any read or write: a runner that can't get it changes nothing, not even the history table.
func TestMigrateLockFirst(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	holder, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_xact_lock(7243911)`); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	_, err = store.Migrate(short, db.Admin, fsOf(map[string]*fstest.MapFile{"0001_a.sql": migA}))
	cancel()
	if err == nil {
		t.Fatal("migrated while another runner held the lock")
	}
	_ = holder.Rollback(ctx)
	if got := tables(t, db); len(got) != 0 {
		t.Fatalf("a runner without the lock created %v", got)
	}
	if _, err := store.Migrate(ctx, db.Admin, fsOf(map[string]*fstest.MapFile{"0001_a.sql": migA})); err != nil {
		t.Fatalf("after the lock was released: %v", err)
	}
}

// Gateways starting together serialize: every migration is applied exactly once.
func TestMigrateConcurrent(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	fsys := fsOf(map[string]*fstest.MapFile{"0001_a.sql": migA, "0002_b.sql": migB, "0003_c.sql": migC})
	var mu sync.Mutex
	var applied []string
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for range 3 {
		wg.Go(func() {
			res, err := store.Migrate(ctx, db.Admin, fsys)
			if err != nil {
				errs <- err
				return
			}
			mu.Lock()
			applied = append(applied, names(res.Applied)...)
			mu.Unlock()
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	slices.Sort(applied)
	if !slices.Equal(applied, []string{"0001_a.sql", "0002_b.sql", "0003_c.sql"}) {
		t.Fatalf("applied across runners: %v", applied)
	}
}

// A database migrated by a newer gateway still works for this one (16 Upgrades): unknown versions are reported.
func TestMigrateUnknownVersions(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	newer := fsOf(map[string]*fstest.MapFile{"0001_a.sql": migA, "0020_b.sql": migB})
	if _, err := store.Migrate(ctx, db.Admin, newer); err != nil {
		t.Fatal(err)
	}
	res, err := store.Migrate(ctx, db.Admin, fsOf(map[string]*fstest.MapFile{"0001_a.sql": migA}))
	if err != nil || len(res.Applied) != 0 || !slices.Equal(res.Unknown, []int64{20}) {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

// The real migrations apply through the runner as the owner a real install uses, and every table they create (all but the runner's own history)
// has forced row-level security with the workspace policy, and kelso_app has no access to the history.
func TestMigrateRealSchema(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	owner := ownerPool(t, db)
	res, err := store.Migrate(ctx, owner, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Applied) == 0 || res.Applied[0].Name != "0001_init.sql" {
		t.Fatalf("applied %v", names(res.Applied))
	}
	if res, err := store.Migrate(ctx, owner, migrations.FS); err != nil || len(res.Applied) != 0 {
		t.Fatalf("second run: %v %v", names(res.Applied), err)
	}
	rows, err := db.Admin.Query(ctx, `
		SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') AND c.relname <> 'kelso_migrations'
		  AND NOT (c.relrowsecurity AND c.relforcerowsecurity
		           AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = 'workspace_isolation'))`,
		db.Schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		t.Errorf("table %s lacks forced RLS or the workspace policy", n)
	}
	var priv bool
	if err := db.Admin.QueryRow(ctx, `SELECT has_table_privilege('kelso_app', $1, 'SELECT')`,
		db.Schema+".kelso_migrations").Scan(&priv); err != nil || priv {
		t.Fatalf("kelso_app can read the migration history: %v %v", priv, err)
	}
}

func TestParseMigrations(t *testing.T) {
	ok := mig("SELECT 1;")
	for _, tc := range []struct {
		name  string
		files fstest.MapFS
		want  string // substring of the error; "" for success
	}{
		{"ok", fstest.MapFS{"0001_a.sql": ok, "0010_b_c.sql": ok, "README.md": ok}, ""},
		{"bad name", fstest.MapFS{"1_a.sql": ok}, "name must be"},
		{"upper case", fstest.MapFS{"0001_A.sql": ok}, "name must be"},
		{"duplicate version", fstest.MapFS{"0001_a.sql": ok, "0001_b.sql": ok}, "share version 1"},
		{"no up", fstest.MapFS{"0001_a.sql": {Data: []byte("CREATE TABLE x ();")}}, "no \"-- +goose Up\""},
		{"no transaction", fstest.MapFS{"0001_a.sql": {Data: []byte("-- +goose NO TRANSACTION\n-- +goose Up\nSELECT 1;")}}, "not supported"},
		{"envsub", fstest.MapFS{"0001_a.sql": {Data: []byte("-- +goose ENVSUB ON\n-- +goose Up\nSELECT 1;")}}, "not supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ms, err := store.ParseMigrations(tc.files)
			if tc.want == "" {
				if err != nil || len(ms) != 2 || ms[0].Version != 1 || ms[1].Version != 10 {
					t.Fatalf("%v %v", ms, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// The embedded migrations are well-formed, and the baseline comes first.
func TestEmbeddedMigrationsParse(t *testing.T) {
	ms, err := store.ParseMigrations(migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if ms[0].Name != "0001_init.sql" {
		t.Fatalf("first migration %s", ms[0].Name)
	}
}

func FuzzParseMigrations(f *testing.F) {
	f.Add("0001_a.sql", "-- +goose Up\nSELECT 1;\n-- +goose Down\nSELECT 1;")
	f.Add("0002_x.sql", "-- +goose Down\n-- +goose Up")
	f.Add("x.sql", "")
	f.Fuzz(func(t *testing.T, name, body string) {
		ms, err := store.ParseMigrations(fstest.MapFS{name: {Data: []byte(body)}})
		if err == nil && len(ms) > 1 {
			t.Fatalf("one file gave %d migrations", len(ms))
		}
	})
}

// 0003 deletes the watches whose subscription is gone, in every workspace and as the owner under forced row-level
// security, and from then on a watch goes with its subscription.
func TestMigrateDeletesWatchesWithoutASubscription(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	owner := ownerPool(t, db)
	before := fstest.MapFS{}
	for _, n := range []string{"0001_init.sql", "0002_broker_ca_locator.sql"} {
		b, err := migrations.FS.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		before[n] = &fstest.MapFile{Data: b}
	}
	if _, err := store.Migrate(ctx, owner, before); err != nil {
		t.Fatal(err)
	}
	// Only the watches and their subscription matter: the rows they refer to are left out.
	seed := func(watch, status, reason, sub string) string {
		return `INSERT INTO watches (workspace_id, id, connection_id, kind, args, events, subscription_id, source_id, status,
			paused_reason, cap_s, owner_principal_id, chain, root_principal_id, client) VALUES ('wsp_a', '` + watch +
			`', 'con_a', 'k', '{}', '{e}', ` + sub + `, 'src_a', '` + status + `', ` + reason +
			`, 300, 'usr_a', '{usr_a}', 'usr_a', 'cli');`
	}
	if _, err := db.Admin.Exec(ctx, `BEGIN; SET LOCAL session_replication_role = replica;
		INSERT INTO subscriptions (workspace_id, id, root_principal_id, client, name, content, key_wdek, key_kref)
			VALUES ('wsp_a', 'sub_a', 'usr_a', 'cli', '', 'full', '\x00', 'k');`+
		seed("wat_left", "paused", "'user'", "NULL")+seed("wat_paused", "paused", "'policy'", "'sub_a'")+
		seed("wat_active", "active", "NULL", "'sub_a'")+`COMMIT`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Migrate(ctx, owner, migrations.FS); err != nil {
		t.Fatal(err)
	}
	watches := func() (ids []string) {
		if err := db.Admin.QueryRow(ctx, `SELECT coalesce(array_agg(id ORDER BY id), '{}') FROM watches`).Scan(&ids); err != nil {
			t.Fatal(err)
		}
		return ids
	}
	if got := watches(); !slices.Equal(got, []string{"wat_active", "wat_paused"}) {
		t.Fatalf("after the migration: %v", got)
	}
	var forced bool
	if err := db.Admin.QueryRow(ctx, `SELECT relforcerowsecurity FROM pg_class WHERE oid = 'watches'::regclass`).Scan(&forced); err != nil || !forced {
		t.Fatalf("row-level security of watches not forced any more: %v", err)
	}
	if _, err := db.Admin.Exec(ctx, `DELETE FROM subscriptions WHERE id = 'sub_a'`); err != nil {
		t.Fatal(err)
	}
	if got := watches(); len(got) != 0 {
		t.Fatalf("after the subscription went: %v", got)
	}
}

// An install that has workspaces when the directory comes gets them all listed, although its owner role is under forced
// row-level security, and keeps that.
func TestMigrateListsTheWorkspacesThereAre(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	pool := ownerPool(t, db)
	before := fstest.MapFS{}
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() < "0007" {
			b, err := fs.ReadFile(migrations.FS, e.Name())
			if err != nil {
				t.Fatal(err)
			}
			before[e.Name()] = &fstest.MapFile{Data: b}
		}
	}
	if _, err := store.Migrate(ctx, pool, before); err != nil {
		t.Fatal(err)
	}
	want := []string{"wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb", "wsp_cccccccccccccccccccccccccc"}
	for _, w := range want {
		if _, err := db.Admin.Exec(ctx, `INSERT INTO workspaces (workspace_id, name, slug) VALUES ($1, 'x', replace($1, '_', '-'))`, w); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Migrate(ctx, pool, migrations.FS); err != nil {
		t.Fatal(err)
	}
	idn, err := store.OpenIdentity(ctx, db.IdentityDSN, db.IdentitySchema, store.Options{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer idn.Close()
	got, err := idn.Workspaces(ctx)
	if err != nil || len(got) != len(want) {
		t.Fatalf("listed %v, want %v: %v", got, want, err)
	}
	for _, w := range want {
		if !slices.Contains(got, ids.WorkspaceID(w)) {
			t.Errorf("%s isn't listed", w)
		}
	}
	var visible int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM workspaces`).Scan(&visible); err != nil || visible != 0 {
		t.Errorf("the owner role sees %d workspaces without naming one: %v", visible, err)
	}
}

// migrationsBefore are the migrations with a number below n.
func migrationsBefore(t *testing.T, n string) fstest.MapFS {
	t.Helper()
	before := fstest.MapFS{}
	files, err := migrations.FS.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if b, err := migrations.FS.ReadFile(f.Name()); err != nil {
			t.Fatal(err)
		} else if f.Name() < n && strings.HasSuffix(f.Name(), ".sql") {
			before[f.Name()] = &fstest.MapFile{Data: b}
		}
	}
	return before
}

// 0008 has the connections that are disabled wait for their broker's confirmation, as the owner under forced row-level
// security, whatever their records say.
func TestMigrateMarksUnconfirmedDisablings(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	owner := ownerPool(t, db)
	before := migrationsBefore(t, "0008")
	if _, err := store.Migrate(ctx, owner, before); err != nil {
		t.Fatal(err)
	}
	record := func(status, account string) []byte {
		b, err := brokerlocal.Marshal(brokerlocal.ConnectionRecord{V: 1, ID: "con_a", Connector: "github", Major: 1, Scope: "shared", Status: status, Account: account})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	active, disabled := record("active", ""), record("disabled", "")
	named := record("active", "person@fstatushdisabled.example") // holds the encoded pair "status": "disabled"
	want := map[string]bool{}
	for _, c := range []struct {
		id, status       string
		record, reported []byte
		pending          bool
	}{
		{"con_active", "active", active, active, false},
		{"con_known", "disabled", disabled, disabled, true},
		{"con_untold", "disabled", active, active, true},
		{"con_outdated", "disabled", disabled, active, true},
		{"con_unknown", "disabled", nil, nil, true},
		{"con_named", "disabled", named, named, true},
	} {
		want[c.id] = c.pending
		var digest []byte
		if c.reported != nil {
			d := sha256.Sum256(c.reported)
			digest = d[:]
		}
		tx, err := db.Admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err == nil { // without the rows it refers to
			_, err = tx.Exec(ctx, `INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin,
				record, record_digest) VALUES ('wsp_a', $1, $1, 'github', 1, 'bgr_a', $2, 'tunnel', $3, $4)`, c.id, c.status, c.record, digest)
		}
		if err == nil {
			err = tx.Commit(ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Migrate(ctx, owner, migrations.FS); err != nil {
		t.Fatal(err)
	}
	for id, pending := range want {
		var got, forced bool
		if err := db.Admin.QueryRow(ctx, `SELECT stops > stops_confirmed, (SELECT relforcerowsecurity FROM pg_class WHERE oid = 'connections'::regclass)
			FROM connections WHERE id = $1`, id).Scan(&got, &forced); err != nil || got != pending || !forced {
			t.Errorf("%s: pending %v, want %v (row-level security forced: %v, %v)", id, got, pending, forced, err)
		}
	}
}

// 0024 gives what a gateway before 0016 removed one stop, which no kept item holds back: not what was removed since, or a
// creation the broker refused. A revoked broker's connection gets one too, which is never owed (ConnectionsOwed).
func TestMigrateStopsWhatWasRemovedUntold(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	owner := ownerPool(t, db)
	if _, err := store.Migrate(ctx, owner, migrationsBefore(t, "0024")); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`SET LOCAL session_replication_role = replica`) // without the rows it refers to
	for id, status := range map[string]string{"brk_a": "active", "brk_r": "revoked"} {
		exec(`INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
			VALUES ('wsp_a', $1, 'bgr_a', '\x01', '\x02', '\x03', $2, 'sas', 'join_' || $1)`, id, status)
	}
	type row struct{ stops, confirmed, end int64 }
	want := map[string]row{}
	for _, c := range []struct {
		id, status, broker string
		digest             []byte
		end                any
		row, want          row
	}{
		{"con_old", "removed", "brk_a", []byte{1}, 0, row{0, 0, 0}, row{1, 0, 0}},
		{"con_old_confirmed", "removed", "brk_a", []byte{1}, 0, row{2, 2, 0}, row{3, 2, 0}},
		{"con_old_waiting", "removed", "brk_a", []byte{1}, 0, row{2, 1, 0}, row{2, 1, 0}},
		{"con_new", "removed", "brk_a", []byte{1}, 1, row{1, 1, 1}, row{1, 1, 1}},
		{"con_never_made", "removed", "brk_a", nil, 0, row{0, 0, 0}, row{0, 0, 0}},
		{"con_revoked", "removed", "brk_r", []byte{1}, 0, row{0, 0, 0}, row{1, 0, 0}},
		{"con_disabled", "disabled", "brk_a", []byte{1}, 0, row{1, 1, 0}, row{1, 1, 0}},
		{"con_active", "active", "brk_a", []byte{1}, nil, row{0, 0, -1}, row{0, 0, -1}},
	} {
		want[c.id] = c.want
		exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, broker_id, status, origin,
			record_digest, stops, stops_confirmed, end_stop) VALUES ('wsp_a', $1, $1, 'github', 1, 'bgr_a', $2, $3, 'tunnel', $4, $5, $6, $7)`,
			c.id, c.broker, c.status, c.digest, c.row.stops, c.row.confirmed, c.end)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Migrate(ctx, owner, migrations.FS); err != nil {
		t.Fatal(err)
	}
	for id, w := range want {
		var got row
		var deleted, forced bool
		if err := db.Admin.QueryRow(ctx, `SELECT stops, stops_confirmed, coalesce(end_stop, -1), kelso_deleted_at_broker(absent_run, absent_revision, record_run, record_revision),
			(SELECT bool_and(relforcerowsecurity) FROM pg_class WHERE oid IN ('connections'::regclass, 'brokers'::regclass))
			FROM connections WHERE id = $1`, id).Scan(&got.stops, &got.confirmed, &got.end, &deleted, &forced); err != nil || got != w || deleted || !forced {
			t.Errorf("%s: %+v, want %+v (deleted %v, row-level security forced %v, %v)", id, got, w, deleted, forced, err)
		}
	}
}

// 0024 runs while a gateway still does, which stores a broker's report: that locks the broker and then its connections.
// Neither the migration nor the report may fail over the other.
func TestMigrateBesideABrokersReport(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	db := emptyDB(t)
	owner := ownerPool(t, db)
	if _, err := store.Migrate(ctx, owner, migrationsBefore(t, "0024")); err != nil {
		t.Fatal(err)
	}
	exec := func(tx pgx.Tx, q string) {
		t.Helper()
		if _, err := tx.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec(rows, `SET LOCAL session_replication_role = replica`) // without the rows it refers to
	exec(rows, `INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
		VALUES ('wsp_a', 'brk_a', 'bgr_a', '\x01', '\x02', '\x03', 'active', 'sas', 'join_a')`)
	exec(rows, `INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, broker_id, status, origin,
		record_digest, end_stop) VALUES ('wsp_a', 'con_a', 'a', 'github', 1, 'bgr_a', 'brk_a', 'removed', 'tunnel', '\x01', 0)`)
	if err := rows.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	report, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = report.Rollback(context.Background()) }()
	exec(report, `SELECT * FROM brokers WHERE id = 'brk_a' FOR NO KEY UPDATE`) // as BrokerLockReport
	migrated := make(chan error, 1)
	go func() { _, err := store.Migrate(ctx, owner, migrations.FS); migrated <- err }()
	for waiting := false; !waiting && len(migrated) == 0; time.Sleep(10 * time.Millisecond) { // until it is through, or waits for the report
		if err := db.Admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE $1::int = ANY (pg_blocking_pids(pid)))`, int32(report.Conn().PgConn().PID())).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	exec(report, `SELECT id FROM connections WHERE id = 'con_a' FOR UPDATE`) // as ConnectionLockAll
	if err := report.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-migrated; err != nil {
		t.Fatal(err)
	}
}

// What the queries take for deleted at the broker (kelso_deleted_at_broker) is what the gateway's code does.
func TestDeletedAtBrokerInGoAndSQL(t *testing.T) {
	db := testkit.NewMigratedDB(t, migrations.FS)
	for _, c := range []struct {
		absent, record [2]int64
		want           bool
	}{
		{[2]int64{0, 0}, [2]int64{0, 0}, false}, // neither the broker's word nor a place
		{[2]int64{0, 0}, [2]int64{1, 5}, false},
		{[2]int64{1, 5}, [2]int64{1, 5}, true},
		{[2]int64{1, 0}, [2]int64{1, 0}, true},
		{[2]int64{1, 5}, [2]int64{1, 6}, false},
		{[2]int64{1, 5}, [2]int64{2, 1}, false},
		{[2]int64{1, 5}, [2]int64{2, 5}, false},
	} {
		var sql bool
		if err := db.Admin.QueryRow(t.Context(), `SELECT kelso_deleted_at_broker($1, $2, $3, $4)`, c.absent[0], c.absent[1], c.record[0], c.record[1]).Scan(&sql); err != nil {
			t.Fatal(err)
		}
		if got := (store.Connection{AbsentRun: c.absent[0], AbsentRevision: c.absent[1], RecordRun: c.record[0], RecordRevision: c.record[1]}).DeletedAtBroker(); got != c.want || sql != c.want {
			t.Errorf("said at %v, known from %v: %v in Go, %v in SQL, want %v", c.absent, c.record, got, sql, c.want)
		}
	}
}

// 0026 gives a stop confirmed before the place of the record known last, and only that. A gateway from before it confirms a
// stop without a place, beside one that knows them: the place of an earlier stop doesn't stand for it, so a store that
// starts before that place loses nothing.
func TestMigrateGivesConfirmedStopsAPlace(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	owner := ownerPool(t, db)
	if _, err := store.Migrate(ctx, owner, migrationsBefore(t, "0026")); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`SET LOCAL session_replication_role = replica`) // without the rows it refers to
	want := map[string][3]int64{}
	for _, c := range []struct {
		id, status            string
		stops, confirmed, run int64
		want                  [3]int64
	}{
		{"con_confirmed", "disabled", 2, 2, 3, [3]int64{2, 3, 7}},
		{"con_removed", "removed", 1, 1, 3, [3]int64{1, 3, 7}},
		{"con_waiting", "disabled", 2, 1, 3, [3]int64{}},
		{"con_no_place", "disabled", 1, 1, 0, [3]int64{}},
		{"con_enabled", "active", 1, 1, 3, [3]int64{}},
		{"con_never", "disabled", 0, 0, 3, [3]int64{}},
	} {
		want[c.id] = c.want
		exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, broker_id, status, origin,
			stops, stops_confirmed, record_run, record_revision) VALUES ('wsp_a', $1, $1, 'github', 1, 'bgr_a', 'brk_a', $2, 'tunnel', $3, $4, $5, 7)`,
			c.id, c.status, c.stops, c.confirmed, c.run)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Migrate(ctx, owner, migrations.FS); err != nil {
		t.Fatal(err)
	}
	for id, w := range want {
		var got [3]int64
		var forced bool
		if err := db.Admin.QueryRow(ctx, `SELECT confirmed_stop, confirmed_run, confirmed_revision,
			(SELECT relforcerowsecurity FROM pg_class WHERE oid = 'connections'::regclass)
			FROM connections WHERE id = $1`, id).Scan(&got[0], &got[1], &got[2], &forced); err != nil || got != w || !forced {
			t.Errorf("%s: %v, want %v (row-level security forced %v, %v)", id, got, w, forced, err)
		}
	}
	lost := func() []string {
		t.Helper()
		ids, err := store.New(db.Admin).ConnectionsStopLost(ctx, "wsp_a", "brk_a", 4, 1)
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(ids)
		return ids
	}
	if got := lost(); !slices.Equal(got, []string{"con_confirmed", "con_removed"}) {
		t.Errorf("lost %v", got)
	}
	// ConnectionStop and ConnectionStopConfirmed as they were before 0026.
	for _, q := range []string{`UPDATE connections SET stops = stops + 1 WHERE id = 'con_confirmed'`,
		`UPDATE connections SET stops_confirmed = least(3, stops) WHERE id = 'con_confirmed' AND stops_confirmed < least(3, stops)`} {
		if _, err := db.Admin.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if got := lost(); !slices.Equal(got, []string{"con_removed"}) {
		t.Errorf("lost once an older gateway confirmed a stop: %v", got)
	}
}

// 0107 calls the responses recorded before it answers, and leaves the approvals and refusals as they are.
func TestMigrateCallsServiceResponsesAnswers(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t)
	owner := ownerPool(t, db)
	if _, err := store.Migrate(ctx, owner, migrationsBefore(t, "0107")); err != nil {
		t.Fatal(err)
	}
	// Without the rows they refer to.
	if _, err := db.Admin.Exec(ctx, `BEGIN; SET LOCAL session_replication_role = replica;
		INSERT INTO approvals (workspace_id, id, call_id, requester_root, requester_leaf, chain, chain_hash, family_id, connection_id, op, tier, dh, summary, policy_version, approvers, expires_at, context)
			SELECT 'wsp_a', id, 'call_a', 'usr_a', 'usr_a', '{usr_a}', '\x00', 'fam_a', 'con_a', 'github.issue.list@1', 'op', '\x00', '', '\x00', '{}', now(), context::jsonb
			FROM (VALUES ('apr_question', '{"service_question": true}'), ('apr_declined', '{"service_question": true}'), ('apr_kelso', '{}')) v (id, context);
		INSERT INTO approval_decisions (workspace_id, id, approval_id, by_principal, level, verdict) VALUES
			('wsp_a', 'apd_1', 'apr_question', 'usr_a', 'owner', 'approve'), ('wsp_a', 'apd_2', 'apr_declined', 'usr_a', 'owner', 'deny'),
			('wsp_a', 'apd_3', 'apr_kelso', 'usr_a', 'owner', 'approve'); COMMIT`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Migrate(ctx, owner, migrations.FS); err != nil {
		t.Fatal(err)
	}
	var verdicts []string
	var forced bool
	if err := db.Admin.QueryRow(ctx, `SELECT array_agg(verdict ORDER BY id), (SELECT bool_and(relforcerowsecurity) FROM pg_class
		WHERE oid IN ('approvals'::regclass, 'approval_decisions'::regclass)) FROM approval_decisions`).Scan(&verdicts, &forced); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(verdicts, []string{"answer", "deny", "approve"}) || !forced {
		t.Error(verdicts, "row-level security forced", forced)
	}
}
