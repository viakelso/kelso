package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

const week = 7 * 24 * time.Hour

// identityFenced are the tables of the identity side that a workspace's marks guard: those with a column that names one,
// except the record itself, the install's row, the managing app's row of the workspace, which becomes "deleted" after the
// seal, and what only names an invite or an enrolment code.
var identityFenced = strings.Fields(`account_emails account_passkeys audit_outbox credential_locators former_pool_stores memberships pool_stores
	session_grants workspace_directory`)

// Without its trigger a table would take a late write of a deleted workspace, and nobody would remove that row again.
func TestEveryTableHasItsFence(t *testing.T) {
	db, _ := open(t, 1)
	const fenced = `SELECT c.relname::text FROM pg_class c JOIN pg_trigger g ON g.tgrelid = c.oid
		WHERE c.relnamespace = to_regnamespace($1) AND g.tgname = 'kelso_fence' AND g.tgenabled = 'O'
			AND g.tgtype & 2 <> 0 AND g.tgtype & 4 <> 0 AND g.tgtype & 16 <> 0` // before insert or update
	tables := slices.Concat(rowsOnly, slices.Collect(maps.Keys(rowsAfter)))
	compareRemoval(t, removalStrings(t, db, fenced, db.Schema), tables, "%s has a fence, but isn't listed")
	compareRemoval(t, removalStrings(t, db, fenced, db.IdentitySchema), identityFenced, "%s has a fence, but isn't listed")

	// What a migration says of a table that stays, and what is said here, are the same.
	stays := removalStrings(t, db, `SELECT c.relname::text FROM pg_class c JOIN pg_trigger g ON g.tgrelid = c.oid
		WHERE c.relnamespace = to_regnamespace($1) AND g.tgname = 'kelso_fence' AND obj_description(g.oid, 'pg_trigger') LIKE 'stays:%'`, db.Schema)
	compareRemoval(t, stays, slices.DeleteFunc(slices.Collect(maps.Keys(staysThere)), func(tb string) bool { return tb == "workspace_fences" }),
		"%s is marked with 'stays:', but not in staysThere")

	compareRemoval(t, tables, slices.Concat(store.RemovalOrder, store.LogRemovalOrder), "%s is in no removal order: add it to store.RemovalOrder, after the tables that refer to it")
}

// asWorkspace runs statements in one transaction as the gateway's login does for the workspace.
func asWorkspace(ctx context.Context, p *pgxpool.Pool, wsp ids.WorkspaceID, statements ...string) error {
	return pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, string(wsp)); err != nil {
			return err
		}
		for _, s := range statements {
			if _, err := tx.Exec(ctx, s); err != nil {
				return err
			}
		}
		return nil
	})
}

func exec(t *testing.T, p *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := p.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// plain runs statements as the superuser with every trigger off, for states a test needs and the gateway makes its own way.
func plain(t *testing.T, db *testkit.DB, sql string, args ...any) {
	t.Helper()
	ctx := context.Background()
	if err := pgx.BeginFunc(ctx, db.Admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, sql, args...)
		return err
	}); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func refusedWith(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%v; want a refusal with %q", err, want)
	}
}

// settle leaves nothing in the workspace that keeps it from being sealed.
func settle(t *testing.T, db *testkit.DB, wsp ids.WorkspaceID) {
	t.Helper()
	plain(t, db, `DELETE FROM kept_items WHERE workspace_id = $1`, string(wsp))
	plain(t, db, `UPDATE approvals SET status = 'executed' WHERE workspace_id = $1 AND status = 'executing'`, string(wsp))
	plain(t, db, `DELETE FROM call_starts WHERE workspace_id = $1`, string(wsp))
	plain(t, db, `UPDATE notify_settings SET lease_until = NULL WHERE workspace_id = $1`, string(wsp))
	plain(t, db, `DELETE FROM audit_entries WHERE workspace_id = $1 AND seq IS NULL`, string(wsp))
	plain(t, db, `UPDATE audit_heads h SET tree_size = coalesce((SELECT max(tree_size) FROM audit_checkpoints c WHERE c.workspace_id = $1), 0)
		WHERE workspace_id = $1`, string(wsp))
}

// sealed closes and seals the workspace under generation gen.
func sealed(t *testing.T, s *store.Store, wsp ids.WorkspaceID, gen int64) {
	t.Helper()
	ctx := context.Background()
	must(t, s.CloseWorkspace(ctx, wsp, gen, 0, 0))
	must(t, s.OutsideRemoved(ctx, wsp, gen, "confirmed"))
	must(t, s.SealWorkspace(ctx, wsp, gen))
}

func removeAll(t *testing.T, s *store.Store, wsp ids.WorkspaceID, gen int64, tables []string) {
	t.Helper()
	for _, tb := range tables {
		for {
			n, err := s.RemoveWorkspaceRows(context.Background(), wsp, gen, tb, 1) // one at a time: a table that refers to itself goes leaf by leaf
			if err != nil {
				t.Fatalf("%s: %v", tb, err)
			}
			if n == 0 {
				break
			}
		}
	}
}

// A deletion leaves no row of the workspace but its mark, whatever the workspace had, and changes nothing of another one.
func TestRemovalLeavesNothing(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	a, b := bootstrap(t, s, "a"), bootstrap(t, s, "b")
	seeded := seedAll(t, db, []workspaceSeed{{a, "zzrlsazz"}, {b, "zzrlsbzz"}}, 0)
	settle(t, db, a)
	// Rows that refer to rows of their own table.
	plain(t, db, `INSERT INTO token_families SELECT (jsonb_populate_record(f, jsonb_build_object('id', 'fam_child', 'parent_family_id', f.id, 'managed_kid', NULL))).*
		FROM token_families f WHERE workspace_id = $1 LIMIT 1`, string(a))
	other, err := digest(db, seeded, b, nil)
	must(t, err)

	sealed(t, s, a, 2) // the seeder gave the fence generation 1
	_, err = s.RemoveWorkspaceRows(ctx, a, 2, "workspace_keys", 10)
	refusedWith(t, err, "keys aren't destroyed")
	for _, call := range []string{"kelso_end_key_material", "kelso_end_keys"} {
		must(t, asWorkspace(ctx, db.App, a, fmt.Sprintf(`SELECT %s('%s', 2, true)`, call, a)))
	}
	removeAll(t, s, a, 2, store.RemovalOrder)
	for _, tb := range store.LogRemovalOrder {
		_, err := s.RemoveWorkspaceRows(ctx, a, 2, tb, 10)
		refusedWith(t, err, "the audit log stays until")
	}
	exec(t, db.Admin, `UPDATE workspace_fences SET log_after = now() WHERE workspace_id = $1`, string(a))
	removeAll(t, s, a, 2, store.LogRemovalOrder)

	for _, tb := range slices.Concat(seeded, []string{"workspaces"}) {
		var n int
		must(t, db.Admin.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{tb}.Sanitize()+` WHERE workspace_id = $1`, string(a)).Scan(&n))
		if want := len(staysThere[tb]); (n > 0) != (want > 0) {
			t.Errorf("%s still has %d rows of the workspace", tb, n)
		}
	}
	if after, err := digest(db, seeded, b, nil); err != nil || after != other {
		t.Errorf("the deletion changed another workspace (%v)", err)
	}
	// Late, and with every row gone.
	if err := asWorkspace(ctx, db.App, a, fmt.Sprintf(`INSERT INTO workspaces (workspace_id, name, slug) VALUES ('%s', 'x', 'x')`, a)); !store.IsDeleting(err) {
		t.Errorf("the workspace could be made again: %v", err)
	}
}

// The function that removes rows is told of no table: one that a later migration adds goes too, in batches of any size
// although its rows refer to each other. Rows that have to stay say so at their table.
func TestRowsOfANewTableAreRemoved(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	a, b := bootstrap(t, s, "a"), bootstrap(t, s, "b")
	settle(t, db, a)
	exec(t, db.Admin, `CREATE TABLE later (workspace_id text NOT NULL REFERENCES workspaces (workspace_id), id int NOT NULL, part int NOT NULL,
		"After" int, after_part int, twin int, PRIMARY KEY (workspace_id, id), UNIQUE (workspace_id, part, id),
		FOREIGN KEY (workspace_id, after_part, "After") REFERENCES later (workspace_id, part, id),
		FOREIGN KEY (workspace_id, twin) REFERENCES later (workspace_id, id))`)
	exec(t, db.Admin, `CREATE TABLE bare (workspace_id text NOT NULL)`)
	exec(t, db.Admin, `SELECT kelso_workspace_table('later')`)
	for _, tb := range []string{"later", "bare"} {
		exec(t, db.Admin, `ALTER TABLE `+tb+` OWNER TO kelso_owner`)
	}
	// A chain by the first reference, another by the second, and a row that names itself.
	for _, wsp := range []ids.WorkspaceID{a, b} {
		must(t, asWorkspace(ctx, db.App, wsp, `INSERT INTO later SELECT current_setting('kelso.workspace'), i, 7,
			CASE WHEN i BETWEEN 2 AND 5 THEN i - 1 END, CASE WHEN i BETWEEN 2 AND 5 THEN 7 END,
			CASE WHEN i BETWEEN 7 AND 9 THEN i - 1 WHEN i = 10 THEN 10 END FROM generate_series(1, 10) i`))
	}
	_, err := s.RemoveWorkspaceRows(ctx, a, 1, "later", 1)
	refusedWith(t, err, "isn't sealed")
	sealed(t, s, a, 1)
	_, err = s.RemoveWorkspaceRows(ctx, a, 1, "bare", 1)
	refusedWith(t, err, "not a table of a workspace")

	exec(t, db.Admin, `COMMENT ON TRIGGER kelso_fence ON later IS 'stays: the test says so'`)
	_, err = s.RemoveWorkspaceRows(ctx, a, 1, "later", 1)
	refusedWith(t, err, "stays: the test says so")
	exec(t, db.Admin, `COMMENT ON TRIGGER kelso_fence ON later IS NULL`)
	removeAll(t, s, a, 1, []string{"later"})
	for wsp, want := range map[ids.WorkspaceID]int{a: 0, b: 10} {
		var n int
		must(t, db.Admin.QueryRow(ctx, `SELECT count(*) FROM later WHERE workspace_id = $1`, string(wsp)).Scan(&n))
		if n != want {
			t.Errorf("%d rows of %s, want %d", n, wsp, want)
		}
	}
}

// newTable makes a table as a later migration does, with a reference to itself.
func newTable(t *testing.T, db *testkit.DB, name, more string) {
	t.Helper()
	exec(t, db.Admin, `CREATE TABLE `+name+` (workspace_id text NOT NULL, id int NOT NULL, other int, PRIMARY KEY (workspace_id, id),
		FOREIGN KEY (workspace_id, other) REFERENCES `+name+`)`+more)
	exec(t, db.Admin, `SELECT kelso_workspace_table('`+name+`')`)
	exec(t, db.Admin, `ALTER TABLE `+name+` OWNER TO kelso_owner`)
}

// The removal runs as the tables' owner. A table that the gateway's login made itself, where it may, would run its own code
// with those rights, and could so end the log's time.
func TestATableOfAnotherOwnerIsRefused(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	a := bootstrap(t, s, "a")
	settle(t, db, a)
	exec(t, db.Admin, `GRANT CREATE ON SCHEMA `+pgx.Identifier{db.Schema}.Sanitize()+` TO kelso_app`)
	for _, sql := range []string{
		`CREATE TABLE foreigner (workspace_id text NOT NULL)`,
		`CREATE FUNCTION foreign_code() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'code ran as %', current_user; END $$`,
		`CREATE TRIGGER kelso_fence BEFORE DELETE ON foreigner FOR EACH STATEMENT EXECUTE FUNCTION foreign_code()`,
		`GRANT ALL ON foreigner TO kelso_owner`,
	} {
		exec(t, db.App, sql)
	}
	sealed(t, s, a, 1)
	_, err := s.RemoveWorkspaceRows(ctx, a, 1, "foreigner", 1)
	refusedWith(t, err, "not a table of a workspace")
}

// Rows that can't be removed are never reported as gone, and a table that the function can't count in batches is refused.
func TestRemovalWithoutProgressIsAnError(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	a := bootstrap(t, s, "a")
	settle(t, db, a)
	newTable(t, db, "ring", "")
	newTable(t, db, "parts", " PARTITION BY LIST (workspace_id)")
	newTable(t, db, "parent", "")
	exec(t, db.Admin, `CREATE TABLE child () INHERITS (parent)`)
	must(t, asWorkspace(ctx, db.App, a, `INSERT INTO ring SELECT current_setting('kelso.workspace'), i, CASE i WHEN 1 THEN 2 WHEN 2 THEN 1 WHEN 3 THEN 1 END
		FROM generate_series(1, 4) i`))
	sealed(t, s, a, 1)
	// 3 and 4 are named by nobody; 1 and 2 name each other.
	n, err := s.RemoveWorkspaceRows(ctx, a, 1, "ring", 10)
	must(t, err)
	if n != 2 {
		t.Errorf("%d rows removed, want 2", n)
	}
	_, err = s.RemoveWorkspaceRows(ctx, a, 1, "ring", 10)
	refusedWith(t, err, "rows of ring remain")
	for _, tb := range []string{"parts", "parent"} {
		_, err = s.RemoveWorkspaceRows(ctx, a, 1, tb, 10)
		refusedWith(t, err, tb+" is partitioned or inherits")
	}
}

// Two gateways that remove at the same time take turns: the later one neither fails nor takes the table for empty.
func TestRemovalsTakeTurns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	db, s := open(t, 8)
	a := bootstrap(t, s, "a")
	settle(t, db, a)
	newTable(t, db, "later", "")
	must(t, asWorkspace(ctx, db.App, a, `INSERT INTO later SELECT current_setting('kelso.workspace'), i FROM generate_series(1, 2) i`))
	sealed(t, s, a, 1)
	first, err := db.App.Begin(ctx)
	must(t, err)
	defer func() { _ = first.Rollback(context.Background()) }()
	_, err = first.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, string(a))
	must(t, err)
	_, err = first.Exec(ctx, `SELECT kelso_remove_rows($1, 1, 'later', 1)`, string(a))
	must(t, err)
	type result struct {
		n   int64
		err error
	}
	second := make(chan result, 1)
	go func() {
		n, err := s.RemoveWorkspaceRows(ctx, a, 1, "later", 1)
		second <- result{n, err}
	}()
	for waits := 0; waits == 0; time.Sleep(5 * time.Millisecond) {
		must(t, db.Admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'
			AND query LIKE '%kelso_remove_rows%'`).Scan(&waits))
	}
	must(t, first.Commit(ctx))
	if r := <-second; r.err != nil || r.n != 1 {
		t.Errorf("the later removal: %d rows, %v; want 1", r.n, r.err)
	}
}

// A new table can belong to the audit log: then its rows wait as the log does.
func TestANewTableCanWaitForTheLog(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	a := bootstrap(t, s, "a")
	settle(t, db, a)
	newTable(t, db, "later", "")
	exec(t, db.Admin, `COMMENT ON TRIGGER kelso_fence ON later IS 'waits for the log: the test says so'`)
	must(t, asWorkspace(ctx, db.App, a, `INSERT INTO later VALUES (current_setting('kelso.workspace'), 1)`))
	sealed(t, s, a, 1)
	_, err := s.RemoveWorkspaceRows(ctx, a, 1, "later", 1)
	refusedWith(t, err, "the audit log stays until")
	plain(t, db, `UPDATE workspace_fences SET log_after = now() - interval '1 second' WHERE workspace_id = $1`, string(a))
	n, err := s.RemoveWorkspaceRows(ctx, a, 1, "later", 1)
	must(t, err)
	if n != 1 {
		t.Errorf("%d rows removed once the log's time is over, want 1", n)
	}
}

// What a gateway had begun before the mark, or does without knowing of it, is refused when it goes on.
func TestLateWritesAreRefused(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	idn := openIdentity(t, db)
	wsp := bootstrap(t, s, "a")
	settle(t, db, wsp)
	idPool, err := pgxpool.New(ctx, db.IdentityDSN)
	must(t, err)
	t.Cleanup(idPool.Close) // after the transactions begun below
	begin := func(p *pgxpool.Pool, read string) pgx.Tx {
		t.Helper()
		tx, err := p.Begin(ctx)
		must(t, err)
		t.Cleanup(func() { _ = tx.Rollback(ctx) })
		_, err = tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, string(wsp))
		must(t, err)
		_, err = tx.Exec(ctx, read)
		must(t, err)
		return tx
	}
	user := `INSERT INTO users (workspace_id, id, handle) VALUES ('` + string(wsp) + `', 'usr_late', 'late')`
	note := `INSERT INTO event_queue SELECT * FROM event_queue WHERE false`
	locator := func(kind string) string {
		return `INSERT INTO credential_locators (kind, public_id, workspace_id) VALUES ('` + kind + `', 'late-` + kind + `', '` + string(wsp) + `')`
	}
	paused, pausedIdentity := begin(db.App, `SELECT count(*) FROM users`), begin(idPool, `SELECT count(*) FROM memberships`)

	must(t, idn.BeginRemoval(ctx, wsp, 1, time.Hour, 0, "test", nil, store.HomeEntry{}))
	must(t, s.CloseWorkspace(ctx, wsp, 1, time.Hour, 0))
	// Closed: nothing begins, the rest goes on.
	if err := asWorkspace(ctx, db.App, wsp, user); !store.IsDeleting(err) {
		t.Errorf("a new user in a closed workspace: %v", err)
	}
	if _, err := idPool.Exec(ctx, locator("invite")); !store.IsDeleting(err) {
		t.Errorf("a new invite's locator in a closed workspace: %v", err)
	}
	must(t, asWorkspace(ctx, db.App, wsp, note, `UPDATE users SET handle = handle`))
	_, err = idPool.Exec(ctx, locator("broker_ca"))
	must(t, err)
	// Restored, and closed again.
	must(t, idn.UndoRemoval(ctx, wsp, 2, nil, store.HomeEntry{}))
	must(t, s.ReopenWorkspace(ctx, wsp, 2))
	must(t, asWorkspace(ctx, db.App, wsp, strings.ReplaceAll(user, "late", "early")))
	must(t, idn.BeginRemoval(ctx, wsp, 3, 0, 0, "test", nil, store.HomeEntry{}))
	must(t, idn.NoteRemoval(ctx, wsp, 3, store.RemovalNote{Step: store.StepFinal}))
	must(t, idn.NoteOutside(ctx, wsp, 3, true, nil, nil, noEntry))
	must(t, idn.SealRemoval(ctx, wsp, 3))
	sealed(t, s, wsp, 3)

	if _, err := paused.Exec(ctx, user); !store.IsDeleting(err) {
		t.Errorf("a transaction that began before the mark: %v", err)
	}
	if _, err := pausedIdentity.Exec(ctx, locator("pat")); !store.IsDeleting(err) {
		t.Errorf("a transaction that began before the mark, on the identity side: %v", err)
	}
	for _, sql := range []string{user, note, `UPDATE users SET handle = 'x'`} {
		if err := asWorkspace(ctx, db.App, wsp, sql); !store.IsDeleting(err) {
			t.Errorf("sealed: %s: %v", sql, err)
		}
	}
	for _, sql := range []string{locator("broker_ca"), `UPDATE credential_locators SET expires_at = now()`,
		`INSERT INTO workspace_directory (workspace_id) VALUES ('` + string(wsp) + `')`} {
		if _, err := idPool.Exec(ctx, sql); !store.IsDeleting(err) {
			t.Errorf("sealed: %s: %v", sql, err)
		}
	}
	// A statement of a repeatable-read transaction could miss the mark.
	tx, err := db.App.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, string(newWorkspace()))
	must(t, err)
	_, err = tx.Exec(ctx, note)
	refusedWith(t, err, "read committed only")
	// Another workspace isn't concerned.
	bootstrap(t, s, "b")
}

// A transaction reads the mark once and relies on it while it holds the lock. It may not rely on it any longer: not after the
// lock went with a savepoint, not for another workspace, and not after it set a mark itself. The next transaction on its
// connection reads the mark again.
func TestMarkIsReadAgain(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	a, b, c := bootstrap(t, s, "a"), bootstrap(t, s, "b"), bootstrap(t, s, "c")
	n := 0
	user := func(wsp ids.WorkspaceID) string {
		n++
		return fmt.Sprintf(`INSERT INTO users (workspace_id, id, handle) VALUES ('%s', 'usr_%d', 'u%d')`, wsp, n, n)
	}
	in := func(wsp ids.WorkspaceID) string {
		return `SELECT set_config('kelso.workspace', '` + string(wsp) + `', true)`
	}
	run := func(tx pgx.Tx, statements ...string) {
		t.Helper()
		for _, sql := range statements {
			if _, err := tx.Exec(ctx, sql); err != nil {
				t.Fatalf("%s: %v", sql, err)
			}
		}
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := db.App.Begin(ctx)
		must(t, err)
		t.Cleanup(func() { _ = tx.Rollback(ctx) })
		return tx
	}

	// The next transaction on the same connection of the pool.
	conn, err := db.App.Acquire(ctx)
	must(t, err)
	defer conn.Release()
	for _, end := range []string{`COMMIT`, `ROLLBACK`} {
		for _, sql := range []string{`BEGIN`, in(c), user(c), end} {
			_, err := conn.Exec(ctx, sql)
			must(t, err)
		}
		var found string
		must(t, conn.QueryRow(ctx, `SELECT coalesce(current_setting('kelso.fence_open', true), '')`).Scan(&found))
		if found != "" {
			t.Errorf("after %s the connection still has %q as open", end, found)
		}
	}
	must(t, s.CloseWorkspace(ctx, c, 1, time.Hour, 0))
	if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		run(tx, in(c))
		_, err := tx.Exec(ctx, user(c))
		return err
	}); !store.IsDeleting(err) {
		t.Errorf("a later transaction of a pooled connection: %v", err)
	}

	tx := begin()
	run(tx, in(a), `SAVEPOINT one`, user(a), user(a), `ROLLBACK TO SAVEPOINT one`)
	must(t, s.CloseWorkspace(ctx, a, 1, time.Hour, 0)) // the lock is free
	if _, err := tx.Exec(ctx, user(a)); !store.IsDeleting(err) {
		t.Errorf("after a savepoint was rolled back: %v", err)
	}
	must(t, tx.Rollback(ctx))

	tx = begin()
	run(tx, in(b), user(b), in(a))
	if _, err := tx.Exec(ctx, user(a)); !store.IsDeleting(err) {
		t.Errorf("a closed workspace after an open one: %v", err)
	}
	must(t, tx.Rollback(ctx))

	// A statement without a row begins no write, so a mark can still be set in its transaction.
	tx = begin()
	run(tx, in(b), `UPDATE users SET handle = handle WHERE false`, fmt.Sprintf(`SELECT kelso_close('%s', 1, '1 h', '0')`, b))
	if _, err := tx.Exec(ctx, user(b)); !store.IsDeleting(err) {
		t.Errorf("after the transaction closed the workspace itself: %v", err)
	}
}

// The check comes before each statement, for the workspace of its transaction. So no statement may write rows of another one,
// or move a row there: that one may be sealed, and nobody would have looked.
func TestOneStatementOneWorkspace(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 2)
	idn := openIdentity(t, db)
	a, b := bootstrap(t, s, "a"), bootstrap(t, s, "b")
	seedAll(t, db, []workspaceSeed{{a, "zzrlsazz"}, {b, "zzrlsbzz"}}, 0)
	const denied = "42501" // insufficient_privilege: row-level security, a missing right, or an append-only table
	refused := func(what string, err error) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != denied {
			t.Errorf("%s: %v", what, err)
		}
	}
	count := func(sql string) (n int) {
		t.Helper()
		must(t, db.Admin.QueryRow(ctx, sql).Scan(&n))
		return n
	}

	user := func(wsp ids.WorkspaceID, id string) string { return fmt.Sprintf(`('%s', 'usr_%s', '%s')`, wsp, id, id) }
	refused("an insert of two workspaces", asWorkspace(ctx, db.App, a,
		`INSERT INTO users (workspace_id, id, handle) VALUES `+user(a, "two")+`, `+user(b, "two")))
	if n := count(`SELECT count(*) FROM users WHERE id = 'usr_two'`); n != 0 {
		t.Errorf("%d rows of a refused statement stayed", n)
	}
	for _, tb := range slices.Concat(store.RemovalOrder, store.LogRemovalOrder) {
		err := asWorkspace(ctx, db.App, a, fmt.Sprintf(`UPDATE %s SET workspace_id = '%s'`, pgx.Identifier{tb}.Sanitize(), b))
		if tb == "connection_policies" { // its own trigger comes first
			refusedWith(t, err, "only a personal connection's owner")
			continue
		}
		refused("a row moved in "+tb, err)
	}
	// The identity side has no row-level security: there each row is checked.
	idPool, err := pgxpool.New(ctx, db.IdentityDSN)
	must(t, err)
	t.Cleanup(idPool.Close)
	locator := func(wsp ids.WorkspaceID, id string) string { return fmt.Sprintf(`('pat', '%s', '%s')`, id, wsp) }
	insert := `INSERT INTO credential_locators (kind, public_id, workspace_id) VALUES `
	_, err = idPool.Exec(ctx, insert+locator(a, "a")+`, `+locator(b, "b"))
	must(t, err)
	for _, to := range []ids.WorkspaceID{a, b} {
		_, err = idPool.Exec(ctx, `UPDATE credential_locators SET workspace_id = $1 WHERE public_id IN ('a', 'b')`, string(to))
		refused("locators moved between workspaces", err)
	}
	must(t, idn.BeginRemoval(ctx, b, 1, 0, 0, "test", nil, store.HomeEntry{}))
	must(t, idn.NoteRemoval(ctx, b, 1, store.RemovalNote{Step: store.StepFinal}))
	must(t, idn.NoteOutside(ctx, b, 1, true, nil, nil, noEntry))
	must(t, idn.SealRemoval(ctx, b, 1))
	if _, err := idPool.Exec(ctx, insert+locator(a, "two")+`, `+locator(b, "three")); !store.IsDeleting(err) {
		t.Errorf("an insert for an open and a sealed workspace: %v", err)
	}
	if n := count(`SELECT count(*) FROM ` + pgx.Identifier{db.IdentitySchema, "credential_locators"}.Sanitize() + ` WHERE public_id IN ('two', 'three')`); n != 0 {
		t.Errorf("%d locators of a refused statement stayed", n)
	}
	_, err = idPool.Exec(ctx, `UPDATE credential_locators SET workspace_id = $1 WHERE public_id = 'b'`, string(a))
	refused("a locator moved out of a sealed workspace", err)
}

// The check trusts two settings: kelso.workspace, which it reads before the statement runs, and kelso.fence_open. A query that
// sets the first writes to a workspace nobody checked, and whoever sets the second isn't checked at all.
func TestNobodyGetsAroundTheFence(t *testing.T) {
	db, _ := open(t, 1)
	setting := regexp.MustCompile(`(?i)set_config\s*\(\s*([^,]*?)\s*,`)
	writes := regexp.MustCompile(`(?i)\b(INSERT\s+INTO|UPDATE|DELETE\s+FROM|MERGE\s+INTO|EXECUTE)\b`)
	const open, workspace = "'kelso.fence_open'", "'kelso.workspace'"

	// The functions, as all migrations together leave them.
	rows, err := db.Admin.Query(context.Background(), `SELECT p.proname::text, p.prosrc, coalesce(array_to_string(p.proconfig, ' '), ''), p.prosecdef,
        has_function_privilege('kelso_app', p.oid, 'EXECUTE') OR has_function_privilege($3, p.oid, 'EXECUTE')
		FROM pg_proc p WHERE p.pronamespace IN (to_regnamespace($1), to_regnamespace($2))`, db.Schema, db.IdentitySchema, db.IdentityRole)
	must(t, err)
	var name, body, config string
	var definer, runtime bool
	noted := map[string]bool{}
	_, err = pgx.ForEachRow(rows, []any{&name, &body, &config, &definer, &runtime}, func() error {
		if strings.Contains(config, "kelso.") {
			t.Errorf("%s runs with a setting of the check: %s", name, config)
		}
		for _, m := range setting.FindAllStringSubmatch(body, -1) {
			switch {
			case m[1] == open && (name == "kelso_fence" || name == "kelso_fence_alone"):
				noted[name] = true
			case m[1] == workspace && name == "kelso_restore_managed" && !definer && !runtime:
				// Offline only: the owner resets managed authority across workspaces. Neither runtime login may enter it.
			case m[1] == workspace && !writes.MatchString(body): // looks into several workspaces, one after the other
			default:
				t.Errorf("the function %s sets %s", name, m[1])
			}
		}
		return nil
	})
	must(t, err)
	if len(noted) != 2 {
		t.Errorf("found the setting only in %v", noted)
	}

	// The queries, the migrations' own statements and the code of the gateway.
	files := 0
	gateway := os.DirFS("../..")
	must(t, fs.WalkDir(gateway, ".", func(f string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(f, "_test.go") || !strings.HasSuffix(f, ".sql") && !strings.HasSuffix(f, ".go") {
			return err
		}
		files++
		b, err := fs.ReadFile(gateway, f)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "kelso.fence_open") && path.Base(f) != "0020_workspace_removal.sql" {
			t.Errorf("%s names kelso.fence_open", f)
		}
		if strings.Contains(f, "store/queries/") {
			for _, m := range setting.FindAllStringSubmatch(string(b), -1) {
				if m[1] != "'kelso.actor'" && m[1] != "'lock_timeout'" { // fixed names, and none the check trusts
					t.Errorf("%s sets %s", f, m[1])
				}
			}
		}
		return nil
	}))
	if files < 100 {
		t.Errorf("only %d files found", files)
	}
}

// A kept item the service has answered for replaces its tentative one in a closed workspace; one of a new call is refused, so
// that the service isn't asked.
func TestKeptItemsInAClosedWorkspace(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	a, b := bootstrap(t, s, "a"), bootstrap(t, s, "b")
	seedAll(t, db, []workspaceSeed{{a, "zzrlsazz"}, {b, "zzrlsbzz"}}, 0)
	must(t, s.CloseWorkspace(ctx, a, 2, 0, 0))
	like := func(item, call string) string {
		return fmt.Sprintf(`INSERT INTO kept_items SELECT (jsonb_populate_record(k, jsonb_build_object('item', '%s') || %s)).*
			FROM kept_items k LIMIT 1`, item, call)
	}
	must(t, asWorkspace(ctx, db.App, a, like("answered", `'{}'`)))
	if err := asWorkspace(ctx, db.App, a, like("new", `'{"call_id": "another"}'`)); !store.IsDeleting(err) {
		t.Errorf("a new call's item: %v", err)
	}
}

// The database checks each step for itself: called too early, for another workspace or by an old attempt, it refuses.
func TestRemovalStepsAreChecked(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	idn := openIdentity(t, db)
	a, b := bootstrap(t, s, "a"), bootstrap(t, s, "b")
	seedAll(t, db, []workspaceSeed{{a, "zzrlsazz"}, {b, "zzrlsbzz"}}, 0)
	settle(t, db, a)

	_, err := s.RemoveWorkspaceRows(ctx, a, 1, "users", 10)
	refusedWith(t, err, "isn't sealed")
	refusedWith(t, s.SealWorkspace(ctx, a, 1), "isn't closed")
	must(t, s.CloseWorkspace(ctx, a, 2, time.Hour, 0))
	refusedWith(t, s.CloseWorkspace(ctx, a, 1, 0, 0), "generation 2")
	refusedWith(t, s.CloseWorkspace(ctx, a, 3, 0, 0), "generation 2")
	refusedWith(t, s.SealWorkspace(ctx, a, 1), "isn't closed")
	refusedWith(t, s.SealWorkspace(ctx, a, 2), "can still be restored")
	refusedWith(t, s.OutsideRemoved(ctx, a, 2, "confirmed"), "can still be restored")
	must(t, s.CloseWorkspace(ctx, a, 2, 0, 0)) // the grace period ends sooner
	must(t, s.CloseWorkspace(ctx, a, 2, time.Hour, 0))
	refusedWith(t, s.SealWorkspace(ctx, a, 2), "haven't confirmed")
	must(t, s.OutsideRemoved(ctx, a, 2, "confirmed"))
	refusedWith(t, s.ReopenWorkspace(ctx, a, 3), "can't be restored")
	for _, c := range []struct{ why, set, undo string }{
		{"an approved call runs", `UPDATE approvals SET status = 'executing'`, `UPDATE approvals SET status = 'executed'`},
		{"a recorded call hasn't ended", `INSERT INTO call_starts SELECT (jsonb_populate_record(c, '{"workspace_id": "` + string(a) + `"}')).* FROM call_starts c`,
			`DELETE FROM call_starts WHERE workspace_id = '` + string(a) + `'`},
		{"a notification is being sent", `UPDATE notify_settings SET lease_until = now() + interval '1 h'`, `UPDATE notify_settings SET lease_until = now()`},
		{"has no decision", `INSERT INTO kept_items SELECT (jsonb_populate_record(k, '{"workspace_id": "` + string(a) + `", "left_code": null}')).* FROM kept_items k`,
			`DELETE FROM kept_items WHERE workspace_id = '` + string(a) + `'`},
		{"isn't signed to the end", `UPDATE audit_heads SET tree_size = tree_size + 1`, `UPDATE audit_heads SET tree_size = tree_size - 1`},
		{"isn't signed to the end", `UPDATE audit_entries SET seq = NULL`, `UPDATE audit_entries SET seq = 1`},
	} {
		plain(t, db, c.set)
		refusedWith(t, s.SealWorkspace(ctx, a, 2), c.why)
		plain(t, db, c.undo)
	}
	must(t, s.SealWorkspace(ctx, a, 2))
	must(t, s.SealWorkspace(ctx, a, 2))
	refusedWith(t, s.ReopenWorkspace(ctx, a, 3), "sealed")
	refusedWith(t, s.CloseWorkspace(ctx, a, 3, 0, 0), "sealed")

	for _, table := range []string{"workspace_fences", "kelso_migrations", "pg_class", "users; DROP TABLE users", ""} {
		_, err := s.RemoveWorkspaceRows(ctx, a, 2, table, 10)
		refusedWith(t, err, "not a table of a workspace")
	}
	_, err = s.RemoveWorkspaceRows(ctx, a, 1, "users", 10)
	refusedWith(t, err, "at this generation")
	_, err = s.RemoveWorkspaceRows(ctx, a, 2, "users", store.RemovalBatch+1)
	refusedWith(t, err, "bad arguments")
	_, err = s.RemoveWorkspaceRows(ctx, b, 2, "users", 10)
	refusedWith(t, err, "isn't sealed")
	// The workspace named isn't the transaction's.
	for _, call := range []string{`kelso_remove_rows('%s', 2, 'users', 10)`, `kelso_end_keys('%s', 2, true)`, `kelso_end_key_material('%s', 2, true)`,
		`kelso_seal('%s', 2)`, `kelso_close('%s', 3, '0', '0')`, `kelso_reopen('%s', 3)`, `kelso_outside_done('%s', 2, 'x')`} {
		refusedWith(t, asWorkspace(ctx, db.App, b, `SELECT `+fmt.Sprintf(call, a)), "bad arguments")
	}
	// Only the functions change a mark, and only they remove what is append-only.
	for _, sql := range []string{`UPDATE workspace_fences SET state = 'open'`, `DELETE FROM workspace_fences`, `INSERT INTO workspace_fences SELECT * FROM workspace_fences`} {
		refusedWith(t, asWorkspace(ctx, db.App, a, sql), "permission denied")
	}
	exec(t, db.Admin, `UPDATE workspace_fences SET log_after = now() WHERE workspace_id = $1`, string(a))
	for _, sql := range []string{`DELETE FROM audit_checkpoints`, `DELETE FROM audit_tree_hashes`} {
		if err := asWorkspace(ctx, db.App, a, sql); err == nil {
			t.Errorf("%s as the gateway's login", sql)
		}
	}
	// Objects of the caller's own don't stand in for the real ones.
	hostile := []string{`CREATE TEMP TABLE workspace_fences (workspace_id text, generation bigint, state text, log_after timestamptz)`,
		`INSERT INTO workspace_fences VALUES ('` + string(b) + `', 1, 'sealed', now())`, `CREATE TEMP TABLE users (workspace_id text)`,
		`SET LOCAL search_path = pg_temp, ` + pgx.Identifier{db.Schema}.Sanitize()}
	refusedWith(t, asWorkspace(ctx, db.App, b, append(hostile, `SELECT `+pgx.Identifier{db.Schema}.Sanitize()+`.kelso_remove_rows('`+string(b)+`', 1, 'users', 10)`)...),
		"isn't sealed")

	// The identity side.
	refusedWith(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepFinal}), "no deletion at this generation")
	must(t, idn.BeginRemoval(ctx, a, 1, time.Hour, 0, "test", nil, store.HomeEntry{}))
	refusedWith(t, idn.NoteOutside(ctx, a, 1, true, nil, nil, noEntry), "isn't there yet")
	refusedWith(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepFinal}), "isn't there yet")
	refusedWith(t, idn.SealRemoval(ctx, a, 1), "can still be restored")
	must(t, idn.BeginRemoval(ctx, a, 1, 0, 0, "test", nil, store.HomeEntry{}))
	refusedWith(t, idn.SealRemoval(ctx, a, 1), "haven't confirmed")
	refusedWith(t, idn.NoteOutside(ctx, a, 1, true, nil, nil, noEntry), "isn't there yet")
	must(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepFinal}))
	refusedWith(t, idn.UndoRemoval(ctx, a, 2, nil, store.HomeEntry{}), "can't be restored")
	must(t, idn.NoteOutside(ctx, a, 1, true, nil, nil, noEntry))
	refusedWith(t, idn.UndoRemoval(ctx, a, 2, nil, store.HomeEntry{}), "can't be restored")
	outbox := pgx.Identifier{db.IdentitySchema, "audit_outbox"}.Sanitize()
	exec(t, db.Admin, `INSERT INTO `+outbox+` (workspace_id, entry) VALUES ($1, '{}')`, string(a))
	refusedWith(t, idn.SealRemoval(ctx, a, 1), "entries for its audit log wait")
	exec(t, db.Admin, `DELETE FROM `+outbox)
	refusedWith(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepKeys}), "isn't there yet")
	must(t, idn.SealRemoval(ctx, a, 1))
	refusedWith(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepRows}), "isn't there yet")
	refusedWith(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepKeys}), "isn't there yet")
	refusedWith(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepLogKept}), "isn't there yet")
	must(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepLogKept, Checkpoint: new(string), Keys: json.RawMessage(`[]`)}))
	must(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepKeys}))
	refusedWith(t, idn.RemoveWorkspace(ctx, a, 2, nil), "isn't sealed at this generation")
	must(t, idn.RemoveWorkspace(ctx, a, 1, nil))
	must(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepRows}))
	refusedWith(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepLog}), "isn't there yet")
	refusedWith(t, idn.UndoRemoval(ctx, a, 2, nil, store.HomeEntry{}), "sealed")
	exec(t, db.Admin, `UPDATE `+pgx.Identifier{db.IdentitySchema, "instance"}.Sanitize()+` SET operator_workspace = $1`, string(b))
	exec(t, db.Admin, `INSERT INTO `+pgx.Identifier{db.IdentitySchema, "instance"}.Sanitize()+` (rp_id, origin, operator_workspace) SELECT 'localhost', 'http://localhost', $1
		WHERE NOT EXISTS (SELECT 1 FROM `+pgx.Identifier{db.IdentitySchema, "instance"}.Sanitize()+`)`, string(b))
	refusedWith(t, idn.BeginRemoval(ctx, b, 1, 0, 0, "test", nil, store.HomeEntry{}), "the install's own")
	refusedWith(t, s.CloseWorkspace(ctx, b, 2, 0, 0), "workspace of the install")
}

func noEntry(string, json.RawMessage) (store.HomeEntry, error) { return store.HomeEntry{}, nil }

// A restore that meets the step after which there is none waits for it and then loses. Were it to win as well, a workspace would
// be back whose things at brokers and browser hosts are being removed.
func TestRestoreAgainstTheFinalStep(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	idn := openIdentity(t, db)
	wsp := bootstrap(t, s, "a")
	must(t, idn.BeginRemoval(ctx, wsp, 1, time.Hour, 0, "test", nil, store.HomeEntry{}))

	in := pgx.Identifier{db.IdentitySchema}.Sanitize()
	tx, err := db.Admin.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	// The rest of the grace period is skipped at the same moment, or the restore would have no reason to wait.
	_, err = tx.Exec(ctx, `UPDATE `+in+`.workspace_removals SET rows_after = clock_timestamp() WHERE workspace_id = $1`, string(wsp))
	must(t, err)
	_, err = tx.Exec(ctx, `SELECT `+in+`.kelso_removal_note($1, 1, 'final', '{}')`, string(wsp))
	must(t, err)
	undone := make(chan error, 1)
	go func() { undone <- idn.UndoRemoval(ctx, wsp, 2, nil, store.HomeEntry{}) }()
	for n := 0; n == 0; time.Sleep(5 * time.Millisecond) {
		must(t, db.Admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'
			AND query LIKE 'SELECT kelso_removal_undo%'`).Scan(&n))
	}
	must(t, tx.Commit(ctx))
	refusedWith(t, <-undone, "can't be restored")

	var state string
	must(t, db.Admin.QueryRow(ctx, `SELECT state FROM `+in+`.workspace_removals WHERE workspace_id = $1`, string(wsp)).Scan(&state))
	if state != "closed" {
		t.Errorf("the deletion is %s after its final step", state)
	}
}

// A pool's word that a store is gone counts for its present connection alone. So while the step that relies on it is being recorded, the
// pool doesn't connect again, perhaps from a backup, and the store doesn't come back. If that came first, the step isn't recorded
// before the pool has said it anew.
func TestOutsideStepAgainstAPoolThatComesBack(t *testing.T) {
	ctx := context.Background()
	db, s, idn := openBoth(t)
	wsp, home, pools := bootstrap(t, s, "a"), bootstrap(t, s, "b"), brokerpools.New(idn)
	in := pgx.Identifier{db.IdentitySchema}.Sanitize()
	exec(t, db.Admin, `INSERT INTO `+in+`.broker_pools (join_token_id, workspace_id, secret_hash, trust_bundle_hash, expires_at, status, id, identity_pub,
		sealing_pub, sas, epoch, created_at) VALUES ('join_a', $1, '\x00', '\x00', now(), 'active', 'brk_pool', '\x00', '\x00', 'sas', 1, now())`, string(home))
	exec(t, db.Admin, `INSERT INTO `+in+`.pool_stores (workspace_id, pool_id, app_id, state, enrolment_id, broker_id, sealing_pub, gone_epoch, gone_at,
		created_at, changed_at) VALUES ($1, 'brk_pool', 'app_one', 'removed', 'enr_a', 'brk_a', '\x00', 1, now(), now(), now())`, string(wsp))
	must(t, idn.BeginRemoval(ctx, wsp, 1, 0, 0, "test", nil, store.HomeEntry{}))
	must(t, idn.NoteRemoval(ctx, wsp, 1, store.RemovalNote{Step: store.StepFinal}))
	gone := func(epoch int64) {
		t.Helper()
		_, err := pools.Gone(ctx, wsp, epoch, time.Now(), func(brokerpools.Store) bool { return true }, nil)
		must(t, err)
	}
	// waits returns once a statement like query waits for a lock. It fails when done has something before that.
	waits := func(query string, done <-chan error) {
		t.Helper()
		for n := 0; n == 0; time.Sleep(5 * time.Millisecond) {
			select {
			case err := <-done:
				t.Errorf("%s didn't wait: %v", query, err)
				return
			default:
			}
			must(t, db.Admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'
				AND query LIKE '%' || $1 || '%'`, query).Scan(&n))
		}
	}

	for _, first := range []struct {
		name, sql string
		epoch     int64 // the pool's afterwards
	}{
		{"the store comes back", `UPDATE ` + in + `.pool_stores SET state = 'removing', gone_epoch = NULL, gone_at = NULL`, 1},
		{"the pool connects", `UPDATE ` + in + `.broker_pools SET epoch = epoch + 1`, 2},
	} {
		tx, err := db.Admin.Begin(ctx)
		must(t, err)
		_, err = tx.Exec(ctx, first.sql)
		must(t, err)
		noted := make(chan error, 1)
		go func() { noted <- idn.NoteOutside(ctx, wsp, 1, false, nil, nil, noEntry) }()
		waits("kelso_removal_note", noted)
		must(t, tx.Commit(ctx))
		if t.Failed() {
			t.Fatalf("recorded while %s", first.name)
		}
		refusedWith(t, <-noted, "hasn't ended")
		gone(first.epoch)
	}

	connected := make(chan error, 1)
	must(t, idn.NoteOutside(ctx, wsp, 1, false, nil, nil, func(credentials string, _ json.RawMessage) (store.HomeEntry, error) {
		if credentials != "destroyed" {
			t.Errorf("the record says %s", credentials)
		}
		go func() {
			_, err := pools.Connected(ctx, "brk_pool", "run", "1.0.0", time.Now())
			connected <- err
		}()
		waits("UPDATE broker_pools", connected)
		return store.HomeEntry{}, nil
	}))
	if !t.Failed() {
		must(t, <-connected)
	}
}

// What somebody chose for the workspace goes with its rows, although its own row stays with the log: also a setting that a
// later migration adds.
func TestClearedWorkspaceKeepsNoSetting(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 4)
	a, b := bootstrap(t, s, "a"), bootstrap(t, s, "b")
	settle(t, db, a)
	exec(t, db.Admin, `ALTER TABLE workspaces ADD COLUMN later text NOT NULL DEFAULT 'none'`)
	plain(t, db, `UPDATE workspaces SET later = 'chosen', invite_ttl_s = 77, shared_person_accounts = true, browser_unclear_start = 'wait',
		settings = '{"chosen": 1}'`)
	refusedWith(t, s.ClearWorkspace(ctx, a, 1), "isn't sealed")
	sealed(t, s, a, 1)
	must(t, s.ClearWorkspace(ctx, a, 1))
	for wsp, want := range map[ids.WorkspaceID]string{a: "deleted none - false free {}", b: "b chosen 77 true wait {\"chosen\": 1}"} {
		var got string
		must(t, db.Admin.QueryRow(ctx, `SELECT concat_ws(' ', CASE name WHEN 'deleted' THEN name ELSE 'b' END, later, coalesce(invite_ttl_s::text, '-'),
			shared_person_accounts::text, browser_unclear_start, settings::text) FROM workspaces WHERE workspace_id = $1`, string(wsp)).Scan(&got))
		if got != want {
			t.Errorf("%s has %q, want %q", wsp, got, want)
		}
	}
}

// The log's time is at least seven days after the deletion began, also without a grace period: whoever stole a key can't
// remove the traces sooner.
func TestLogStaysSevenDays(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 2)
	idn := openIdentity(t, db)
	wsp := bootstrap(t, s, "a")
	must(t, s.CloseWorkspace(ctx, wsp, 1, 0, time.Minute))
	must(t, idn.BeginRemoval(ctx, wsp, 1, 0, time.Minute, "test", nil, store.HomeEntry{}))
	for _, tb := range []string{"workspace_fences", db.IdentitySchema + ".workspace_removals"} {
		var stays time.Duration
		must(t, db.Admin.QueryRow(ctx, `SELECT log_after - closed_at FROM `+tb).Scan(&stays))
		if stays != week {
			t.Errorf("%s: the log stays for %v", tb, stays)
		}
	}
}

// Nobody who waits for a mark, a row or a removal waits for ever, and Postgres never has to end one of them.
func TestFenceNeverDeadlocks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	db, s := open(t, 8)
	wsp := bootstrap(t, s, "a")
	settle(t, db, wsp)
	noDeadlock := func(what string, err error) {
		t.Helper()
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "40P01" {
			t.Errorf("%s: deadlock", what)
		}
	}
	hold := func() pgx.Tx {
		t.Helper()
		tx, err := db.App.Begin(ctx)
		must(t, err)
		_, err = tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, string(wsp))
		must(t, err)
		return tx
	}
	waiting := func(like string) {
		t.Helper()
		for ctx.Err() == nil {
			var n int
			must(t, db.Admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'
				AND query LIKE $1`, like).Scan(&n))
			if n > 0 {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("nothing waits with %s", like)
	}

	// first has the lock shared and wants second's row; a mark waits for first; second wants the lock shared, behind the mark.
	first, second := hold(), hold()
	_, err := first.Exec(ctx, `UPDATE workspaces SET name = name`)
	must(t, err)
	_, err = second.Exec(ctx, `SELECT 1 FROM users FOR UPDATE`)
	must(t, err)
	done := make(chan error, 3)
	go func() { done <- s.CloseWorkspace(ctx, wsp, 1, 0, 0) }()
	waiting(`SELECT kelso_close%`)
	firstDone := make(chan error, 1)
	go func() {
		_, err := first.Exec(ctx, `UPDATE users SET handle = handle`)
		firstDone <- errors.Join(err, first.Commit(ctx))
	}()
	waiting(`UPDATE users%`)
	_, err = second.Exec(ctx, `UPDATE roles SET name = name`)
	noDeadlock("the writer with the row", err)
	must(t, err)
	must(t, second.Commit(ctx))
	must(t, <-firstDone)
	must(t, <-done)

	// A writer holds a row and stops before its next write; the workspace is sealed, a removal waits for the row, and a restore
	// and a second seal come too.
	must(t, s.OutsideRemoved(ctx, wsp, 1, "confirmed"))
	writer := hold()
	_, err = writer.Exec(ctx, `SELECT 1 FROM users FOR UPDATE`)
	must(t, err)
	must(t, s.SealWorkspace(ctx, wsp, 1))
	go func() {
		for _, tb := range store.RemovalOrder[:slices.Index(store.RemovalOrder, "users")+1] {
			if tb == "workspace_keys" || tb == "workspace_key_material" {
				continue
			}
			if _, err := s.RemoveWorkspaceRows(ctx, wsp, 1, tb, store.RemovalBatch); err != nil {
				done <- fmt.Errorf("%s: %w", tb, err)
				return
			}
		}
		done <- nil
	}()
	waiting(`SELECT kelso_remove_rows%`)
	refusedWith(t, s.ReopenWorkspace(ctx, wsp, 2), "sealed")
	must(t, s.SealWorkspace(ctx, wsp, 1))
	if _, err := writer.Exec(ctx, `UPDATE users SET handle = handle`); !store.IsDeleting(err) {
		t.Errorf("the writer: %v", err)
	}
	_ = writer.Rollback(ctx)
	err = <-done
	noDeadlock("the removal", err)
	must(t, err)

	// A mark is never set in a transaction that has locked rows, which could wait for each other with a writer.
	refusedWith(t, asWorkspace(ctx, db.App, wsp, `SELECT 1 FROM roles FOR UPDATE`, `SELECT kelso_reopen('`+string(wsp)+`', 2)`), "sealed")
	free := bootstrap(t, s, "b")
	refusedWith(t, asWorkspace(ctx, db.App, free, `SELECT 1 FROM roles FOR UPDATE`, `SELECT kelso_close('`+string(free)+`', 1, '0', '0')`), "transaction of its own")
}
