// Package storetest holds test-only inspection and seeding for packages outside the store, for rows no production
// query reads or writes. It never ships: only _test.go files import it.
//
// It opens its own pool from a DSN (conformance/testkit's AppDSN, the gateway's role) and runs each statement in a
// transaction with kelso.workspace set, under row-level security like store.WithWorkspace. Every statement lives here,
// inside gateway/internal/store, so tests elsewhere hold no SQL.
package storetest

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// DB is a test's own pool on the gateway's role.
type DB struct {
	t    testing.TB
	pool *pgxpool.Pool
}

// Open opens a pool of at most two connections on dsn, closed when the test ends.
func Open(t testing.TB, dsn string) *DB {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 2
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return &DB{t: t, pool: pool}
}

// workspace runs fn in a transaction of ten.
func (d *DB) workspace(wsp ids.WorkspaceID, fn func(tx pgx.Tx) error) {
	d.t.Helper()
	ctx := context.Background()
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, string(wsp)); err != nil {
			return err
		}
		return fn(tx)
	})
	if err != nil {
		d.t.Fatal(err)
	}
}

func (d *DB) count(wsp ids.WorkspaceID, sql string, args ...any) int {
	d.t.Helper()
	var n int
	d.workspace(wsp, func(tx pgx.Tx) error { return tx.QueryRow(context.Background(), sql, args...).Scan(&n) })
	return n
}

// Backends counts the connections of this DSN's role and application_name other than the asking one: the event
// queue's listener (LISTEN kelso_events), the busy ones (active, not LISTEN), and all of them. A test gives its
// pools their own application_name so that other tests sharing the server don't count.
func (d *DB) Backends() (listeners, busy, total int) {
	d.t.Helper()
	err := d.pool.QueryRow(context.Background(), `
		SELECT count(*) FILTER (WHERE query LIKE 'LISTEN %kelso_events%'),
		       count(*) FILTER (WHERE state = 'active' AND query NOT LIKE 'LISTEN%'),
		       count(*)
		FROM pg_stat_activity
		WHERE usename = current_user AND application_name = current_setting('application_name')
		  AND pid <> pg_backend_pid()`).Scan(&listeners, &busy, &total)
	if err != nil {
		d.t.Fatal(err)
	}
	return listeners, busy, total
}

// QueuedEvents counts the workspace's queued events of the subscriptions subs plus those with the ids events.
func (d *DB) QueuedEvents(wsp ids.WorkspaceID, subs, events []string) int {
	d.t.Helper()
	return d.count(wsp, `SELECT count(*) FROM event_queue
		WHERE workspace_id = $1 AND (subscription_id = ANY($2::text[]) OR event_id = ANY($3::text[]))`,
		string(wsp), subs, events)
}

// Subscriptions counts the workspace's subscriptions among ids.
func (d *DB) Subscriptions(wsp ids.WorkspaceID, subIDs []string) int {
	d.t.Helper()
	return d.count(wsp, `SELECT count(*) FROM subscriptions WHERE workspace_id = $1 AND id = ANY($2::text[])`,
		string(wsp), subIDs)
}

// EventBodies returns every queued ciphertext of the workspace.
func (d *DB) EventBodies(wsp ids.WorkspaceID) [][]byte {
	d.t.Helper()
	var out [][]byte
	d.workspace(wsp, func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), `SELECT body_enc FROM event_queue WHERE workspace_id = $1`, string(wsp))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[[]byte])
		return err
	})
	return out
}

// SubscriptionRows returns every subscription row of the workspace as text, wrapped keys included.
func (d *DB) SubscriptionRows(wsp ids.WorkspaceID) string {
	d.t.Helper()
	var s string
	d.workspace(wsp, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(),
			`SELECT coalesce(string_agg(s::text, ','), '') FROM subscriptions s WHERE s.workspace_id = $1`, string(wsp)).Scan(&s)
	})
	return s
}

// SeedSource inserts a minimal source row on an existing connection (sources proper belong to the watches).
func (d *DB) SeedSource(wsp ids.WorkspaceID, id, connection, kind, root string, exp time.Time) {
	d.t.Helper()
	d.workspace(wsp, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO sources (workspace_id, id, connection_id, kind, args, args_hash,
			root_principal_id, cap_s, min_s, max_s, exp) VALUES ($1, $2, $3, $4, '\x01', '\x01', $5, 60, 30, 60, $6)`,
			string(wsp), id, connection, kind, root, exp)
		return err
	})
}

// RefuseHandOut makes the database refuse to count a delivery of a queued event, until restore.
func RefuseHandOut(t testing.TB, db *testkit.DB) (restore func()) {
	t.Helper()
	run := func(sql string) {
		t.Helper()
		if _, err := db.Admin.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	run(`CREATE FUNCTION test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$`)
	run(`CREATE TRIGGER test_refuse BEFORE UPDATE OF deliveries ON event_queue FOR EACH ROW EXECUTE FUNCTION test_refuse()`)
	return func() { run(`DROP TRIGGER test_refuse ON event_queue`) }
}

// SlowHandOut makes the first commit that counts a delivery of a queued event take this long. It succeeds even if its client gives
// up meanwhile, as when the client's cancel comes too late.
func SlowHandOut(t testing.TB, db *testkit.DB, by time.Duration) {
	t.Helper()
	for _, sql := range []string{
		`CREATE SEQUENCE test_slow`,
		`GRANT USAGE ON SEQUENCE test_slow TO PUBLIC`,
		`CREATE FUNCTION test_slow() RETURNS trigger LANGUAGE plpgsql AS $$
			DECLARE til timestamptz := clock_timestamp() + make_interval(secs => TG_ARGV[0]::float8);
			BEGIN
				IF NEW.deliveries > OLD.deliveries AND nextval('test_slow') = 1 THEN
					WHILE clock_timestamp() < til LOOP
						BEGIN
							PERFORM pg_sleep(0.01);
						EXCEPTION WHEN query_canceled THEN NULL;
						END;
					END LOOP;
				END IF;
				RETURN NULL;
			END $$`,
		fmt.Sprintf(`CREATE CONSTRAINT TRIGGER test_slow AFTER UPDATE ON event_queue DEFERRABLE INITIALLY DEFERRED
			FOR EACH ROW EXECUTE FUNCTION test_slow('%f')`, by.Seconds()),
	} {
		if _, err := db.Admin.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
}

// Deliveries is how many deliveries of a queued event are counted, or -1 when it isn't queued. It waits for a count under way.
func (d *DB) Deliveries(wsp ids.WorkspaceID, event string) int {
	d.t.Helper()
	return d.count(wsp, `SELECT coalesce((SELECT deliveries FROM event_queue WHERE workspace_id = $1 AND event_id = $2 FOR UPDATE), -1)`,
		string(wsp), event)
}

// RefuseConnectionVisibility makes the live selection lookup fail for one agent, while other database work keeps running.
func RefuseConnectionVisibility(t testing.TB, db *testkit.DB, root string) (restore func()) {
	t.Helper()
	return changeConnectionVisibility(t, db, root, "RAISE EXCEPTION 'visibility unavailable'")
}

// SlowConnectionVisibility waits past a short test deadline for one agent, while other pairs and database work remain fast.
func SlowConnectionVisibility(t testing.TB, db *testkit.DB, root string) (restore func()) {
	t.Helper()
	return changeConnectionVisibility(t, db, root, "PERFORM pg_sleep(2)")
}

func changeConnectionVisibility(t testing.TB, db *testkit.DB, root, statement string) (restore func()) {
	t.Helper()
	var original string
	if err := db.Admin.QueryRow(t.Context(), `SELECT pg_get_functiondef('kelso_agent_has(text,text,text)'::regprocedure)`).Scan(&original); err != nil {
		t.Fatal(err)
	}
	run := func(sql string) {
		t.Helper()
		if _, err := db.Admin.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	copy := strings.Replace(original, "kelso_agent_has(", "test_agent_has(", 1)
	if copy == original {
		t.Fatal("the selection function wasn't found")
	}
	run(copy)
	run(fmt.Sprintf(`CREATE OR REPLACE FUNCTION kelso_agent_has(wsp text, agent text, con text) RETURNS boolean
	  LANGUAGE plpgsql STABLE AS $$ BEGIN
	    IF agent = '%s' THEN %s; END IF;
	    RETURN test_agent_has(wsp, agent, con);
	  END $$`, strings.ReplaceAll(root, "'", "''"), statement))
	return func() { run(original) }
}
