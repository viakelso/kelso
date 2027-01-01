package testkit

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// AdminDSN is the administrator connection of the dedicated test database, for provisioning another stack there. Never log it.
func (d *DB) AdminDSN() string { return d.Admin.Config().ConnString() }

// SnapshotDatabase copies a dedicated test database, including both schemas and functions, and returns its restore.
// Stop all processes using it first and pass every DB pool on it. It never disconnects an unknown client or replaces
// the shared database of KELSO_TEST_PG. The same pools reconnect after a restore.
func SnapshotDatabase(t testing.TB, dbs ...*DB) func() {
	t.Helper()
	if len(dbs) == 0 {
		t.Fatal("snapshot needs a dedicated test database")
	}
	ctx := t.Context()
	root, err := pgx.Connect(ctx, adminDSN(t))
	if err != nil {
		t.Fatal("snapshot: connect admin:", err)
	}
	t.Cleanup(func() { _ = root.Close(context.Background()) })
	name := dbs[0].Admin.Config().ConnConfig.Database
	if name == root.Config().Database || name == "" {
		t.Fatal("snapshot refuses the shared test database")
	}
	for _, db := range dbs {
		if db.Admin.Config().ConnConfig.Database != name || db.App.Config().ConnConfig.Database != name {
			t.Fatal("snapshot pools belong to different databases")
		}
	}
	quiesce := func() {
		t.Helper()
		for _, db := range dbs {
			db.Admin.Reset()
			db.App.Reset()
		}
		until := time.Now().Add(30 * time.Second)
		for {
			var clients int
			if err := root.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=$1 AND backend_type='client backend'`, name).Scan(&clients); err != nil {
				t.Fatal("snapshot: count clients:", err)
			}
			if clients == 0 {
				return
			}
			if time.Now().After(until) {
				t.Fatal("snapshot: processes still use the dedicated database")
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	copy := schemaName(t.Name() + "_backup")
	quiesce()
	if _, err := root.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{copy}.Sanitize()+" TEMPLATE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal("snapshot: copy database:", err)
	}
	t.Cleanup(func() {
		clean, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := root.Exec(clean, "DROP DATABASE "+pgx.Identifier{copy}.Sanitize()); err != nil {
			t.Error("snapshot: remove backup:", err)
		}
	})
	return func() {
		t.Helper()
		quiesce()
		for _, q := range []string{"DROP DATABASE " + pgx.Identifier{name}.Sanitize(), "CREATE DATABASE " + pgx.Identifier{name}.Sanitize() + " TEMPLATE " + pgx.Identifier{copy}.Sanitize()} {
			if _, err := root.Exec(ctx, q); err != nil {
				t.Fatal(fmt.Errorf("snapshot: restore database: %w", err))
			}
		}
	}
}

// InterruptManagedRestore cancels an owned command after its workspace reset, while its identity reset waits in a trigger.
// This exercises process interruption without adding a production failpoint or stopping another process.
func InterruptManagedRestore(t testing.TB, db *DB, run func(context.Context) error) {
	t.Helper()
	ctx, cancelWait := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancelWait()
	conn, err := db.Admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	lock := db.IdentitySchema + ".restore-test"
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended($1,0))`, lock); err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() {
		if !released {
			_, _ = conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock(hashtextextended($1,0))`, lock)
			released = true
		}
	}
	defer release()
	fn := pgx.Identifier{db.IdentitySchema, "restore_pause"}.Sanitize()
	apps := pgx.Identifier{db.IdentitySchema, "managing_apps"}.Sanitize()
	if _, err := conn.Exec(ctx, `CREATE FUNCTION `+fn+`() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
      PERFORM pg_advisory_xact_lock(hashtextextended(TG_TABLE_SCHEMA || '.restore-test',0)); RETURN NEW; END $$;
      CREATE TRIGGER restore_pause BEFORE UPDATE ON `+apps+` FOR EACH ROW EXECUTE FUNCTION `+fn+`()`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		release()
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if _, err := conn.Exec(clean, `DROP TRIGGER restore_pause ON `+apps+`; DROP FUNCTION `+fn+`()`); err != nil {
			t.Error(err)
		}
	}()
	command, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(command) }()
	for {
		var blocked bool
		if err := db.Admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, int64(conn.Conn().PgConn().PID())).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("restore did not reach the interruption: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the interrupted command reported success")
		}
	case <-ctx.Done():
		t.Fatal("the owned restore command did not stop")
	}
	release()
}
