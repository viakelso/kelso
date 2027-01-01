package managed_test

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/stack"
	"viakelso.com/kelso/conformance/testkit/team"
)

func TestManagedRestoreRepeatsTheProductsRemovals(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end processes")
	}
	report := func(label string, elapsed time.Duration) {
		_, _ = fmt.Fprintf(os.Stderr, "restore timing [%s] %s: %s\n", t.Name(), label, elapsed.Round(time.Millisecond))
	}
	measure := func(label string) func() { began := time.Now(); return func() { report(label, time.Since(began)) } }
	defer measure("whole story")()
	done := measure("database fixture")
	// A database of this test alone can be copied without disconnecting any other test's clients.
	db := testkit.NewDB(t, os.DirFS(filepath.Join(repoRoot, "gateway/internal/store/migrations")))
	done()
	done = measure("stack startup")
	dir := filepath.Join(t.TempDir(), "s")
	var log bytes.Buffer
	s, err := stack.Start(t.Context(), stack.Config{Root: repoRoot, Dir: dir,
		DatabaseURL: db.AdminDSN(), Bins: stack.Bins{Gateway: bins.Gateway, Broker: bins.Broker},
		Connectors: []string{"github"}, DeletionInterval: time.Second, Log: &log})
	if err != nil {
		t.Fatal(err)
	}
	done()
	t.Cleanup(func() { defer measure("stack cleanup")(); s.Close() })
	done = measure("managed pool setup")
	target, pool, err := s.ManagedTarget(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	done()
	fix := team.New(t, s.DB)
	session := team.NewID("cse_")
	var rollback func()
	pins, savedPins := filepath.Join(dir, "gateway", "audit-pins"), filepath.Join(t.TempDir(), "pins")
	savedPool := filepath.Join(t.TempDir(), "pool")
	stop := func() {
		var stops sync.WaitGroup
		stops.Go(func() { defer measure("stopping pool")(); pool.Run.Stop(15 * time.Second) })
		stops.Go(func() { defer measure("stopping gateway")(); s.Gateway.Stop(15 * time.Second) })
		stops.Wait()
	}

	start := func() error {
		defer measure("restart")()
		if err := s.RestartGateway(); err != nil {
			return err
		}
		return pool.StartRun()
	}

	save := func() error {
		fix.Exec(`INSERT INTO connect_sessions (workspace_id,id,app_id,user_id,external_user,connector,binding,state,deadline,created_at,epoch,narrowings,link_hash,private_enc,private_wdek,private_kref)
 SELECT m.workspace_id,$1,m.app_id,u.id,'backup-user','github','{}','created',now()+interval '1 hour',now(),1,0,'\x00','\x00','\x00','fixture' FROM workspace_manager m JOIN users u USING (workspace_id) ORDER BY m.workspace_id,u.id LIMIT 1`, session)
		if fix.Count(`SELECT count(*) FROM connect_sessions WHERE id=$1 AND ended_at IS NULL`, session) != 1 {
			t.Fatal("the backup has no open session")
		}
		stop()
		done := measure("snapshot")
		rollback = testkit.SnapshotDatabase(t, db, s.DB)
		if err := copyRestoredState(savedPool, pool.Dir); err != nil {
			return err
		}
		if err := copyRestoredState(savedPins, pins); err != nil {
			return err
		}
		done()
		return start()
	}
	restore := func() error {
		stop()
		done := measure("restoring snapshot")
		rollback()
		if err := os.RemoveAll(pool.Dir); err != nil {
			return err
		}
		if err := copyRestoredState(pool.Dir, savedPool); err != nil {
			return err
		}
		if err := os.RemoveAll(pins); err != nil {
			return err
		}
		if err := copyRestoredState(pins, savedPins); err != nil {
			return err
		}
		done()
		if fix.Count(`SELECT count(*) FROM connect_sessions WHERE id=$1 AND ended_at IS NULL`, session) != 1 {
			t.Fatal("the restore did not bring the open session back")
		}
		before := fix.Scalar(`SELECT kelso_history()`)
		done = measure("interrupting the command")
		testkit.InterruptManagedRestore(t, s.DB, s.RestoreManaged)
		done()
		if fix.Scalar(`SELECT kelso_history()`) != before || fix.Scalar(`SELECT `+fix.Ident("kelso_history")+`()`) != before {
			t.Fatal("an interrupted command published a partial history")
		}
		if fix.Count(`SELECT count(*) FROM connect_sessions WHERE id=$1 AND state='cancelled' AND ended_at IS NOT NULL`, session) != 1 {
			t.Fatal("an interrupted reset did not commit the session ending first")
		}
		done = measure("completed command")
		if err := s.RestoreManaged(t.Context()); err != nil {
			return err
		}
		done()
		// Use the persisted cutoff, rather than relying on how long the restart happened to take.
		cutoff := fix.Scalar(`SELECT kelso_restored_at()`).(time.Time)
		select {
		case <-time.After(max(time.Until(cutoff.Add(6*time.Second)), 0)):
		case <-t.Context().Done():
			return context.Cause(t.Context())
		}
		return start()
	}
	findings, err := managed.RestoredIntent(t.Context(), target, save, restore, report)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}
	if s.Gateway.Raced() || pool.Run.Raced() || s.Gateway.Leaked() || pool.Run.Leaked() {
		t.Fatal("gateway or broker raced or leaked a canary")
	}
}

// CopyFS uses ordinary file modes; a restored credential store must remain private to its owner.
func copyRestoredState(to, from string) error {
	if err := os.CopyFS(to, os.DirFS(from)); err != nil {
		return err
	}
	root, err := os.OpenRoot(to)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return root.Chmod(name, 0o700)
		}
		return root.Chmod(name, 0o600)
	})
}
