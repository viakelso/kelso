package e2e

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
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
	for _, interrupted := range []bool{false, true} {
		name := "complete"
		if interrupted {
			name = "command interrupted and repeated"
		}
		t.Run(name, func(t *testing.T) {
			// A database of this test alone can be copied without disconnecting any other test's clients.
			db := testkit.NewDB(t, os.DirFS(filepath.Join(repoRoot, "gateway/internal/store/migrations")))
			dir := filepath.Join(t.TempDir(), "s")
			var log bytes.Buffer
			s, err := stack.Start(t.Context(), stack.Config{Root: repoRoot, Dir: dir,
				DatabaseURL: db.AdminDSN(), Bins: stack.Bins{Gateway: bins.gateway, Broker: bins.broker},
				Connectors: []string{"github"}, Log: &log})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			target, pool, err := s.ManagedTarget(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var rollback func()
			pins, savedPins := filepath.Join(dir, "gateway", "audit-pins"), filepath.Join(t.TempDir(), "pins")
			savedPool := filepath.Join(t.TempDir(), "pool")
			stop := func() { pool.Run.Stop(15 * time.Second); s.Gateway.Stop(15 * time.Second) }
			start := func() error {
				if err := pool.StartRun(); err != nil {
					return err
				}
				return s.RestartGateway()
			}
			save := func() error {
				stop()
				rollback = testkit.SnapshotDatabase(t, db, s.DB)
				if err := copyRestoredState(savedPool, pool.Dir); err != nil {
					return err
				}
				if err := copyRestoredState(savedPins, pins); err != nil {
					return err
				}
				return start()
			}
			restore := func() error {
				stop()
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
				fix := team.New(t, s.DB)
				before := fix.Scalar(`SELECT kelso_history()`)
				if interrupted {
					testkit.InterruptManagedRestore(t, s.DB, s.RestoreManaged)
					if fix.Scalar(`SELECT kelso_history()`) != before || fix.Scalar(`SELECT `+fix.Ident("kelso_history")+`()`) != before {
						t.Fatal("an interrupted command published a partial history")
					}
				}
				if err := s.RestoreManaged(t.Context()); err != nil {
					return err
				}
				// Use the persisted cutoff, rather than relying on how long the restart happened to take.
				cutoff := fix.Scalar(`SELECT kelso_restored_at()`).(time.Time)
				select {
				case <-time.After(max(time.Until(cutoff.Add(6*time.Second)), 0)):
				case <-t.Context().Done():
					return context.Cause(t.Context())
				}
				return start()
			}
			findings, err := managed.RestoredIntent(t.Context(), target, save, restore)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range findings {
				t.Error(f)
			}
			if s.Gateway.Raced() || pool.Run.Raced() || s.Gateway.Leaked() || pool.Run.Leaked() {
				t.Fatal("gateway or broker raced or leaked a canary")
			}
		})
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
