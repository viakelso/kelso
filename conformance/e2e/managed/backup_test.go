package managed_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/stack"
	"viakelso.com/kelso/conformance/testkit/team"
)

// stackBackup is an operator's backup of a whole stack: the database, the pool's stores and the gateway's audit pins.
type stackBackup struct {
	t          *testing.T
	s          *stack.Stack
	pool       *stack.PoolHost
	db         *testkit.DB // of this stack alone
	pins, kept string      // the pins, and where the backup is
	rollback   func()
	measure    func(string) func()
}

func newStackBackup(t *testing.T, s *stack.Stack, pool *stack.PoolHost, db *testkit.DB, dir string, measure func(string) func()) *stackBackup {
	return &stackBackup{t: t, s: s, pool: pool, db: db, pins: filepath.Join(dir, "gateway", "audit-pins"), measure: measure}
}

func (b *stackBackup) stop() {
	var stops sync.WaitGroup
	stops.Go(func() { defer b.measure("stopping pool")(); b.pool.Run.Stop(15 * time.Second) })
	stops.Go(func() { defer b.measure("stopping gateway")(); b.s.Gateway.Stop(15 * time.Second) })
	stops.Wait()
}

// start returns once every store of the pool is connected again: until then its calls are refused, which a product may
// repeat and no test wants to wait for elsewhere.
func (b *stackBackup) start() error {
	defer b.measure("restart")()
	if err := b.s.RestartGatewayOnly(); err != nil {
		return err
	}
	fix := team.New(b.t, b.s.DB)
	began := fix.Scalar(`SELECT now()`)
	if err := b.pool.StartRun(); err != nil {
		return err
	}
	return stack.WaitFor("the pool's stores to connect", 2*time.Minute, func() (bool, error) {
		return fix.Count(`SELECT count(*) FROM store_standings s JOIN brokers b ON b.workspace_id = s.workspace_id AND b.id = s.broker_id
			WHERE NOT s.ordinary AND (b.disconnected_at IS NOT NULL OR b.last_seen IS NULL OR b.last_seen < $1)`, began) == 0, nil
	})
}

// save takes the backup and serves on.
func (b *stackBackup) save() error {
	b.stop()
	done := b.measure("snapshot")
	b.kept = b.t.TempDir()
	b.rollback = testkit.SnapshotDatabase(b.t, b.db, b.s.DB)
	if err := copyRestoredState(filepath.Join(b.kept, "pool"), b.pool.Dir); err != nil {
		return err
	}
	if err := copyRestoredState(filepath.Join(b.kept, "pins"), b.pins); err != nil {
		return err
	}
	done()
	return b.start()
}

// putBack stops everything and puts the backup in place of what is there.
func (b *stackBackup) putBack() error {
	b.stop()
	defer b.measure("restoring snapshot")()
	b.rollback()
	for to, from := range map[string]string{b.pool.Dir: "pool", b.pins: "pins"} {
		if err := os.RemoveAll(to); err != nil {
			return err
		}
		if err := copyRestoredState(to, filepath.Join(b.kept, from)); err != nil {
			return err
		}
	}
	return nil
}

// restored runs the command the operator has to run after a restore, and serves again.
func (b *stackBackup) restored() error {
	done := b.measure("completed command")
	if err := b.s.RestoreManaged(b.t.Context()); err != nil {
		return err
	}
	done()
	// Use the persisted cutoff, rather than relying on how long the restart happened to take.
	cutoff := team.New(b.t, b.s.DB).Scalar(`SELECT kelso_restored_at()`).(time.Time)
	select {
	case <-time.After(max(time.Until(cutoff.Add(6*time.Second)), 0)):
	case <-b.t.Context().Done():
		return context.Cause(b.t.Context())
	}
	return b.start()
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
