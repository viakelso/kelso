package managed_test

import (
	"bytes"
	"fmt"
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
	b := newStackBackup(t, s, pool, db, dir, measure)

	save := func() error {
		fix.Exec(`INSERT INTO connect_sessions (workspace_id,id,app_id,user_id,external_user,connector,binding,state,deadline,created_at,epoch,narrowings,link_hash,private_enc,private_wdek,private_kref)
 SELECT m.workspace_id,$1,m.app_id,u.id,'backup-user','github','{}','created',now()+interval '1 hour',now(),1,0,'\x00','\x00','\x00','fixture' FROM workspace_manager m JOIN users u USING (workspace_id) ORDER BY m.workspace_id,u.id LIMIT 1`, session)
		if fix.Count(`SELECT count(*) FROM connect_sessions WHERE id=$1 AND ended_at IS NULL`, session) != 1 {
			t.Fatal("the backup has no open session")
		}
		return b.save()
	}
	restore := func() error {
		if err := b.putBack(); err != nil {
			return err
		}
		if fix.Count(`SELECT count(*) FROM connect_sessions WHERE id=$1 AND ended_at IS NULL`, session) != 1 {
			t.Fatal("the restore did not bring the open session back")
		}
		before := fix.Scalar(`SELECT kelso_history()`)
		done := measure("interrupting the command")
		testkit.InterruptManagedRestore(t, s.DB, s.RestoreManaged)
		done()
		if fix.Scalar(`SELECT kelso_history()`) != before || fix.Scalar(`SELECT `+fix.Ident("kelso_history")+`()`) != before {
			t.Fatal("an interrupted command published a partial history")
		}
		if fix.Count(`SELECT count(*) FROM connect_sessions WHERE id=$1 AND state='cancelled' AND ended_at IS NOT NULL`, session) != 1 {
			t.Fatal("an interrupted reset did not commit the session ending first")
		}
		return b.restored()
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
