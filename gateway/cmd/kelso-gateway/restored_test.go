package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// A root-only owner credential must be read before the command becomes the state owner.
func TestRestoredReadsTheOwnerCredentialBeforeDroppingPrivileges(t *testing.T) {
	home, _, _ := newSides(t)
	credential := filepath.Join(t.TempDir(), "owner")
	if err := os.WriteFile(credential, []byte(home.db.OwnerDSN), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", "")
	t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", credential)
	workspaceFile, identityFile := filepath.Join(t.TempDir(), "workspace"), filepath.Join(t.TempDir(), "identity")
	for name, value := range map[string]string{workspaceFile: home.db.AppDSN, identityFile: home.db.IdentityDSN} {
		if err := os.WriteFile(name, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("KELSO_DATABASE_URL", "")
	t.Setenv("KELSO_DATABASE_URL_FILE", workspaceFile)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", "")
	t.Setenv("KELSO_IDENTITY_DATABASE_URL_FILE", identityFile)
	original := dropToOwner
	t.Cleanup(func() { dropToOwner = original })
	dropped := false
	dropToOwner = func(_ string, _ io.Writer) error {
		dropped = true
		for _, name := range []string{credential, workspaceFile, identityFile} {
			if err := os.Remove(name); err != nil {
				return err
			}
		}
		return nil
	}
	var out bytes.Buffer
	if err := cmdRestored(context.Background(), nil, time.Now, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !dropped || !strings.Contains(out.String(), "Managed restore complete:") {
		t.Fatalf("command did not finish as the state owner: %s", out.String())
	}
	if strings.Contains(out.String(), home.db.OwnerDSN) || strings.Contains(out.String(), home.db.AppDSN) || strings.Contains(out.String(), home.db.IdentityDSN) {
		t.Fatal("command printed the owner credential")
	}
	if !opensFilesFirst([]string{"admin", "restored"}) {
		t.Fatal("dispatcher dropped privileges before opening the owner credential")
	}
}

func TestRestoredNeedsAnExplicitOwnerCredential(t *testing.T) {
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", "")
	t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", "")
	var out bytes.Buffer
	err := cmdRestored(context.Background(), nil, time.Now, &out, &out)
	if err == nil || !strings.Contains(err.Error(), "needs KELSO_MIGRATE_DATABASE_URL") {
		t.Fatalf("missing owner: %v", err)
	}
	if err := cmdRestored(context.Background(), []string{"extra"}, time.Now, &out, &out); err == nil {
		t.Fatal("accepted a positional argument")
	}
}

func TestRestoredClockCorrectionIsExplicitAndPrintsItsTime(t *testing.T) {
	home, other, _ := newSides(t)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", home.db.OwnerDSN)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", "")
	var out bytes.Buffer
	at := time.Now().UTC().Truncate(time.Microsecond)
	if err := cmdRestored(t.Context(), nil, func() time.Time { return at }, &out, &out); err != nil {
		t.Fatal(err)
	}
	session := restoredConnectSession(t, other)
	fix := team.New(t, home.db)
	earlier := at.Add(-30 * time.Second)
	now := func() time.Time { return earlier }
	out.Reset()
	if err := cmdRestored(t.Context(), nil, now, &out, &out); err == nil || !strings.Contains(err.Error(), at.Format(time.RFC3339Nano)) || !strings.Contains(err.Error(), earlier.Format(time.RFC3339Nano)) {
		t.Fatalf("missing actionable clock refusal: %v", err)
	}
	if fix.Count(`SELECT count(*) FROM connect_sessions WHERE id=$1 AND ended_at IS NULL`, session) != 1 {
		t.Fatal("a refused clock ended a session")
	}
	if out.Len() != 0 {
		t.Fatal("a refused reset printed success")
	}
	if err := cmdRestored(t.Context(), []string{"--earlier-time-was-wrong"}, now, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "cutoff "+earlier.Format(time.RFC3339Nano)) {
		t.Fatalf("missing effective cutoff: %s", out.String())
	}
	out.Reset()
	_ = cmdRestored(t.Context(), []string{"--help"}, now, &out, &out)
	if !strings.Contains(out.String(), "previously refused signatures may work") {
		t.Fatal("the override's help hides what it gives up")
	}
}

// A restored open session is ended durably before any new history is published; repeating cannot rewrite its cleanup.
func TestRestoredEndsConnectSessionsBeforeTheReset(t *testing.T) {
	for _, interrupted := range []bool{false, true} {
		t.Run(map[bool]string{false: "complete", true: "interrupted"}[interrupted], func(t *testing.T) {
			home, other, _ := newSides(t)
			t.Setenv("KELSO_MIGRATE_DATABASE_URL", home.db.OwnerDSN)
			t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", "")
			session := restoredConnectSession(t, other)
			fix := team.New(t, home.db)
			history, identity := fix.Scalar(`SELECT kelso_history()`), fix.Scalar(`SELECT `+fix.Ident("kelso_history")+`() `)
			var out bytes.Buffer
			var output io.Writer = &out
			if interrupted {
				output = stoppedRestoreOutput{}
			}
			err := cmdRestored(t.Context(), nil, time.Now, output, &out)
			if interrupted {
				if !errors.Is(err, io.ErrClosedPipe) {
					t.Fatalf("command did not stop between the steps: %v", err)
				}
				if fix.Scalar(`SELECT kelso_history()`) != history || fix.Scalar(`SELECT `+fix.Ident("kelso_history")+`()`) != identity {
					t.Fatal("interrupted reset published history")
				}
			} else if err != nil || !strings.Contains(out.String(), "Open connect sessions ended: 1") {
				t.Fatalf("command: %v, %s", err, out.String())
			}
			if fix.Count(`SELECT count(*) FROM connect_sessions WHERE id=$1 AND state='cancelled' AND ended_at IS NOT NULL AND action='drop' AND transient_enc IS NULL AND transient_wdek IS NULL AND transient_kref IS NULL AND account_hash IS NULL AND canonical=''`, session) != 1 {
				t.Fatal("cleanup was not committed before the reset")
			}
			saved := fix.Scalar(`SELECT ROW(xmin::text,ended_at,retry_at,state,action)::text FROM connect_sessions WHERE id=$1`, session)
			out.Reset()
			if err := cmdRestored(t.Context(), nil, time.Now, &out, &out); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "Open connect sessions ended: 0") || !strings.Contains(out.String(), "Managed restore complete:") {
				t.Fatalf("repeated command: %s", out.String())
			}
			if fix.Scalar(`SELECT kelso_history()`) == history {
				t.Fatal("the retried reset did not finish")
			}
			if fix.Scalar(`SELECT ROW(xmin::text,ended_at,retry_at,state,action)::text FROM connect_sessions WHERE id=$1`, session) != saved {
				t.Fatal("a repeat changed an ended session or its cleanup")
			}
		})
	}
}

type stoppedRestoreOutput struct{}

func (stoppedRestoreOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func restoredConnectSession(t *testing.T, other *side) string {
	t.Helper()
	storetest.ManagingApp(t, other.db, "app_restore_connect")
	storetest.Manage(t, other.db, string(other.cfg.Workspace), "app_restore_connect")
	id := ids.New(ids.PrefixConnectSession)
	team.New(t, other.db).Exec(`INSERT INTO connect_sessions (workspace_id,id,app_id,user_id,external_user,connector,binding,state,deadline,created_at,epoch,narrowings,generation,link_hash,private_enc,private_wdek,private_kref,transient_enc,transient_wdek,transient_kref,canonical,account_hash)
 VALUES ($1,$2,'app_restore_connect',$3,'product-user','github','{}','started',now()+interval '1 hour',now(),1,0,'1','\x00','\x00','\x00','fixture','\x00','\x00','fixture','con_fixture','\x00')`, string(other.cfg.Workspace), id, string(other.ownerID))
	return id
}

func TestRestoredNeedsTheRuntimeLoginsForSessionCleanup(t *testing.T) {
	home, _, _ := newSides(t)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", home.db.OwnerDSN)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", "")
	for _, name := range []string{"KELSO_DATABASE_URL", "KELSO_IDENTITY_DATABASE_URL"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "")
			t.Setenv(name+"_FILE", "")
			var out bytes.Buffer
			if err := cmdRestored(t.Context(), nil, time.Now, &out, &out); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("missing runtime login: %v", err)
			}
			if out.Len() != 0 {
				t.Fatal("printed success without a runtime login")
			}
		})
	}
}

// A backup can catch deletion after the main seal but before the directory has stopped listing it.
func TestRestoredFinishesWithASealedWorkspaceWaitingForItsLog(t *testing.T) {
	home, other, _ := newSides(t)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", home.db.OwnerDSN)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", "")
	session := restoredConnectSession(t, other)
	fix := team.New(t, home.db)
	fix.Exec(`INSERT INTO workspace_fences (workspace_id,generation,state,closed_at,rows_after,log_after,sealed_at) VALUES ($1,1,'sealed',now(),now(),now(),now())`, string(other.cfg.Workspace))
	var out bytes.Buffer
	if err := cmdRestored(t.Context(), nil, time.Now, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Open connect sessions ended: 0") || fix.Count(`SELECT count(*) FROM workspace_fences WHERE workspace_id=$1 AND state='sealed'`, string(other.cfg.Workspace)) != 1 {
		t.Fatal("the command did not leave the sealed workspace to deletion")
	}
	if fix.Count(`SELECT count(*) FROM connect_sessions WHERE id=$1 AND ended_at IS NULL`, session) != 1 {
		t.Fatal("restore changed a sealed workspace")
	}
}

func TestRestoredEndsASessionMissingFromTheIdentityBackup(t *testing.T) {
	home, other, _ := newSides(t)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", home.db.OwnerDSN)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", "")
	session := restoredConnectSession(t, other)
	fix := team.New(t, home.db)
	fix.Exec(`DELETE FROM `+fix.Ident("managed_workspaces")+` WHERE workspace_id=$1`, string(other.cfg.Workspace))
	fix.Exec(`DELETE FROM `+fix.Ident("workspace_directory")+` WHERE workspace_id=$1`, string(other.cfg.Workspace))
	var out bytes.Buffer
	if err := cmdRestored(t.Context(), nil, time.Now, &out, &out); err != nil {
		t.Fatal(err)
	}
	if fix.Count(`SELECT count(*) FROM connect_sessions WHERE id=$1 AND state='cancelled' AND ended_at IS NOT NULL AND action='drop'`, session) != 1 {
		t.Fatal("a session surviving only in the main backup was not ended")
	}
	if !strings.Contains(out.String(), "Open connect sessions ended: 1;") {
		t.Fatalf("wrong cleanup count: %s", out.String())
	}
}

func TestRestoredRefusesAnInvalidTimeBeforeEndingSessions(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   time.Time
		args []string
	}{
		{"epoch", time.Unix(0, 0), nil},
		{"before_epoch_with_override", time.Unix(-1, 0), []string{"--earlier-time-was-wrong"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, other, _ := newSides(t)
			t.Setenv("KELSO_MIGRATE_DATABASE_URL", home.db.OwnerDSN)
			t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", "")
			session := restoredConnectSession(t, other)
			fix := team.New(t, home.db)
			history, identity := fix.Scalar(`SELECT kelso_history()`), fix.Scalar(`SELECT `+fix.Ident("kelso_history")+`() `)
			var out bytes.Buffer
			err := cmdRestored(t.Context(), tc.args, func() time.Time { return tc.at }, &out, &out)
			if err == nil {
				t.Fatal("accepted an invalid restore time")
			}
			if fix.Count(`SELECT count(*) FROM connect_sessions WHERE id=$1 AND ended_at IS NULL`, session) != 1 {
				t.Fatal("an invalid clock ended a session")
			}
			if !strings.Contains(err.Error(), "after 1970-01-01") {
				t.Fatalf("missing clock diagnostic: %v", err)
			}
			if out.Len() != 0 {
				t.Fatal("an invalid clock printed a cleanup count")
			}
			if fix.Scalar(`SELECT kelso_history()`) != history || fix.Scalar(`SELECT `+fix.Ident("kelso_history")+`()`) != identity {
				t.Fatal("an invalid clock published history")
			}
		})
	}
}
