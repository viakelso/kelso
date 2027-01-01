package store_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

func restoredWorld(t *testing.T) (*testkit.DB, *team.T, ids.WorkspaceID, []ids.WorkspaceID) {
	t.Helper()
	db, st := open(t, 4)
	fix := team.New(t, db)
	home := bootstrap(t, st, "home")
	ordinary := bootstrap(t, st, "ordinary")
	managed := []ids.WorkspaceID{bootstrap(t, st, "both"), bootstrap(t, st, "main"), bootstrap(t, st, "identity")}
	storetest.ManagingApp(t, db, "app_restore")
	for _, wsp := range managed {
		storetest.Manage(t, db, string(wsp), "app_restore")
	}
	fix.Exec(`DELETE FROM `+fix.Ident("managed_workspaces")+` WHERE workspace_id=$1`, string(managed[1]))
	fix.Exec(`DELETE FROM workspace_manager WHERE workspace_id=$1`, string(managed[2]))
	for _, wsp := range append([]ids.WorkspaceID{home, ordinary}, managed...) {
		fix.Exec(`INSERT INTO token_families (workspace_id,id,principal_id,root_principal_id,level)
          VALUES ($1,'fam_root','usr_test','usr_test','standard')`, string(wsp))
		fix.Exec(`INSERT INTO token_families (workspace_id,id,principal_id,root_principal_id,parent_family_id,level,depth)
          VALUES ($1,'fam_child','agt_test','usr_test','fam_root','standard',1)`, string(wsp))
		for _, status := range []string{"pending", "approved", "executing", "executed"} {
			fix.Exec(`INSERT INTO approvals (workspace_id,id,call_id,requester_leaf,requester_root,chain,chain_hash,family_id,
            op,tier,dh,summary,policy_version,approvers,expires_at,status,input_enc,input_wdek,input_kref)
            VALUES ($1,$2,'call_test','usr_test','usr_test','{usr_test}','\x00','fam_root','kelso.settings.team@1',
            'op','\x00','s','\x00','{}',now()+interval '1 hour',$3,'\x00','\x00','k')`, string(wsp), "apr_"+status, status)
		}
	}
	return db, fix, home, append([]ids.WorkspaceID{ordinary}, managed...)
}

// A restore invalidates managed authority on either surviving side, including children and queued calls, never home/ordinary work.
func TestRestoredEndsOnlyManagedAuthority(t *testing.T) {
	db, fix, home, workspaces := restoredWorld(t)
	before := fix.Scalar(`SELECT kelso_history()`)
	at := time.Now().UTC().Truncate(time.Microsecond)
	out, err := store.RestoreManagedDSN(t.Context(), db.OwnerDSN, store.Options{}, home, func() time.Time { return at }, false, nil)
	must(t, err)
	if out.History == before || out.Families != 6 || out.Approvals != 9 || out.Apps != 1 || !out.At.Equal(at) {
		t.Fatalf("bad reset result: %+v", out)
	}
	if fix.Scalar(`SELECT kelso_history()`) != out.History || fix.Scalar(`SELECT `+fix.Ident("kelso_history")+`()`) != out.History {
		t.Fatal("the two histories were not replaced together")
	}
	for _, query := range []string{`SELECT kelso_restored_at()`, `SELECT ` + fix.Ident("kelso_restored_at") + `()`} {
		if cutoff := fix.Scalar(query).(time.Time); !cutoff.Equal(out.At) {
			t.Fatal("the two restore cutoffs did not commit together")
		}
	}
	if n := fix.Count(`SELECT count(*) FROM ` + fix.Ident("managing_apps") + ` WHERE status='stopped' AND stops=1`); n != 1 {
		t.Fatal("the managing app was not stopped")
	}
	for _, wsp := range append([]ids.WorkspaceID{home}, workspaces...) {
		ordinary := wsp == home || wsp == workspaces[0]
		if n := fix.Count(`SELECT count(*) FROM token_families WHERE workspace_id=$1 AND revoked_at IS NULL`, string(wsp)); (n == 2) != ordinary {
			t.Fatalf("wrong family reset in %s: %d live", wsp, n)
		}
		for _, status := range []string{"pending", "approved", "executing", "executed"} {
			want := status
			if !ordinary && status != "executed" {
				want = "cancelled"
				if status == "executing" {
					want = "unknown"
				}
			}
			if n := fix.Count(`SELECT count(*) FROM approvals WHERE workspace_id=$1 AND id=$2 AND status=$3`, string(wsp), "apr_"+status, want); n != 1 {
				t.Fatalf("%s/%s did not become %s", wsp, status, want)
			}
		}
		if !ordinary && fix.Count(`SELECT count(*) FROM approvals WHERE workspace_id=$1 AND status IN ('cancelled','unknown') AND input_enc IS NOT NULL`, string(wsp)) != 0 {
			t.Fatal("ended managed approvals kept sealed input")
		}
	}
	if n := fix.Count(`SELECT count(*) FROM pg_class WHERE oid='workspace_manager'::regclass AND relforcerowsecurity`); n != 1 {
		t.Fatal("recovery weakened workspace isolation")
	}
	_, err = store.RestoreManagedDSN(t.Context(), db.AppDSN, store.Options{}, home, func() time.Time { return at }, false, nil)
	if err == nil || fix.Scalar(`SELECT kelso_history()`) != out.History {
		t.Fatal("a runtime login could reset the history")
	}
}

// Interrupting the last side rolls back the earlier cancellations and history; the same command can then finish.
func TestRestoredCanBeRunAgainAfterAnInterruption(t *testing.T) {
	db, fix, home, _ := restoredWorld(t)
	before := fix.Scalar(`SELECT kelso_history()`)
	fix.Exec(`CREATE FUNCTION ` + fix.Ident("interrupt_restored") + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'interrupted'; END $$`)
	fix.Exec(`CREATE TRIGGER interrupt_restored BEFORE UPDATE ON ` + fix.Ident("managing_apps") + ` FOR EACH ROW EXECUTE FUNCTION ` + fix.Ident("interrupt_restored") + `() `)
	_, err := store.RestoreManagedDSN(t.Context(), db.OwnerDSN, store.Options{}, home, time.Now, false, nil)
	if err == nil {
		t.Fatal("the reset ignored the interruption")
	}
	if fix.Scalar(`SELECT kelso_history()`) != before || fix.Scalar(`SELECT `+fix.Ident("kelso_history")+`()`) != before || fix.Count(`SELECT count(*) FROM token_families WHERE revoked_at IS NOT NULL`) != 0 {
		t.Fatal("an interrupted reset published partial recovery")
	}
	fix.Exec(`DROP TRIGGER interrupt_restored ON ` + fix.Ident("managing_apps"))
	out, err := store.RestoreManagedDSN(t.Context(), db.OwnerDSN, store.Options{}, home, time.Now, false, nil)
	must(t, err)
	if out.History == before || out.Families != 6 || out.Approvals != 9 || out.Apps != 1 {
		t.Fatalf("the repeated command did not finish: %+v", out)
	}
}

// A lost successful response may lead the operator to repeat the offline command.
func TestRestoredCanRepeatACompletedReset(t *testing.T) {
	db, fix, home, _ := restoredWorld(t)
	at := time.Now()
	first, err := store.RestoreManagedDSN(t.Context(), db.OwnerDSN, store.Options{}, home, func() time.Time { return at }, false, nil)
	must(t, err)
	again, err := store.RestoreManagedDSN(t.Context(), db.OwnerDSN, store.Options{}, home, func() time.Time { return at.Add(time.Second) }, false, nil)
	must(t, err)
	if again.History == first.History || again.Families != 0 || again.Approvals != 0 || again.Apps != 0 {
		t.Fatalf("repeated reset: %+v", again)
	}
	if fix.Count(`SELECT count(*) FROM `+fix.Ident("managing_apps")+` WHERE status='stopped' AND stops=1`) != 1 {
		t.Fatal("repeating the command changed the stopped app again")
	}
}

// A restored cutoff surviving on either side cannot be lowered by an operator's slower clock.
func TestRestoredRefusesAClockBehindEitherDatabaseSide(t *testing.T) {
	for _, side := range []string{"main", "identity"} {
		t.Run(side, func(t *testing.T) {
			db, fix, home, _ := restoredWorld(t)
			at := time.Now().UTC().Truncate(time.Microsecond)
			ahead := at.Add(time.Minute)
			name := "kelso_restored_at"
			if side == "identity" {
				name = fix.Ident(name)
			}
			fix.Exec(fmt.Sprintf(`CREATE OR REPLACE FUNCTION %s() RETURNS timestamptz LANGUAGE sql STABLE AS $$SELECT '%s'::timestamptz$$`, name, ahead.Format(time.RFC3339Nano)))
			before := fix.Scalar(`SELECT kelso_history()`)
			other := fix.Scalar(`SELECT ` + fix.Ident("kelso_history") + `() `)
			_, err := store.RestoreManagedDSN(t.Context(), db.OwnerDSN, store.Options{}, home, func() time.Time { return at }, false, nil)
			if err == nil {
				t.Fatal("accepted an earlier time")
			}
			for _, text := range []string{at.Format(time.RFC3339Nano), ahead.Format(time.RFC3339Nano), "correct this host's clock or wait"} {
				if !strings.Contains(err.Error(), text) {
					t.Fatalf("missing clock diagnostic %q: %v", text, err)
				}
			}
			if fix.Scalar(`SELECT kelso_history()`) != before || fix.Scalar(`SELECT `+fix.Ident("kelso_history")+`()`) != other || fix.Count(`SELECT count(*) FROM token_families WHERE revoked_at IS NOT NULL`) != 0 || fix.Count(`SELECT count(*) FROM `+fix.Ident("managing_apps")+` WHERE status='active'`) != 1 {
				t.Fatal("a refused reset changed authority or history")
			}
			if got := fix.Scalar(`SELECT ` + name + `()`).(time.Time); !got.Equal(ahead) {
				t.Fatal("a refused reset changed the cutoff")
			}
		})
	}
}

func TestRestoredInventoriesBothSidesWithoutHoldingTheirTableLocks(t *testing.T) {
	db, _, home, workspaces := restoredWorld(t)
	called := false
	cleanup := func(ctx context.Context, got []ids.WorkspaceID) error {
		called = true
		want := slices.Clone(workspaces[1:])
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("managed restore inventory: got %v, want %v", got, want)
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		tx, err := db.Admin.Begin(ctx)
		must(t, err)
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		_, err = tx.Exec(ctx, `LOCK TABLE `+db.QuotedSchema()+`.workspace_manager, `+db.QuotedSchema()+`.workspaces, `+pgx.Identifier{db.IdentitySchema, "managed_workspaces"}.Sanitize()+` IN ACCESS EXCLUSIVE MODE NOWAIT`)
		must(t, err)
		var forced bool
		err = tx.QueryRow(ctx, `SELECT relforcerowsecurity FROM pg_class WHERE oid=$1::regclass`, db.QuotedSchema()+`.workspace_manager`).Scan(&forced)
		must(t, err)
		if !forced {
			t.Fatal("runtime cleanup could observe workspace_manager without forced RLS")
		}
		return nil
	}
	_, err := store.RestoreManagedDSN(t.Context(), db.OwnerDSN, store.Options{}, home, time.Now, false, cleanup)
	must(t, err)
	if !called {
		t.Fatal("restore skipped runtime cleanup")
	}
}
