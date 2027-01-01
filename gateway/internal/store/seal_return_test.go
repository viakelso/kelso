package store_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// sealRace leaves outside cleanup committed, before the seal that the two transactions race with a return.
func sealRace(t *testing.T, former bool) (*testkit.DB, *store.Identity, *brokerpools.Records, *team.T, ids.WorkspaceID) {
	t.Helper()
	db, st := open(t, 4)
	idn := openIdentity(t, db)
	fix, ctx := team.New(t, db), t.Context()
	a, home := bootstrap(t, st, "alice"), bootstrap(t, st, "home")
	fix.Exec(`INSERT INTO `+fix.Ident("broker_pools")+` (join_token_id, workspace_id, secret_hash, trust_bundle_hash, expires_at, status,
  id, identity_pub, sealing_pub, sas, epoch, created_at)
  VALUES ('join_a', $1, '\x00', '\x00', now(), 'active', 'brk_pool', '\x00', '\x00', 'sas', 1, now()),
  ('join_old', $1, '\x00', '\x00', now(), 'active', 'brk_old', '\x00', '\x00', 'sas', 1, now())`, string(home))
	fix.Exec(`INSERT INTO `+fix.Ident("pool_stores")+` (workspace_id, pool_id, app_id, state, enrolment_id, broker_id, sealing_pub,
  gone_epoch, gone_at, created_at, changed_at) VALUES ($1, 'brk_pool', 'app_one', 'removed', 'enr_current', 'brk_current', '\x00', 1, now(), now(), now())`, string(a))
	if former {
		fix.Exec(`INSERT INTO `+fix.Ident("former_pool_stores")+` (enrolment_id, workspace_id, pool_id, app_id, broker_id, state,
   gone_epoch, gone_at, replaced_at) VALUES ('enr_old', $1, 'brk_old', 'app_one', 'brk_old_store', 'removed', 1, now(), now())`, string(a))
	}
	must(t, st.CloseWorkspace(ctx, a, 1, 0, 0))
	must(t, idn.BeginRemoval(ctx, a, 1, 0, 0, "test", nil, store.HomeEntry{}))
	must(t, idn.NoteRemoval(ctx, a, 1, store.RemovalNote{Step: store.StepFinal}))
	must(t, idn.NoteOutside(ctx, a, 1, false, nil, nil, func(string, json.RawMessage) (store.HomeEntry, error) { return store.HomeEntry{}, nil }))
	return db, idn, brokerpools.New(idn), fix, a
}

func TestTheSealAndAStoreReturnAreOrdered(t *testing.T) {
	for _, former := range []bool{false, true} {
		for _, first := range []string{"return", "seal"} {
			t.Run(fmt.Sprintf("former=%v/first=%s", former, first), func(t *testing.T) {
				db, idn, pools, fix, a := sealRace(t, former)
				ctx := t.Context()
				before := fix.Scalar(`SELECT credentials_destroyed_at FROM `+fix.Ident("workspace_removals")+` WHERE workspace_id = $1`, string(a))
				tx, err := db.Admin.Begin(ctx)
				must(t, err)
				defer func() { _ = tx.Rollback(ctx) }()
				_, err = tx.Exec(ctx, `SET LOCAL search_path TO `+pgx.Identifier{db.IdentitySchema}.Sanitize())
				must(t, err)
				q := identitydb.New(tx)
				if first == "return" {
					if former {
						_, err = q.FormerPoolStoreLock(ctx, "enr_old")
						must(t, err)
						_, err = q.PoolReadLock(ctx, "brk_old")
						must(t, err)
						must(t, q.FormerPoolStoreBack(ctx, "enr_old", 1))
					} else {
						_, err = q.PoolStoreLock(ctx, string(a))
						must(t, err)
						_, err = q.PoolReadLock(ctx, "brk_pool")
						must(t, err)
						must(t, q.PoolStoreRemoveAgain(ctx, time.Now(), string(a)))
					}
				} else {
					_, err = tx.Exec(ctx, `SELECT kelso_removal_seal($1, 1)`, string(a))
					must(t, err)
				}
				done := make(chan error, 1)
				go func() {
					if first == "return" {
						done <- idn.SealRemoval(ctx, a, 1)
					} else if former {
						done <- pools.FormerBack(ctx, a, "enr_old", 1)
					} else {
						_, err := pools.CameBack(ctx, a, 1, time.Now(), func(brokerpools.Store) bool { return true })
						done <- err
					}
				}()
				for until := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
					if n := fix.Count(`SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, int64(tx.Conn().PgConn().PID())); n != 0 {
						break
					}
					select {
					case err := <-done:
						t.Fatalf("the second transaction did not wait: %v", err)
					default:
					}
					if time.Now().After(until) {
						t.Fatal("the second transaction did not reach the lock")
					}
				}
				must(t, tx.Commit(ctx))
				err = <-done
				if first == "return" {
					if !errors.Is(err, store.ErrOutsideChanged) {
						t.Fatalf("the return did not prevent the seal: %v", err)
					}
					if n := fix.Count(`SELECT count(*) FROM `+fix.Ident("workspace_removals")+` WHERE workspace_id = $1
						AND outside_at IS NULL AND state = 'closed'`, string(a)); n != 1 {
						t.Fatal("the return's earlier commit was ignored")
					}
				} else {
					must(t, err)
					if n := fix.Count(`SELECT count(*) FROM `+fix.Ident("workspace_removals")+` WHERE workspace_id = $1
						AND state = 'sealed' AND credentials = 'destroyed' AND credentials_destroyed_at = $2`, string(a), before); n != 1 {
						t.Fatal("a return changed the sealed history")
					}
				}
			})
		}
	}
}
