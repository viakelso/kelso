package store_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

func TestTheUpdateDoesNotConfirmFormerStores(t *testing.T) {
	ctx := t.Context()
	db, owner := databaseBefore(t, "0092")
	in := pgx.Identifier{db.IdentitySchema}.Sanitize()
	exec(t, db.Admin, `INSERT INTO `+in+`.broker_pools (join_token_id, workspace_id, secret_hash, trust_bundle_hash,
		expires_at, status, id, identity_pub, sealing_pub, sas, epoch, created_at)
		VALUES ('join_a', 'wsp_home', '\x00', '\x00', now(), 'active', 'brk_pool', '\x00', '\x00', 'sas', 1, now())`)
	for _, state := range []string{"removed", "active", "removing", "closed", "sealed"} {
		before := state
		if state == "closed" || state == "sealed" {
			before = "removed"
		}
		exec(t, db.Admin, `INSERT INTO `+in+`.former_pool_stores
			(enrolment_id, workspace_id, pool_id, app_id, broker_id, state, replaced_at)
			VALUES ($1, $2, 'brk_pool', 'app_one', $3, $4, now())`, "enr_"+state, "wsp_"+state, "brk_"+state, before)
		if state == "closed" || state == "sealed" {
			exec(t, db.Admin, `INSERT INTO `+in+`.workspace_removals
				(workspace_id, generation, state, asked_by, closed_at, rows_after, log_after, sealed_at)
				VALUES ($1, 1, $2, 'operator', now(), now(), now(), CASE WHEN $2 = 'sealed' THEN now() END)`, "wsp_"+state, state)
		}
	}
	if _, err := store.Migrate(ctx, owner, migrations.FS); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"removed": "active", "active": "active", "removing": "removing", "closed": "active", "sealed": "removed",
	} {
		var got string
		if err := db.Admin.QueryRow(ctx, `SELECT state FROM `+in+`.former_pool_stores WHERE enrolment_id = $1`, "enr_"+name).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

func TestFormerConfirmationAndPoolReconnect(t *testing.T) {
	for _, first := range []string{"confirmation", "reconnection", "revocation"} {
		t.Run(first, func(t *testing.T) {
			ctx := t.Context()
			db, st, idn := openBoth(t)
			wsp, home := bootstrap(t, st, "a"), bootstrap(t, st, "b")
			in := pgx.Identifier{db.IdentitySchema}.Sanitize()
			pools := brokerpools.New(idn)
			exec(t, db.Admin, `INSERT INTO `+in+`.broker_pools (join_token_id, workspace_id, secret_hash, trust_bundle_hash,
				expires_at, status, id, identity_pub, sealing_pub, sas, epoch, created_at)
				VALUES ('join_a', $1, '\x00', '\x00', now(), 'active', 'brk_pool', '\x00', '\x00', 'sas', 1, now())`, string(home))
			exec(t, db.Admin, `INSERT INTO `+in+`.former_pool_stores (enrolment_id, workspace_id, pool_id, app_id, broker_id, state, replaced_at)
				VALUES ('enr_a', $1, 'brk_pool', 'app_one', 'brk_a', 'removing', now())`, string(wsp))
			waits := func(query string, done chan error) {
				t.Helper()
				for until := time.Now().Add(20 * time.Second); time.Now().Before(until); time.Sleep(5 * time.Millisecond) {
					select {
					case err := <-done:
						done <- err
						t.Errorf("%s completed instead of waiting: %v", query, err)
						return
					default:
					}
					var n int
					must(t, db.Admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
						AND wait_event_type = 'Lock' AND query LIKE '%' || $1 || '%'`, query).Scan(&n))
					if n != 0 {
						return
					}
				}
				t.Errorf("%s did not wait for its lock", query)
			}
			barrier, err := db.Admin.Begin(ctx)
			must(t, err)
			defer func() { _ = barrier.Rollback(ctx) }()
			if first == "confirmation" {
				exec(t, db.Admin, `CREATE FUNCTION `+in+`.pause_confirmation() RETURNS trigger LANGUAGE plpgsql AS $body$
					BEGIN PERFORM pg_advisory_xact_lock(hashtextextended(TG_TABLE_SCHEMA || ':former_confirmation', 0)); RETURN NEW; END; $body$`)
				exec(t, db.Admin, `CREATE TRIGGER pause_confirmation BEFORE UPDATE ON `+in+`.former_pool_stores
					FOR EACH ROW WHEN (NEW.state = 'removed') EXECUTE FUNCTION `+in+`.pause_confirmation()`)
				_, err = barrier.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, db.IdentitySchema+":former_confirmation")
			} else {
				change := "epoch = epoch + 1"
				if first == "revocation" {
					change = "status = 'revoked'"
				}
				_, err = barrier.Exec(ctx, `UPDATE `+in+`.broker_pools SET `+change+` WHERE id = 'brk_pool'`)
			}
			must(t, err)
			gone := make(chan error, 1)
			go func() { gone <- pools.FormerGone(ctx, wsp, "enr_a", 1, nil) }()
			if first == "confirmation" {
				waits("UPDATE former_pool_stores", gone)
				connected := make(chan error, 1)
				go func() {
					_, err := pools.Connected(ctx, "brk_pool", "run", "1.0.0", time.Now())
					connected <- err
				}()
				waits("UPDATE broker_pools", connected)
				must(t, barrier.Commit(ctx))
				must(t, <-gone)
				must(t, <-connected)
				must(t, pools.FormerBack(ctx, wsp, "enr_a", 2))
			} else {
				waits("FROM broker_pools WHERE id", gone)
				must(t, barrier.Commit(ctx))
				must(t, <-gone)
			}
			var state string
			must(t, db.Admin.QueryRow(ctx, `SELECT state FROM `+in+`.former_pool_stores WHERE enrolment_id = 'enr_a'`).Scan(&state))
			if state != "removing" {
				t.Errorf("a former store without a present confirmation is %s", state)
			}
			must(t, idn.BeginRemoval(ctx, wsp, 1, 0, 0, "test", nil, store.HomeEntry{}))
			must(t, idn.NoteRemoval(ctx, wsp, 1, store.RemovalNote{Step: store.StepFinal}))
			refusedWith(t, idn.NoteOutside(ctx, wsp, 1, false, nil, nil, func(string, json.RawMessage) (store.HomeEntry, error) {
				t.Error("an unconfirmed former store reached the outside note")
				return store.HomeEntry{}, nil
			}), "hasn't ended")
			word := "destroyed"
			if first == "revocation" {
				must(t, pools.Settle(ctx, wsp, time.Now()))
				word = "not_confirmed"
			} else {
				must(t, pools.FormerGone(ctx, wsp, "enr_a", 2, nil))
			}
			must(t, idn.NoteOutside(ctx, wsp, 1, false, nil, nil, func(got string, _ json.RawMessage) (store.HomeEntry, error) {
				if got != word {
					t.Errorf("the deletion says %s, want %s", got, word)
				}
				return store.HomeEntry{}, nil
			}))
		})
	}
}
