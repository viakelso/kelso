package removal_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
)

// outsideBeforeSeal commits outside cleanup and interrupts the following seal. No workspace rows or keys have gone yet.
func outsideBeforeSeal(t *testing.T, former, settled bool) (*world, core.WorkspaceID) {
	t.Helper()
	w := newWorld(t)
	a := w.workspace("alice")
	if former {
		w.fix.Exec(`INSERT INTO `+w.fix.Ident("broker_pools")+` (join_token_id, workspace_id, secret_hash, trust_bundle_hash, expires_at, status,
			id, identity_pub, sealing_pub, sas, epoch, created_at)
			VALUES ('join_old', $1, '\x00', '\x00', now(), 'active', 'brk_old', '\x00', '\x00', 'sas', 1, now())`, string(w.home))
		w.fix.Exec(`INSERT INTO `+w.fix.Ident("former_pool_stores")+` (enrolment_id, workspace_id, pool_id, app_id, broker_id, state,
			gone_epoch, gone_at, settled_at, replaced_at) VALUES ('enr_old', $1, 'brk_old', 'app_one', 'brk_old_store',
			CASE WHEN $2 THEN 'active' ELSE 'removed' END, CASE WHEN $2 THEN NULL ELSE 1 END,
			CASE WHEN $2 THEN NULL ELSE now() END, CASE WHEN $2 THEN now() END, now())`, string(a), settled)
	}
	if settled && !former {
		w.fix.Exec(`UPDATE `+w.fix.Ident("pool_stores")+` SET state = 'removed', settled_at = now() WHERE workspace_id = $1`, string(a))
		w.pool = func(core.WorkspaceID) (bool, error) { return false, nil }
	}
	w.fix.Exec(`CREATE FUNCTION pause_the_seal() RETURNS trigger LANGUAGE plpgsql AS $body$
		BEGIN RAISE EXCEPTION 'pause before seal'; END; $body$`)
	w.fix.Exec(`CREATE TRIGGER pause_the_seal BEFORE UPDATE ON ` + w.fix.Ident("workspace_removals") + ` FOR EACH ROW
		WHEN (NEW.sealed_at IS NOT NULL AND OLD.sealed_at IS NULL) EXECUTE FUNCTION pause_the_seal()`)
	w.begin(a, 0)
	_, err := w.remover().Round(t.Context())
	if err == nil || !strings.Contains(err.Error(), "pause before seal") {
		t.Fatalf("the interruption: %v", err)
	}
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1 AND state = 'closed'
		AND outside_at IS NOT NULL AND sealed_at IS NULL AND credentials = $2`, string(a), map[bool]string{false: "destroyed", true: "not_confirmed"}[settled]); n != 1 {
		t.Fatal("outside was not committed before the interrupted seal")
	}
	w.fix.Exec(`DROP TRIGGER pause_the_seal ON ` + w.fix.Ident("workspace_removals"))
	return w, a
}

func TestAStoreReturningBeforeSealRestartsOutside(t *testing.T) {
	for _, former := range []bool{false, true} {
		for _, settle := range []bool{false, true} {
			t.Run(fmt.Sprintf("former=%v/settle=%v", former, settle), func(t *testing.T) {
				w, a := outsideBeforeSeal(t, former, false)
				testReturnedStore(t, w, a, former, settle)
			})
		}
	}
	t.Run("a present store's earlier settlement is taken back", func(t *testing.T) {
		w, a := outsideBeforeSeal(t, false, true)
		testReturnedStore(t, w, a, false, true)
	})
	t.Run("a former store's earlier settlement is taken back", func(t *testing.T) {
		w, a := outsideBeforeSeal(t, true, true)
		testReturnedStore(t, w, a, true, true)
	})
}

func testReturnedStore(t *testing.T, w *world, a core.WorkspaceID, former, settle bool) {
	t.Helper()
	ctx, pool := t.Context(), core.BrokerID("brk_pool")
	if former {
		pool = "brk_old"
	}
	before := w.fix.Scalar(`SELECT credentials_destroyed_at FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1`, string(a))
	epoch, err := w.pools.Connected(ctx, pool, "restored", "1.0.0", time.Now())
	w.must(err)
	if former {
		w.must(w.pools.FormerBack(ctx, a, "enr_old", epoch))
	} else {
		_, err := w.pools.CameBack(ctx, a, epoch, time.Now(), func(brokerpools.Store) bool { return true })
		w.must(err)
	}
	var log bytes.Buffer
	w.cfg.Log = slog.New(slog.NewTextHandler(&log, nil))
	w.pool = func(core.WorkspaceID) (bool, error) { return false, nil }
	r := w.remover()
	for range 2 {
		if _, err := r.Round(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1 AND state = 'closed'
		AND outside_at IS NULL AND sealed_at IS NULL AND credentials IS NULL AND credentials_destroyed_at IS NULL`, string(a)); n != 1 {
		t.Fatal("the returned store did not take the deletion back to outside cleanup")
	}
	if !strings.Contains(log.String(), "admin broker-pools") || !strings.Contains(log.String(), string(a)) {
		t.Fatalf("the wait was not named: %s", log.String())
	}
	if former {
		waiting, err := w.pools.Waiting(ctx)
		w.must(err)
		found := false
		for _, st := range waiting {
			found = found || st.PoolStore.WorkspaceID == string(a) && st.PoolStore.PoolID == "brk_old"
		}
		if !found {
			t.Error("the operator's store list omitted the waiting former store")
		}
		if err := w.pools.Settle(ctx, a, time.Now()); err == nil {
			t.Fatal("an unconfirmed former store was settled while its pool is still active")
		}
	}
	word := "destroyed"
	if settle {
		word = "not_confirmed"
		w.must(w.pools.Revoke(ctx, pool, time.Now()))
		w.must(w.pools.Settle(ctx, a, time.Now()))
	} else {
		if former {
			w.must(w.pools.FormerGone(ctx, a, "enr_old", epoch, nil))
		}
		w.pool = func(core.WorkspaceID) (bool, error) { return true, nil }
	}
	if _, err := r.Round(ctx); err != nil {
		t.Fatal(err)
	}
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1 AND state = 'sealed'
		AND credentials = $2 AND (credentials_destroyed_at IS NULL) = $3`, string(a), word, settle); n != 1 {
		t.Fatal("the final outcome does not match the new confirmation or settlement")
	}
	if !settle {
		at, ok := w.fix.Scalar(`SELECT credentials_destroyed_at FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1`, string(a)).(time.Time)
		old, was := before.(time.Time)
		if !ok || was && !at.After(old) {
			t.Errorf("the destruction time was not replaced: %v, before %v", at, old)
		}
	}
}
