package store_test

import (
	"encoding/json"
	"testing"
	"time"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/poolwire"
)

// A permanent deletion record accepts service counts, never account identities, and cannot be changed after the seal.
func TestRemovalServiceGuidanceRejectsPrivateFieldsAndSealedChanges(t *testing.T) {
	db, idn, _, fix, wsp := sealRace(t, false)
	in := fix.Ident("workspace_removals")
	call := `SELECT ` + fix.Ident("kelso_removal_services") + `($1, 1, $2)`
	for _, bad := range []string{
		`[{"service":"github","not_ended":1,"page":"","instructions":"Revoke it.","account":"alice"}]`,
		`[{"service":"github","not_ended":0.5,"page":"","instructions":"Revoke it."}]`,
		`[{"service":"github","not_ended":-1,"page":"","instructions":"Revoke it."}]`,
		`[{"service":"github","not_ended":1,"page":""}]`,
	} {
		if _, err := db.Admin.Exec(t.Context(), call, string(wsp), bad); err == nil {
			t.Fatalf("accepted invalid service guidance: %s", bad)
		}
	}
	good := `[{"service":"github","not_ended":1,"page":"https://github.com/settings/applications","instructions":"Revoke the app in GitHub settings."}]`
	_, err := db.Admin.Exec(t.Context(), call, string(wsp), good)
	must(t, err)
	if n := fix.Count(`SELECT count(*) FROM `+in+` WHERE workspace_id=$1 AND service_access=$2::jsonb`, string(wsp), good); n != 1 {
		t.Fatal("service guidance was not recorded")
	}
	must(t, idn.SealRemoval(t.Context(), wsp, 1))
	_, err = db.Admin.Exec(t.Context(), call, string(wsp), `[]`)
	must(t, err)
	if n := fix.Count(`SELECT count(*) FROM `+in+` WHERE workspace_id=$1 AND service_access=$2::jsonb`, string(wsp), good); n != 1 {
		t.Fatal("sealed service guidance changed")
	}
}

// Connection-level receipts are temporary: the outside note keeps only counts, and replays after the seal retain no ids.
func TestRemovalServiceReceiptsDisappearAtTheSealAndStayGone(t *testing.T) {
	_, idn, pools, fix, wsp := sealRace(t, true)
	ctx := t.Context()
	receipts := []poolwire.AccessEnding{{Connection: "connection", Service: "github", State: "ended"}}
	_, err := pools.Gone(ctx, wsp, 1, time.Now(), func(brokerpools.Store) bool { return true }, receipts)
	must(t, err)
	must(t, pools.FormerGone(ctx, wsp, "enr_old", 1, receipts))
	fix.Exec(`UPDATE `+fix.Ident("workspace_removals")+` SET outside_at=NULL, credentials=NULL, credentials_destroyed_at=NULL WHERE workspace_id=$1`, string(wsp))
	called := false
	access := &store.OutsideServices{Summary: json.RawMessage(`[{"service":"github","not_ended":1,"page":"https://github.com/settings/applications","instructions":"End the app access."}]`), Connections: []store.RemovalAccessInventoryRow{{ID: "connection", Connector: "github", BrokerID: "brk_current"}}}
	must(t, idn.NoteOutside(ctx, wsp, 1, false, nil, access, func(_ string, raw json.RawMessage) (store.HomeEntry, error) {
		called = true
		var counts []struct {
			Ended    int `json:"ended"`
			NotKnown int `json:"not_known"`
			NotEnded int `json:"not_ended"`
		}
		if err := json.Unmarshal(raw, &counts); err != nil {
			return store.HomeEntry{}, err
		}
		if len(counts) != 1 || counts[0].Ended != 1 || counts[0].NotKnown != 0 || counts[0].NotEnded != 0 {
			t.Errorf("receipts were not reduced to counts: %s", raw)
		}
		return store.HomeEntry{}, nil
	}))
	if !called {
		t.Fatal("the outside note did not reduce the receipts")
	}
	must(t, idn.SealRemoval(ctx, wsp, 1))
	for _, again := range []bool{false, true} {
		if again {
			_, err = pools.Gone(ctx, wsp, 1, time.Now(), func(brokerpools.Store) bool { return true }, receipts)
			must(t, err)
			must(t, pools.FormerGone(ctx, wsp, "enr_old", 1, receipts))
		}
		for _, table := range []string{"pool_stores", "former_pool_stores"} {
			if fix.Count(`SELECT count(*) FROM `+fix.Ident(table)+` WHERE workspace_id=$1 AND service_endings IS NOT NULL`, string(wsp)) != 0 {
				t.Fatal("sealed store retained a connection receipt")
			}
		}
	}
}

// Even a settled store with no receipt needs cleanup before the seal closes identity writes.
func TestTheSealAcceptsSettledStoresWithoutReceipts(t *testing.T) {
	_, idn, _, fix, wsp := sealRace(t, true)
	for _, table := range []string{"pool_stores", "former_pool_stores"} {
		fix.Exec(`UPDATE `+fix.Ident(table)+` SET settled_at=now(), gone_epoch=NULL, gone_at=NULL WHERE workspace_id=$1`, string(wsp))
	}
	fix.Exec(`UPDATE `+fix.Ident("former_pool_stores")+` SET state='active' WHERE workspace_id=$1`, string(wsp))
	must(t, idn.SealRemoval(t.Context(), wsp, 1))
	must(t, idn.SealRemoval(t.Context(), wsp, 1))
	if fix.Count(`SELECT count(*) FROM `+fix.Ident("workspace_removals")+` WHERE workspace_id=$1 AND state='sealed'`, string(wsp)) != 1 {
		t.Fatal("the settled deletion was not sealed")
	}
}
