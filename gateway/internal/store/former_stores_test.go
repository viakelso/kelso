package store_test

import (
	"testing"

	"github.com/jackc/pgx/v5"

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
