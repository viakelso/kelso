package store_test

import (
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// An agent can't exchange its token for another resource again, so what it was given beside its own login lives as long as that. What
// a device exchanged ends alone, and what a person keeps is kept with all that was exchanged from it.
func TestWhatHangsOnAnAccessEndsWithItOrAlone(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	const wsp = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Admin.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO workspaces (workspace_id, name, slug) VALUES ($1, 'w', 'w')`, wsp)
	add := func(id, holder string, parent any) {
		exec(`INSERT INTO token_families (workspace_id, id, principal_id, parent_family_id, root_principal_id, level, depth, dpop_jkt, refreshable)
			VALUES ($1, $2, $3, $4, 'usr_a', 'standard', 0, 'key', true)`, wsp, id, holder, parent)
	}
	add("fam_agent", "agt_a", nil)
	add("fam_device", "dev_a", nil)
	add("fam_kept", "dev_b", nil)
	exec(`UPDATE token_families SET idle_lifted = true WHERE id = 'fam_kept'`)
	add("fam_agent_mcp", "agt_a", "fam_agent")
	add("fam_agent_lent", "agt_b", "fam_agent")
	add("fam_device_mcp", "dev_a", "fam_device")
	add("fam_kept_mcp", "dev_b", "fam_kept")
	// 40 days later the accesses are in use, and nobody renewed the others.
	exec(`UPDATE token_families SET renewed_at = clock_timestamp() - interval '40 days'`)
	for id, want := range map[string]bool{"fam_agent_mcp": true, "fam_agent_lent": false, "fam_device_mcp": false, "fam_kept_mcp": true} {
		var lives bool
		if err := db.Admin.QueryRow(t.Context(), `SELECT kelso_family_end(f, w) > clock_timestamp()
			FROM token_families f JOIN workspaces w USING (workspace_id) WHERE f.id = $1`, id).Scan(&lives); err != nil || lives != want {
			t.Errorf("%s lives: %v (%v), want %v", id, lives, err, want)
		}
	}
}
