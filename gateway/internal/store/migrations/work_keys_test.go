package migrations_test

import "testing"

// What a person's tokens had read before work keys goes on as their work without a key, with both of its sessions, so the upgrade
// makes nobody's work clean. The migration runs as the schema's owner, so it also fails if row-level security hides the rows.
func TestWorkBeforeKeysIsKept(t *testing.T) {
	fx, upgrade := upgradeTo(t, "0108_work_keys.sql")
	wsp := fx.Workspace("product")
	app := "app_" + "abcdefghijklmnopqrstuvwxyz"
	fx.Exec(`INSERT INTO apps (workspace_id, id, name, client_id, client_auth_method) VALUES ($1, $2, 'Product', 'product', 'none')`, wsp, app)
	want := map[string]string{}
	for user, sessions := range map[string]map[string]string{"both": {"reader": "ws_both_reader", "agents": "ws_both_agents"},
		"reads": {"reader": "ws_only_reader"}, "agents": {"agents": "ws_only_agents"}} {
		id := fx.ManagedUser(wsp, user, "member")
		for kind, session := range sessions {
			fx.Exec(`INSERT INTO work_sessions (workspace_id, id, root_principal_id, creator_principal_id, taint, conf_max, expires_at)
				VALUES ($1, $2, $3, $3, 'high', 'private', now() + interval '7 days')`, wsp, session, id)
			fx.Exec(`INSERT INTO managed_work (workspace_id, user_id, app_id, kind, session_id) VALUES ($1, $2, $3, $4, $5)`, wsp, id, app, kind, session)
		}
		begun := "false"
		if sessions["agents"] != "" {
			begun = "true"
		}
		want[id] = sessions["reader"] + " " + sessions["agents"] + " " + begun
	}
	upgrade()
	if n := fx.Count(`SELECT count(*) FROM managed_work WHERE work_key = ''`); n != len(want) {
		t.Errorf("%d pieces of work without a key, want one for each of %d users", n, len(want))
	}
	for user, w := range want {
		if got := fx.Scalar(`SELECT concat(own_session, ' ', agents_session, ' ', agents_begun::text) FROM managed_work WHERE workspace_id = $1 AND user_id = $2`, wsp, user); got != w {
			t.Errorf("the work of %s goes on as %q, want %q", user, got, w)
		}
	}
	if n := fx.Count(`SELECT count(*) FROM work_sessions WHERE taint = 'high' AND conf_max = 'private'`); n != 4 {
		t.Errorf("%d sessions kept what they had read, want 4", n)
	}
	// Forced again after the copy: the owner sees no workspace's rows without naming it.
	if fx.Count(`SELECT count(*) FROM pg_class WHERE oid IN ('managed_work'::regclass, 'managed_work_users'::regclass) AND relrowsecurity AND relforcerowsecurity`) != 2 {
		t.Error("row-level security isn't forced on the new tables")
	}
}
