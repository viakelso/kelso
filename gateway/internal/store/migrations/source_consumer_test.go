package migrations_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// TestSourcesGetTheirConsumer: by the upgrade a source that feeds one app's watches alone is that app's under the id it has, a
// shared one stays the workspace's and the app gets its own, and one with no app involved isn't touched, so its poll goes on.
func TestSourcesGetTheirConsumer(t *testing.T) {
	fx, upgrade := upgradeTo(t, "0042_source_consumer.sql")
	wsp := fx.Workspace("sources")
	fx.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, 'bgr_1', 'default')`, wsp)
	fx.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, scope, broker_group_id, origin)
		VALUES ($1, 'con_1', 'code', 'gitlab', 1, 'shared', 'bgr_1', 'tunnel')`, wsp)
	fx.Exec(`INSERT INTO subscriptions (workspace_id, id, root_principal_id, client, key_wdek, key_kref) VALUES ($1, 'sub_1', 'usr_a', 'cli', '\x01', 'k')`, wsp)
	source := func(id string, watches ...string) {
		fx.Exec(`INSERT INTO sources (workspace_id, id, connection_id, kind, args, args_hash, root_principal_id, cap_s, min_s, max_s, exp,
			status, broker_id, epoch, sync) VALUES ($1, $2, 'con_1', 'gitlab.issue.changed', '\xa0', $2::text::bytea, 'usr_a', 60, 30, 54,
			now() + interval '1 day', 'active', 'brk_1', 3, 'none')`, wsp, id)
		for _, w := range watches {
			app, paused := strings.CutSuffix(w, " paused")
			status, reason, principal := "active", any(nil), `{}`
			if paused {
				status, reason = "paused", "user"
			}
			if app != "" {
				principal = `{"app": "` + app + `"}`
			}
			fx.Exec(`INSERT INTO watches (workspace_id, id, connection_id, kind, args, events, subscription_id, source_id, status, paused_reason,
				cap_s, owner_principal_id, chain, root_principal_id, client, principal)
				VALUES ($1, 'wat_' || $2 || '_' || $3, 'con_1', 'gitlab.issue.changed', '{}', '{issue.updated}', 'sub_1', $2, $4, $5, 60, 'usr_a',
				'{usr_a}', 'usr_a', 'cli', $6::jsonb)`, wsp, id, w, status, reason, principal)
		}
	}
	source("src_people", "", "app_1 paused")
	source("src_app", "app_1")
	source("src_shared", "app_2", "", "app_1")
	source("src_apps", "app_2", "app_1", "app_1 paused")
	upgrade()

	is := func(what string, want int, sql string) {
		t.Helper()
		if got := fx.Count(sql, wsp); got != want {
			t.Errorf("%s: %d rows, want %d", what, got, want)
		}
	}
	is("untouched", 2, `SELECT count(*) FROM sources WHERE workspace_id = $1 AND id IN ('src_people', 'src_shared') AND consumer = '' AND sync = 'none'`)
	is("named in place", 2, `SELECT count(*) FROM sources WHERE workspace_id = $1 AND id IN ('src_app', 'src_apps') AND consumer = 'app_1'
		AND sync = 'propose' AND status = 'active' AND broker_id = 'brk_1' AND epoch = 3`)
	is("of their own", 3, `SELECT count(*) FROM sources WHERE workspace_id = $1 AND consumer <> '' AND sync = 'propose' AND status = 'pending'
		AND broker_id IS NULL AND id NOT IN ('src_app', 'src_apps')`)
	is("all sources", 7, `SELECT count(*) FROM sources WHERE workspace_id = $1`)
	is("active watches at their consumer's source", 7, `SELECT count(*) FROM watches w JOIN sources s ON s.workspace_id = w.workspace_id AND s.id = w.source_id
		WHERE w.workspace_id = $1 AND w.status = 'active' AND s.consumer = coalesce(w.principal->>'app', '')`)
	for _, id := range strings.Split(fx.Scalar(`SELECT string_agg(id, ',') FROM sources WHERE workspace_id = $1 AND broker_id IS NULL`, wsp).(string), ",") {
		if err := ids.Check(ids.PrefixSource, id); err != nil {
			t.Errorf("%q: %v", id, err)
		}
	}
}
