package main

import (
	"slices"
	"testing"

	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/store"
)

// A host given up through the API frees its profiles at the next round of the browsers' job: a session that ran there is
// over, and a profile that was uncertain is so no more. Nothing waits for the host's word, as it never comes.
func TestAGivenUpHostFreesItsProfiles(t *testing.T) {
	home, _, _ := newSides(t)
	fix, wsp := team.New(t, home.db), string(home.cfg.Workspace)
	fix.Exec(`INSERT INTO browser_hosts (workspace_id, id, name, status) VALUES ($1, 'brh_a', 'den', 'active')`, wsp)
	fix.Exec(`INSERT INTO token_families (workspace_id, id, principal_id, root_principal_id, level) VALUES ($1, 'fam_b', $2, $2, 'standard')`, wsp, string(home.ownerID))
	for _, c := range []struct {
		con, label, session, state string
		reason                     *string
		profile                    string
	}{
		{"con_runs", "shop", "brs_runs", "ready", nil, `now() + interval '2 minutes', NULL`},
		{"con_unsure", "bank", "brs_unsure", "ending", ptr("lease_ended"), `NULL, now() - interval '1 minute'`},
	} {
		fix.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, browser_host_id, status, origin)
			VALUES ($1, $2, $3, 'browser', 1, 'brh_a', 'active', 'tunnel')`, wsp, c.con, c.label)
		fix.Exec(`INSERT INTO browser_sessions (workspace_id, id, connection_id, family_id, work_session_id, purpose, start_url, length_s, state, end_reason, created_at, queued_at, turn_at)
			VALUES ($1, $2, $3, 'fam_b', 'ws_b', 'p', '', 60, $4, $5, now(), now(), now())`, wsp, c.session, c.con, c.state, c.reason)
		fix.Exec(`INSERT INTO browser_profiles (workspace_id, connection_id, hosts, max_file_bytes, session_id, lease_end, uncertain_since)
			VALUES ($1, $2, '{a.example}', 0, $3, `+c.profile+`)`, wsp, c.con, c.session)
	}

	me := core.PrincipalID(home.ownerID)
	owner := core.WithPrincipal(t.Context(), core.Principal{Workspace: home.cfg.Workspace, ID: me, Kind: ids.KindUser,
		Roles: []string{store.RoleOwner}, Scopes: []string{string(core.ScopeAdminBrokers)}, Chain: core.Chain{IDs: []core.PrincipalID{me}}})
	if _, err := home.admin.GiveUpBrowserHost(owner, gen.GiveUpBrowserHostRequestObject{Host: "brh_a"}); err != nil {
		t.Fatal(err)
	}
	all := home.backgroundJobs(home.audit)
	job := all[slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == browsersJob })]
	if _, err := job.Run(t.Context(), home.cfg.Workspace); err != nil {
		t.Fatal(err)
	}
	if n := fix.Count(`SELECT count(*) FROM browser_sessions WHERE workspace_id = $1 AND state = 'ended'`, wsp); n != 2 {
		t.Errorf("%d of the sessions are over", n)
	}
	if n := fix.Count(`SELECT count(*) FROM browser_sessions WHERE workspace_id = $1 AND id = 'brs_runs' AND end_reason = 'host_gone'`, wsp); n != 1 {
		t.Error("the session that ran doesn't end because its host is gone")
	}
	if n := fix.Count(`SELECT count(*) FROM browser_profiles WHERE workspace_id = $1 AND
		(session_id IS NOT NULL OR lease_end IS NOT NULL OR uncertain_since IS NOT NULL)`, wsp); n != 0 {
		t.Errorf("%d profiles aren't free", n)
	}
}
