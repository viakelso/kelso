package main

import (
	"context"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// Through the API, what a person may do is read from the workspace when the token is made and the host approved, not
// from what their session says: a role taken away between the step-up and the write counts, and so does a membership
// that is disabled. A local token for a key that is already a host the person may not manage is refused at once.
func TestBrowserHostTokensReadTheRightsOfNow(t *testing.T) {
	home, _, _ := newSides(t)
	fix, wsp := team.New(t, home.db), string(home.cfg.Workspace)
	ann := ids.New(ids.PrefixUser)
	fix.Exec(`INSERT INTO users (workspace_id, id, handle, display_name) VALUES ($1, $2, 'ann', 'ann')`, wsp, ann)
	fix.Exec(`INSERT INTO role_bindings (workspace_id, id, user_id, role_id)
		SELECT $1, $2, $3, id FROM roles WHERE workspace_id = $1 AND name = 'member'`, wsp, ids.New(ids.PrefixRoleBinding), ann)
	// What ann's session says: as if she were still an admin, with the step-up given.
	as := func() context.Context {
		me := core.PrincipalID(ann)
		return core.WithPrincipal(t.Context(), core.Principal{Workspace: home.cfg.Workspace, ID: me, Kind: ids.KindUser,
			Roles: []string{"admin", "member"}, Chain: core.Chain{IDs: []core.PrincipalID{me}},
			Scopes: []string{string(core.ScopeAdminBrokers), string(core.ScopeAdminPersonalConnections)}})
	}
	token := func(name string, scope gen.BrowserHostTokenRequestScope, key string) error {
		body := &gen.BrowserHostTokenRequest{Name: name, Scope: scope}
		if key != "" {
			body.Machine, body.Key = ptr("laptop"), &key
		}
		_, err := home.admin.CreateBrowserHostToken(as(), gen.CreateBrowserHostTokenRequestObject{Body: body})
		return err
	}
	if err := token("hall", gen.BrowserHostTokenRequestScopeShared, ""); kelso.CodeOf(err) != problem.LevelRequired {
		t.Errorf("a shared host's token from a member whose session says admin: %v", err)
	}
	key := ids.New(ids.PrefixBroker)
	fix.Exec(`INSERT INTO browser_hosts (workspace_id, id, name, status, scope, key_id, identity_pub, sas) VALUES ($1, 'brh_hall', 'hall', 'active', 'shared', $2, decode(repeat('00', 32), 'hex'), '')`, wsp, key)
	if err := token("mine", gen.BrowserHostTokenRequestScopePersonal, key); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("ann's local token for the shared host's key: %v", err)
	}
	if err := token("mine", gen.BrowserHostTokenRequestScopePersonal, ""); err != nil {
		t.Errorf("ann's token for her own host: %v", err)
	}
	fix.Exec(`INSERT INTO browser_hosts (workspace_id, id, name, status, scope, sas) VALUES ($1, 'brh_den', 'den', 'pending', 'shared', '9G79F-SDAAB-XY9N5-AB88H')`, wsp)
	if _, err := home.admin.ApproveBrowserHost(as(), gen.ApproveBrowserHostRequestObject{Host: "brh_den",
		Body: &gen.ApproveBrowserHostJSONRequestBody{Code: "9G79F-SDAAB-XY9N5-AB88H"}}); kelso.CodeOf(err) != problem.LevelRequired {
		t.Errorf("a shared host approved by a member whose session says admin: %v", err)
	}
	fix.Exec(`UPDATE users SET status = 'disabled' WHERE workspace_id = $1 AND id = $2`, wsp, ann)
	if err := token("mine", gen.BrowserHostTokenRequestScopePersonal, ""); kelso.CodeOf(err) != problem.LevelRequired {
		t.Errorf("a disabled member's token for her own host: %v", err)
	}
}
