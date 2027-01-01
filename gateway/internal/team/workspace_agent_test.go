package team_test

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/team"
)

// workspaceAgent stores an agent that has no person behind it, with these connections or all shared ones.
func (e *env) workspaceAgent(every bool, connections ...core.ConnectionID) core.Principal {
	e.t.Helper()
	id := ids.New(ids.PrefixAgent)
	e.exec(`INSERT INTO agents (workspace_id, id, parent_id, name, jkt, every_shared) VALUES ($1, $2, $1, $2, $2, $3)`, string(e.wsp), id, every)
	for _, c := range connections {
		e.exec(`INSERT INTO agent_connections (workspace_id, agent_id, connection_id) VALUES ($1, $2, $3)`, string(e.wsp), id, string(c))
	}
	return core.Principal{Workspace: e.wsp, ID: core.PrincipalID(id), Kind: ids.KindAgent, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(id)}}}
}

// An agent of the workspace reaches the shared connections it was given and no other: no personal one, even where a row says so,
// none whose member list leaves it out, and none through a role. The rule in Go and the one in SQL give the same answer.
func TestWorkspaceAgentSeesOnlyWhatItWasGiven(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	m := team.NewMembership(e.st)
	group, brk := e.broker()
	bob, _ := e.member("bob", "member")
	given, other := e.connection(group, brk, "shared", ""), e.connection(group, brk, "shared", "")
	personal := e.connection(group, brk, "personal", bob)
	listed, byRole, naming := e.connection(group, brk, "shared", ""), e.connection(group, brk, "shared", ""), e.connection(group, brk, "shared", "")
	storetest.AddConnectionMember(t, e.db, string(e.wsp), string(listed), string(bob), "")
	storetest.AddConnectionMember(t, e.db, string(e.wsp), string(byRole), "", "member")
	chosen := e.workspaceAgent(false, given, personal, listed, byRole, naming)
	every := e.workspaceAgent(true)
	none := e.workspaceAgent(false)
	revoked := e.workspaceAgent(true)
	e.exec(`UPDATE agents SET status = 'revoked' WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(revoked.ID))
	for _, a := range []core.Principal{chosen, every} {
		storetest.AddConnectionMember(t, e.db, string(e.wsp), string(naming), string(a.ID), "")
	}
	later := e.connection(group, brk, "shared", "")
	// A helper's chain starts at the agent of the workspace, and it reaches what that one does.
	helper := chosen
	helper.ID = core.PrincipalID(ids.New(ids.PrefixAgent))
	helper.Chain = core.Chain{IDs: []core.PrincipalID{chosen.ID, helper.ID}}
	// An agent of a person is no root, whatever a token says.
	bobs := core.PrincipalID(ids.New(ids.PrefixAgent))
	e.exec(`INSERT INTO agents (workspace_id, id, parent_id, owner_user_id, name, jkt) VALUES ($1, $2, $3, $3, 'bobs', $2)`, string(e.wsp), string(bobs), string(bob))
	stray := core.Principal{Workspace: e.wsp, ID: bobs, Kind: ids.KindAgent, Chain: core.Chain{IDs: []core.PrincipalID{bobs}}}

	all := map[string]core.ConnectionID{"given": given, "other": other, "personal": personal, "listed": listed, "by role": byRole,
		"naming": naming, "later": later}
	for name, c := range map[string]struct {
		p    core.Principal
		want []string
	}{
		"chosen":  {chosen, []string{"given", "naming"}},
		"helper":  {helper, []string{"given", "naming"}},
		"every":   {every, []string{"given", "other", "naming", "later"}},
		"none":    {none, nil},
		"revoked": {revoked, nil},
		"stray":   {stray, nil},
	} {
		var rows []store.ListUsableConnectionsRow
		if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) (err error) {
			rows, err = q.ListUsableConnections(ctx, string(e.wsp), false, nil, string(c.p.Root()))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for con, id := range all {
			want := slices.Contains(c.want, con)
			if ok, err := m.Visible(ctx, c.p, id); err != nil || ok != want {
				t.Errorf("%s: %s visible %v (%v), want %v", name, con, ok, err, want)
			}
			if ok := slices.ContainsFunc(rows, func(r store.ListUsableConnectionsRow) bool { return r.ID == string(id) }); ok != want {
				t.Errorf("%s: %s usable %v, want %v", name, con, ok, want)
			}
		}
	}
	// A chain that starts at anything else sees nothing, also where a connection lists nobody.
	for _, root := range []core.PrincipalID{core.PrincipalID(ids.New(ids.PrefixApp)), core.PrincipalID(ids.New(ids.PrefixDevice)), core.PrincipalID(e.wsp), ""} {
		p := core.Principal{Workspace: e.wsp, ID: root, Chain: core.Chain{IDs: []core.PrincipalID{root}}}
		if ok, _ := m.Visible(ctx, p, given); ok {
			t.Errorf("a chain rooted at %q sees a connection", root)
		}
	}
}
