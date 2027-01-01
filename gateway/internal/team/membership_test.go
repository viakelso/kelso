package team_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/pkg/manifest"
)

func githubCatalog(t *testing.T, e *env, m core.Membership) *catalog.Catalog {
	t.Helper()
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	man, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: github.Connector(), Manifest: man, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	cat := catalog.New(reg, routing.NewConnections(e.st.WithWorkspace), nil)
	cat.UseMembership(m)
	return cat
}

// recordReader is an AuditReader that returns fixed records.
type recordReader struct {
	core.AuditReader
	items []core.AuditRecord
}

func (r recordReader) List(context.Context, core.WorkspaceID, core.AuditQuery) (core.AuditPage, error) {
	return core.AuditPage{Items: slices.Clone(r.items), Complete: true}, nil
}

func callEntry(t *testing.T, con core.ConnectionID, root core.UserID, seq uint64) core.AuditRecord {
	t.Helper()
	b, err := json.Marshal(map[string]any{"v": 1, "kind": "call", "event": "call.completed", "connection": string(con),
		"op": "github.issues.get", "summary": "secret issue title", "args_hash": "ab",
		"decision": map[string]any{"outcome": "allow", "rules": []string{"r1"}},
		"chain":    map[string]any{"root": string(root), "leaf": string(root)}})
	if err != nil {
		t.Fatal(err)
	}
	return core.AuditRecord{Seq: seq, Kind: core.AuditCall, Entry: b, Salt: []byte{1}, State: "present"}
}

// Property: for random members, roles, connection members and personal connections, a chain rooted at user A never
// sees B's personal connection (Membership, and the catalog that calls and watches resolve through) and never reads
// its audit content (the member-scoped view), whatever A's roles; B's own chain sees and reads it.
func TestPersonalConnectionsStayTheOwners(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	m := team.NewMembership(e.st)
	cat := githubCatalog(t, e, m)
	group, brk := e.broker()
	allRoles := []string{"owner", "admin", "approver", "member", "auditor"}
	n := 0
	rapid.Check(t, func(rt *rapid.T) {
		n++
		var users []core.UserID
		for i := range rapid.IntRange(2, 4).Draw(rt, "users") {
			roles := rapid.SliceOfDistinct(rapid.SampledFrom(allRoles), rapid.ID[string]).Draw(rt, fmt.Sprint("roles", i))
			u, _ := e.member(fmt.Sprintf("u%d-%d", n, i), roles...)
			users = append(users, u)
		}
		owner := rapid.SampledFrom(users).Draw(rt, "owner")
		personal := e.connection(group, brk, "personal", owner)
		shared := e.connection(group, brk, "shared", "")
		if rapid.Bool().Draw(rt, "listed") {
			listed := rapid.SliceOfNDistinct(rapid.SampledFrom(users), 1, len(users), rapid.ID[core.UserID]).Draw(rt, "members")
			if _, err := e.svc.SetMembers(ctx, e.as(e.owner), shared, false, listed, nil, func(context.Context) error { return nil }); err != nil {
				rt.Fatal(err)
			}
		}
		view := audit.Scoped(recordReader{items: []core.AuditRecord{callEntry(t, personal, owner, 1)}}, m, nil)
		for _, a := range users {
			// A's own chain and an agent of A's.
			for _, p := range []core.Principal{e.as(a), agentOf(e, a)} {
				vis, err := m.Visible(ctx, p, personal)
				if err != nil {
					rt.Fatal(err)
				}
				_, cerr := cat.Connection(ctx, p, string(personal))
				pg, err := view.List(core.WithPrincipal(ctx, p), e.wsp, core.AuditQuery{})
				if err != nil {
					rt.Fatal(err)
				}
				var got map[string]any
				_ = json.Unmarshal(audit.Body(pg.Items[0]), &got)
				_, hasSummary := got["summary"]
				if a == owner {
					if !vis || cerr != nil || !hasSummary || got["redacted"] != nil || pg.Items[0].Redacted || pg.Items[0].Salt == nil {
						rt.Fatalf("the owner's chain: visible %v, catalog %v, entry %v", vis, cerr, got)
					}
					continue
				}
				if vis || cerr == nil || hasSummary || got["redacted"] != true || !pg.Items[0].Redacted || pg.Items[0].Salt != nil || pg.Items[0].ContentSalt != nil {
					rt.Fatalf("%s's chain (roles of the user) reached %s's personal connection: visible %v, catalog %v, entry %v",
						a, owner, vis, cerr, got)
				}
				if d, _ := got["decision"].(map[string]any); len(d) != 1 || d["outcome"] != "allow" {
					rt.Fatalf("metadata view decision = %v", got["decision"])
				}
			}
		}
	})
}

func agentOf(e *env, u core.UserID) core.Principal {
	agent := core.PrincipalID(ids.New(ids.PrefixAgent))
	return core.Principal{Workspace: e.wsp, ID: agent, Kind: ids.KindAgent, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(u), agent}}}
}

func TestSharedConnectionMembersNarrowVisibility(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	m := team.NewMembership(e.st)
	bob, _ := e.member("bob", "member")
	carol, _ := e.member("carol", "member")
	group, brk := e.broker()
	shared := e.connection(group, brk, "shared", "")
	for _, u := range []core.UserID{bob, carol} {
		if ok, err := m.Visible(ctx, e.as(u), shared); err != nil || !ok {
			t.Fatalf("an unlisted shared connection hidden from %s: %v", u, err)
		}
	}
	if _, err := e.svc.SetMembers(ctx, e.as(e.owner), shared, false, []core.UserID{bob}, nil, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if ok, _ := m.Visible(ctx, agentOf(e, bob), shared); !ok {
		t.Fatal("a listed member's agent can't see it")
	}
	if ok, _ := m.Visible(ctx, e.as(carol), shared); ok {
		t.Fatal("an unlisted member sees it")
	}
	// A listed member who is disabled sees it no longer.
	e.fix.Disable(string(e.wsp), string(bob))
	if ok, _ := m.Visible(ctx, e.as(bob), shared); ok {
		t.Fatal("a disabled member sees it")
	}
	if owner, ok, err := m.Personal(ctx, e.wsp, shared); err != nil || ok || owner != "" {
		t.Fatalf("Personal(shared) = %s %v %v", owner, ok, err)
	}
	if ok, _ := m.Visible(ctx, e.as(carol), core.ConnectionID(ids.New(ids.PrefixConnection))); ok {
		t.Fatal("an unknown connection is visible")
	}
}

// ListUsableConnections, which logins and consents choose from, repeats the rule of Visible in SQL: for every kind of
// user and connection both say the same.
func TestUsableConnectionsAreTheVisibleOnes(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	m := team.NewMembership(e.st)
	bob, _ := e.member("bob", "member")
	carol, _ := e.member("carol", "approver")
	dave, _ := e.member("dave", "member")
	left, _ := e.member("left", "member")
	group, brk := e.broker()
	con := func(scope string, owner core.UserID, users []core.UserID, roles ...string) core.ConnectionID {
		id := e.connection(group, brk, scope, owner)
		for _, u := range users {
			storetest.AddConnectionMember(t, e.db, string(e.wsp), string(id), string(u), "")
		}
		for _, r := range roles {
			storetest.AddConnectionMember(t, e.db, string(e.wsp), string(id), "", r)
		}
		return id
	}
	cons := map[string]core.ConnectionID{
		"everybody's":     con("shared", "", nil),
		"bob's":           con("personal", bob, nil),
		"left's":          con("personal", left, nil),
		"of bob and left": con("shared", "", []core.UserID{bob, left}),
		"of approvers":    con("shared", "", nil, "approver"),
		"of members":      con("shared", "", nil, "member"),
		"of dave, admins": con("shared", "", []core.UserID{dave}, "admin"),
	}
	// Approver for one connection only is no workspace-wide approver.
	e.exec(`INSERT INTO role_bindings (workspace_id, id, user_id, role_id, scope)
		SELECT $1, $2, $3, id, 'connection:' || $4 FROM roles WHERE workspace_id = $1 AND name = 'approver'`,
		string(e.wsp), ids.New(ids.PrefixRoleBinding), string(dave), string(cons["of approvers"]))
	e.exec(`UPDATE users SET status = 'left' WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(left))
	for _, u := range []core.UserID{e.owner, bob, carol, dave, left, core.UserID(ids.New(ids.PrefixUser))} {
		var rows []store.ListUsableConnectionsRow
		if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) (err error) {
			rows, err = q.ListUsableConnections(ctx, string(e.wsp), false, nil, string(u))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for name, id := range cons {
			want, err := m.Visible(ctx, e.as(u), id)
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.ContainsFunc(rows, func(r store.ListUsableConnectionsRow) bool { return r.ID == string(id) }); got != want {
				t.Errorf("%s: usable %v, visible %v for %s", name, got, want, u)
			}
		}
	}
	for name, who := range map[string][]core.UserID{"of bob and left": {bob}, "of approvers": {carol}, "bob's": {bob}, "left's": nil} {
		for _, u := range []core.UserID{bob, carol, dave, left} {
			if ok, _ := m.Visible(ctx, e.as(u), cons[name]); ok != slices.Contains(who, u) {
				t.Errorf("%s: visible %v for %s", name, ok, u)
			}
		}
	}
}
