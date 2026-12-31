package admin_test

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// A shared connection with members is there only for them and their agents; to anybody else it answers like one that
// doesn't exist, removed or not. An owner, admin or auditor sees it all the same, and that they can't use it; somebody's
// personal one only an owner or admin. With the role alone, their agents don't: they only use connections.
func TestWhoSeesASharedConnectionWithMembers(t *testing.T) {
	w := newWorld(t)
	personal := storetest.AddConnection(t, w.db, string(w.wsp), "diary", string(w.owner))
	open, listed, gone := w.create("open", gen.ShortcutReadOnly, nil), w.create("payroll", gen.ShortcutReadOnly, nil), w.create("old", gen.ShortcutReadOnly, nil)
	bob, carol, dave := w.join("bob"), w.join("carol"), w.join("dave")
	for _, id := range []string{listed.Id, gone.Id} {
		storetest.AddConnectionMember(t, w.db, string(w.wsp), id, string(carol), "")
	}
	storetest.RemoveConnection(t, w.db, gone.Id)
	as := func(user core.PrincipalID, role string, agent bool) context.Context {
		p := core.Principal{Workspace: w.wsp, ID: user, Kind: ids.KindUser, Roles: []string{role}, Scopes: roleScopes(role),
			Chain: core.Chain{IDs: []core.PrincipalID{user}}}
		if agent {
			p.ID, p.Kind = core.PrincipalID(ids.New(ids.PrefixAgent)), ids.KindAgent
			p.Chain.IDs = append(p.Chain.IDs, p.ID)
		}
		return core.WithPrincipal(w.ctx, p)
	}
	holding := func(ctx context.Context, kind core.PrincipalKind, prefix ids.Prefix, scopes ...string) context.Context {
		p, _ := core.PrincipalFrom(ctx)
		p.ID, p.Kind, p.Scopes = core.PrincipalID(ids.New(prefix)), kind, scopes
		p.Chain.IDs = []core.PrincipalID{p.Root(), p.ID}
		return core.WithPrincipal(w.ctx, p)
	}
	for name, tc := range map[string]struct {
		ctx            context.Context
		sees, noAccess bool
		personal       bool // sees somebody else's personal one too
	}{
		"another member":                    {as(bob, "member", false), false, false, false},
		"another member's agent":            {as(bob, "member", true), false, false, false},
		"an auditor":                        {as(bob, "auditor", false), true, true, false},
		"its member":                        {as(carol, "member", false), true, false, false},
		"its member's agent":                {as(carol, "member", true), true, false, false},
		"an admin":                          {as(dave, "admin", false), true, true, true},
		"an owner":                          {as(dave, "owner", false), true, true, true},
		"an admin who is a member":          {as(carol, "admin", false), true, false, true},
		"an owner's agent":                  {holding(as(dave, "owner", false), ids.KindAgent, ids.PrefixAgent, core.ScopeCatalogRead), false, false, false},
		"an admin's agent":                  {holding(as(dave, "admin", false), ids.KindAgent, ids.PrefixAgent, core.ScopeCatalogRead), false, false, false},
		"an auditor's agent":                {holding(as(bob, "auditor", false), ids.KindAgent, ids.PrefixAgent, core.ScopeAuditRead), false, false, false},
		"an owner's agent that may propose": {holding(as(dave, "owner", false), ids.KindAgent, ids.PrefixAgent, core.ScopeCatalogRead, core.ScopeAdminPropose), true, true, true},
		"an owner's CLI":                    {holding(as(dave, "owner", false), ids.KindDevice, ids.PrefixDevice, core.ScopeCatalogRead), true, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			yes := true
			r, err := w.admin.ListConnections(tc.ctx, gen.ListConnectionsRequestObject{Params: gen.ListConnectionsParams{IncludeRemoved: &yes}})
			if err != nil {
				t.Fatal(err)
			}
			items := r.(gen.ListConnections200JSONResponse).Items
			for _, id := range []string{listed.Id, gone.Id} {
				i := slices.IndexFunc(items, func(c gen.Connection) bool { return c.Id == id })
				if (i >= 0) != tc.sees || i >= 0 && (items[i].NoAccess != nil) != tc.noAccess {
					t.Errorf("listed: %+v", items)
				}
			}
			if i := slices.IndexFunc(items, func(c gen.Connection) bool { return c.Id == open.Id }); i < 0 || items[i].NoAccess != nil {
				t.Errorf("everybody's connection: %+v", items)
			}
			if got := slices.ContainsFunc(items, func(c gen.Connection) bool { return c.Id == personal && c.NoAccess != nil }); got != tc.personal {
				t.Errorf("somebody's personal connection listed: %v", got)
			}
			if _, err := w.admin.GetConnection(tc.ctx, gen.GetConnectionRequestObject{Connection: personal}); (err == nil) != tc.personal {
				t.Errorf("somebody's personal connection read: %v", err)
			}
			_, missing := w.admin.GetConnection(tc.ctx, gen.GetConnectionRequestObject{Connection: "nothing"})
			for _, ref := range []string{listed.Id, listed.Label, gone.Id} {
				got, err := w.admin.GetConnection(tc.ctx, gen.GetConnectionRequestObject{Connection: ref})
				if tc.sees {
					if err != nil || (got.(gen.GetConnection200JSONResponse).Body.NoAccess != nil) != tc.noAccess {
						t.Errorf("read %s: %+v %v", ref, got, err)
					}
				} else if kelso.CodeOf(err) != problem.NotFound || err.Error() != missing.Error() {
					t.Errorf("read %s: %v, one that isn't there: %v", ref, err, missing)
				}
			}
			h, err := w.admin.ListConnectionHealth(tc.ctx, gen.ListConnectionHealthRequestObject{})
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.ContainsFunc(h.(gen.ListConnectionHealth200JSONResponse).Items, func(c gen.ConnectionHealthReport) bool { return c.Connection == listed.Id }); got != tc.sees {
				t.Errorf("health listed: %v", got)
			}
			if _, err := w.admin.GetConnectionHealth(tc.ctx, gen.GetConnectionHealthRequestObject{Connection: listed.Id}); (err == nil) != tc.sees {
				t.Errorf("health: %v", err)
			}
		})
	}
}
