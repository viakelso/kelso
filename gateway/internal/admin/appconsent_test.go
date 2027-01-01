package admin_test

import (
	"context"
	"slices"
	"testing"
	"time"
	"viakelso.com/kelso/gateway/internal/store/storetest"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// An app chain sees only the connections its user left ticked on the consent page (ADR-0031): GET
// /v1/connections lists them and GET /v1/connections/{id} answers not_found for the others; without a consent it
// sees none. The user's own requests are not narrowed.
func TestAppSeesOnlyConsentedConnections(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("work", gen.ShortcutReadOnly, nil), w.create("chat", gen.ShortcutReadOnly, nil)
	app := ids.New(ids.PrefixApp)
	w.q(func(q *store.Queries) error {
		return q.AppInsert(w.ctx, store.AppInsertParams{WorkspaceID: string(w.wsp), ID: app, Name: "Board", ClientID: app,
			RedirectUris: []string{"https://board.test/cb"}, CreatedAt: time.Now()})
	})
	as := core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: w.owner, Kind: ids.KindUser, Roles: []string{"owner"}, Scopes: roleScopes("owner"),
		Chain: core.Chain{IDs: []core.PrincipalID{w.owner}}, App: app, ClientID: app})
	list := func() []string {
		t.Helper()
		res, err := w.admin.ListConnections(as, gen.ListConnectionsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range res.(gen.ListConnections200JSONResponse).Items {
			out = append(out, c.Id)
		}
		return out
	}
	get := func(id string) error {
		_, err := w.admin.GetConnection(as, gen.GetConnectionRequestObject{Connection: id})
		return err
	}
	if got := list(); len(got) != 0 {
		t.Fatalf("no consent: %v", got)
	}
	if err := get(a.Id); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("no consent: get = %v", err)
	}
	w.q(func(q *store.Queries) error {
		return q.AppUpsertConsent(w.ctx, store.AppUpsertConsentParams{WorkspaceID: string(w.wsp), UserID: string(w.owner),
			AppID: app, Scopes: []string{core.ScopeOpsRead}, Connections: []string{a.Id}, ConsentedAt: time.Now()})
	})
	if got := list(); !slices.Equal(got, []string{a.Id}) {
		t.Fatalf("ticked a only: %v", got)
	}
	if err := get(a.Id); err != nil {
		t.Fatalf("get ticked: %v", err)
	}
	if err := get(b.Id); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("get unticked: %v", err)
	}
	res, err := w.admin.ListConnections(w.as(), gen.ListConnectionsRequestObject{})
	if err != nil || len(res.(gen.ListConnections200JSONResponse).Items) != 2 {
		t.Fatalf("the user's own list: %v, %v", res, err)
	}
}

// Connection constraints of the caller's token narrow the admin views as they narrow the catalog
// (tokens.ConnectionAllowed): for an app's token over its live consent, and for any other token.
func TestConnectionsFollowTokenConstraints(t *testing.T) {
	w := newWorld(t)
	a, b := w.create("work", gen.ShortcutReadOnly, nil), w.create("chat", gen.ShortcutReadOnly, nil)
	app := ids.New(ids.PrefixApp)
	w.q(func(q *store.Queries) error {
		if err := q.AppInsert(w.ctx, store.AppInsertParams{WorkspaceID: string(w.wsp), ID: app, Name: "Board", ClientID: app,
			RedirectUris: []string{"https://board.test/cb"}, CreatedAt: time.Now()}); err != nil {
			return err
		}
		return q.AppUpsertConsent(w.ctx, store.AppUpsertConsentParams{WorkspaceID: string(w.wsp), UserID: string(w.owner),
			AppID: app, Scopes: []string{core.ScopeOpsRead}, Connections: []string{a.Id, b.Id}, ConsentedAt: time.Now()})
	})
	for name, p := range map[string]core.Principal{
		"app by id": {Workspace: w.wsp, ID: w.owner, Kind: ids.KindUser, Roles: []string{"owner"}, Scopes: roleScopes("owner"),
			Chain: core.Chain{IDs: []core.PrincipalID{w.owner}}, App: app, ClientID: app,
			Constraints: core.Constraints{Connections: []string{a.Id}}},
		"narrowed token": {Workspace: w.wsp, ID: w.owner, Kind: ids.KindUser, Roles: []string{"owner"}, Scopes: roleScopes("owner"),
			Chain: core.Chain{IDs: []core.PrincipalID{w.owner}}, Constraints: core.Constraints{Connections: []string{a.Id}}},
	} {
		as := core.WithPrincipal(w.ctx, p)
		res, err := w.admin.ListConnections(as, gen.ListConnectionsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range res.(gen.ListConnections200JSONResponse).Items {
			got = append(got, c.Id)
		}
		if !slices.Equal(got, []string{a.Id}) {
			t.Fatalf("%s: list %v", name, got)
		}
		if _, err := w.admin.GetConnection(as, gen.GetConnectionRequestObject{Connection: a.Id}); err != nil {
			t.Fatalf("%s: get allowed: %v", name, err)
		}
		if _, err := w.admin.GetConnection(as, gen.GetConnectionRequestObject{Connection: b.Id}); kelso.CodeOf(err) != problem.NotFound {
			t.Fatalf("%s: get constrained out: %v", name, err)
		}
	}
}

// A verified managed user sees their own completed accounts without an ordinary app consent, also through a derived
// agent. Neither a shared account nor another person's account becomes visible, even with owner roles in the token.
func TestManagedUserSeesOnlyOwnConnections(t *testing.T) {
	w := newWorld(t)
	own := storetest.AddConnection(t, w.db, string(w.wsp), "own", string(w.owner))
	other := storetest.AddConnection(t, w.db, string(w.wsp), "other", string(w.join("other")))
	shared := storetest.AddConnection(t, w.db, string(w.wsp), "shared", "")
	pending := storetest.AddPendingConnection(t, w.db, string(w.wsp), "pending", string(w.owner))
	abandoned := storetest.AddPendingConnection(t, w.db, string(w.wsp), "abandoned", string(w.owner))
	if err := storetest.Exec(t, w.db, `UPDATE connections SET status='removed', label=id WHERE workspace_id=$1 AND id=$2`, string(w.wsp), abandoned); err != nil {
		t.Fatal(err)
	}
	p := core.Principal{Workspace: w.wsp, ID: w.owner, Kind: ids.KindUser, App: "app_product", Roles: []string{"owner"},
		Scopes: []string{core.ScopeOpsRead}, Chain: core.Chain{IDs: []core.PrincipalID{w.owner}},
		ActingUser: &core.ActingUser{ID: core.UserID(w.owner), ExternalID: "customer", StatedBy: "app_product"},
		Ceiling:    &core.AppCeiling{Connectors: []string{"github"}}}
	check := func(ctx context.Context, want []string) {
		t.Helper()
		res, err := w.admin.ListConnections(ctx, gen.ListConnectionsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, c := range res.(gen.ListConnections200JSONResponse).Items {
			got = append(got, c.Id)
		}
		if !slices.Equal(got, want) {
			t.Errorf("own accounts: got %v, want %v", got, want)
		}
		for _, id := range []string{own, other, shared, pending, abandoned} {
			_, err := w.admin.GetConnection(ctx, gen.GetConnectionRequestObject{Connection: id})
			if slices.Contains(want, id) {
				if err != nil {
					t.Errorf("own get: %v", err)
				}
			} else if kelso.CodeOf(err) != problem.NotFound {
				t.Errorf("unavailable account: %v", err)
			}
		}
	}
	check(core.WithPrincipal(w.ctx, p), []string{own})
	p.ID, p.Kind = core.PrincipalID(ids.New(ids.PrefixAgent)), ids.KindAgent
	p.Chain.IDs = append(p.Chain.IDs, p.ID)
	check(core.WithPrincipal(w.ctx, p), []string{own})
	p.Constraints.Connections = []string{other}
	check(core.WithPrincipal(w.ctx, p), nil)
	p.Constraints.Connections = nil
	p.Ceiling.Connectors = nil
	check(core.WithPrincipal(w.ctx, p), nil)
}
