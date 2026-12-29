package admin_test

import (
	"slices"
	"testing"
	"time"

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
// (tokens.ConnectionAllowed): by id or label, for an app's token over its live consent, and for any other token.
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
		"narrowed token by label": {Workspace: w.wsp, ID: w.owner, Kind: ids.KindUser, Roles: []string{"owner"}, Scopes: roleScopes("owner"),
			Chain: core.Chain{IDs: []core.PrincipalID{w.owner}}, Constraints: core.Constraints{Connections: []string{"work"}}},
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
