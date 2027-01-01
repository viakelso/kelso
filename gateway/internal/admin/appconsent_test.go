package admin_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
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

func managedUser(w *world, user core.PrincipalID) context.Context {
	return core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: user, Kind: ids.KindUser, App: "app_product",
		Scopes: []string{core.ScopeOpsRead}, Chain: core.Chain{IDs: []core.PrincipalID{user}},
		ActingUser: &core.ActingUser{ID: core.UserID(user), ExternalID: "customer", StatedBy: "app_product"},
		Ceiling:    &core.AppCeiling{Connectors: []string{"github"}}})
}

// However many accounts other people have, a managed user's list has theirs; and it isn't complete before all of theirs were read.
func TestManagedUserListIsBoundedByTheirOwnConnections(t *testing.T) {
	w := newWorld(t)
	own := storetest.AddConnection(t, w.db, string(w.wsp), "own", string(w.owner))
	add := func(prefix, connector string, owner core.PrincipalID) {
		t.Helper()
		if err := storetest.Exec(t, w.db, `INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
			SELECT workspace_id, 'con_' || $3 || lpad(n::text, 23, '0'), $3 || n, $4, 1, broker_group_id, 'active', 'tunnel', 'personal', $5
			FROM connections, generate_series(1, 5000) n WHERE workspace_id = $1 AND id = $2`, string(w.wsp), own, prefix, connector, string(owner)); err != nil {
			t.Fatal(err)
		}
	}
	list := func(cursor *string) gen.ListConnections200JSONResponse {
		t.Helper()
		res, err := w.admin.ListConnections(managedUser(w, w.owner), gen.ListConnectionsRequestObject{Params: gen.ListConnectionsParams{Cursor: cursor}})
		if err != nil {
			t.Fatal(err)
		}
		return res.(gen.ListConnections200JSONResponse)
	}
	add("000", "github", w.join("other"))
	if l := list(nil); len(l.Items) != 1 || l.Items[0].Id != own || !l.Complete || l.Next != nil {
		t.Errorf("among other people's: %d items, complete %t", len(l.Items), l.Complete)
	}
	add("001", "gitlab", w.owner) // theirs, but beyond the ceiling
	l := list(nil)
	if len(l.Items) != 0 || l.Complete || l.Next == nil {
		t.Fatalf("at the limit: %d items, complete %t", len(l.Items), l.Complete)
	}
	if l = list(l.Next); len(l.Items) != 1 || l.Items[0].Id != own || !l.Complete {
		t.Errorf("after the limit: %d items, complete %t", len(l.Items), l.Complete)
	}
}

// A managed user reads which account a connection is and whether it works, and nothing of how the operator runs it.
func TestManagedUserReadsAReducedConnection(t *testing.T) {
	w := newWorld(t)
	id := string(w.ofUser("own", "u-1"))
	ctx := managedUser(w, core.PrincipalID(*w.connection(id).OwnerUserID))
	got, err := w.admin.GetConnection(ctx, gen.GetConnectionRequestObject{Connection: id})
	if err != nil {
		t.Fatal(err)
	}
	one := got.(gen.GetConnection200JSONResponse)
	if one.Headers.ETag != nil {
		t.Error("the digest of the broker's record is in the ETag")
	}
	res, err := w.admin.ListConnections(ctx, gen.ListConnectionsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	items := res.(gen.ListConnections200JSONResponse).Items
	if len(items) != 1 {
		t.Fatalf("%d items", len(items))
	}
	for what, c := range map[string]gen.Connection{"get": one.Body, "list": items[0]} {
		if c.Id != id || c.AccountId == nil || *c.AccountId != "acct-own" || c.State == nil || c.BrokerGroup != "" {
			t.Errorf("%s: %+v", what, c)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		may := []string{"id", "label", "connector", "connector_major", "scope", "owner", "account_id", "account_id_steady", "account_host", "account_label",
			"account_kind", "account_context", "status", "state", "health", "health_code", "health_checked_at", "abilities", "drafts", "origin",
			"created_at", "broker_group"}
		for f := range fields {
			if !slices.Contains(may, f) {
				t.Errorf("%s: a managed user reads %s: %v", what, f, fields[f])
			}
		}
	}
}
