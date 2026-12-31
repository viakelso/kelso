package events_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// An event about a request (approval.*) reaches, among its root's subscriptions, the user's own (a PAT here) for
// every request, an app's only for that app's requests, and an agent's only for requests in its chain: never
// another app's of the same user, nor the user's own request at an app.
func TestSystemEventsFollowTheRequest(t *testing.T) {
	w := newWorld(t, nil)
	scopes := []string{core.ScopeEventsRead, core.ScopeApprovalsRead}
	w.appX.Scopes, w.appZ.Scopes, w.pat.Scopes, w.agentX.Scopes = scopes, scopes, scopes, scopes
	typ := "approval.cancelled"
	subs := map[string]struct {
		p  core.Principal
		id core.SubscriptionID
	}{}
	for name, p := range map[string]core.Principal{"x": w.appX, "z": w.appZ, "pat": w.pat, "agent": w.agentX} {
		subs[name] = struct {
			p  core.Principal
			id core.SubscriptionID
		}{p, w.create(p, core.SubscriptionRequest{SystemTypes: []string{typ}}).ID}
	}
	root := core.PrincipalID(w.ownerID)
	for subject, req := range map[string]core.RequestAudience{
		"apr_user":  {Chain: []core.PrincipalID{root}},
		"apr_app":   {Chain: []core.PrincipalID{root}, App: w.appX.App},
		"apr_agent": {Chain: []core.PrincipalID{root, w.agentX.ID}, App: w.appX.App},
	} {
		if err := w.q.System(w.ctx, w.wsp, core.Audience{Root: root, Request: &req}, typ, subject, nil); err != nil {
			t.Fatal(err)
		}
	}
	counts := map[string]int{}
	for name, c := range subs {
		counts[name] = len(w.read(c.p, c.id, "", 10).Events)
	}
	if counts["pat"] != 3 || counts["x"] != 2 || counts["agent"] != 1 || counts["z"] != 0 {
		t.Fatalf("deliveries %v", counts)
	}
}

// System events reach the subscriptions that added the type and whose owner is in the audience; admin events reach
// only readers that hold the scope at delivery time, and approval.* events only readers with approvals:read.
func TestSystemEventsFollowTheAudience(t *testing.T) {
	w := newWorld(t, nil)
	w.appX.Scopes = []string{core.ScopeEventsRead, core.ScopeApprovalsRead} // app Z has events:read only
	typ := "approval.requested"
	x := w.create(w.appX, core.SubscriptionRequest{SystemTypes: []string{typ}})
	z := w.create(w.appZ, core.SubscriptionRequest{SystemTypes: []string{typ}})
	none := w.create(w.appX, core.SubscriptionRequest{})
	other := w.create(w.other, core.SubscriptionRequest{SystemTypes: []string{typ}})
	admin := w.create(w.admin, core.SubscriptionRequest{SystemTypes: []string{"connection.state.changed"}})

	root := core.PrincipalID(w.ownerID)
	if err := w.q.System(w.ctx, w.wsp, core.Audience{Root: root}, typ, "apr_1", map[string]any{"op": "x.y@1"}); err != nil {
		t.Fatal(err)
	}
	ownerX := core.OwnerOf(w.appX)
	if err := w.q.System(w.ctx, w.wsp, core.Audience{Root: root, Owner: &ownerX}, typ, "apr_2", nil); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for name, c := range map[string]struct {
		p  core.Principal
		id core.SubscriptionID
	}{"x": {w.appX, x.ID}, "z": {w.appZ, z.ID}, "none": {w.appX, none.ID}, "other": {w.other, other.ID}} {
		counts[name] = len(w.read(c.p, c.id, "", 10).Events)
	}
	// z is in the audience of apr_1 but lacks approvals:read: it gets nothing (least privilege).
	if counts["x"] != 2 || counts["z"] != 0 || counts["none"] != 0 || counts["other"] != 0 {
		t.Fatalf("deliveries %v", counts)
	}
	page := w.read(w.appX, x.ID, "", 1)
	var ev map[string]any
	if err := json.Unmarshal(page.Events[0], &ev); err != nil {
		t.Fatal(err)
	}
	if ev["type"] != typ || ev["subject"] != "apr_1" || ev["data"].(map[string]any)["op"] != "x.y@1" {
		t.Fatalf("event %s", page.Events[0])
	}

	// Admin audience: queued for every subscription of the type, delivered only with the scope.
	ctyp := "connection.state.changed"
	zc, err := w.q.Update(w.ctx, w.appZ, z.ID, core.SubscriptionPatch{SystemTypes: []string{ctyp}})
	if err != nil || len(zc.SystemTypes) != 1 {
		t.Fatalf("update: %+v, %v", zc, err)
	}
	if err := w.q.System(w.ctx, w.wsp, core.Audience{Admins: true, Scope: core.ScopeAdminConnections}, ctyp, "con_1", nil); err != nil {
		t.Fatal(err)
	}
	if n := len(w.read(w.admin, admin.ID, "", 10).Events); n != 1 {
		t.Fatalf("admin got %d", n)
	}
	if n := len(w.read(w.appZ, z.ID, "", 10).Events); n != 0 {
		t.Fatalf("app Z without the scope got %d", n)
	}
	// Reach: the emitter picks the owners (connection.state.changed: those who may see the connection); the reader
	// needs a scope that lists connections.
	w.appX.Scopes = append(w.appX.Scopes, core.ScopeCatalogRead)
	if _, err := w.q.Update(w.ctx, w.appX, x.ID, core.SubscriptionPatch{SystemTypes: []string{ctyp}}); err != nil {
		t.Fatal(err)
	}
	reach := func(r core.PrincipalID, client string) bool { return r == root && client == ownerX.Client }
	two := storetest.AddConnection(t, w.db, string(w.wsp), "two", "")
	if err := w.q.System(w.ctx, w.wsp, core.Audience{Reach: reach}, ctyp, two,
		map[string]any{"connection": two, "label": "Two", "state": "ok", "previous": "unchecked"}); err != nil {
		t.Fatal(err)
	}
	if n := len(w.read(w.appZ, z.ID, "", 10).Events); n != 0 {
		t.Fatalf("app Z outside Reach got %d", n)
	}
	if n := len(w.read(w.admin, admin.ID, "", 10).Events); n != 1 {
		t.Fatalf("admin outside Reach got %d more", n-1)
	}
	if evs := w.read(w.appX, x.ID, "", 10).Events; len(evs) != 3 || !strings.Contains(string(evs[2]), `"`+two+`"`) {
		t.Fatalf("app X in Reach: %d events", len(evs))
	}

	wantCode(t, w.q.System(w.ctx, w.wsp, core.Audience{Root: root}, "issue.updated", "x", nil), problem.InvalidInput,
		"a service type as a system event")
	if err := w.q.System(w.ctx, w.wsp, core.Audience{}, typ, "apr_3", nil); err != nil {
		t.Fatalf("empty audience: %v", err)
	}
}

// connection.state.changed and connection.granted reach a subscription by its owner, but a reader of it gets the event only when
// it may list the connection: a token narrowed to other connections shares its client's subscriptions, and a reader
// without catalog:read or ops:read can't list connections at all. Either one's copy is dropped, never delivered.
func TestConnectionEventsFollowTheReader(t *testing.T) {
	for _, typ := range []string{"connection.state.changed", "connection.granted"} {
		t.Run(typ, func(t *testing.T) { testConnectionEventsFollowTheReader(t, typ) })
	}
}

func testConnectionEventsFollowTheReader(t *testing.T, typ string) {
	w := newWorld(t, nil)
	root := core.PrincipalID(w.ownerID)
	reader := w.pat
	reader.Scopes, reader.Roles = []string{core.ScopeEventsRead, core.ScopeCatalogRead}, []string{store.RoleOwner}
	owner := core.OwnerOf(reader)
	reach := func(r core.PrincipalID, client string) bool { return r == root && client == owner.Client }
	send := func(id, label string) {
		t.Helper()
		if err := w.q.System(w.ctx, w.wsp, core.Audience{Reach: reach}, typ, id,
			map[string]any{"connection": id, "label": label, "state": "no_access", "previous": "ok"}); err != nil {
			t.Fatal(err)
		}
	}

	narrowed := reader
	narrowed.Constraints.Connections = []string{"con_a", "con_b"}
	sub := w.create(reader, core.SubscriptionRequest{SystemTypes: []string{typ}})
	send("con_a", "Ay")
	send("con_b", "Bee")
	send("con_c", "Sea")
	evs := w.read(narrowed, sub.ID, "", 10).Events
	if len(evs) != 2 || !strings.Contains(string(evs[0]), `"con_a"`) || !strings.Contains(string(evs[1]), `"con_b"`) {
		t.Fatalf("a token limited to con_a and con_b got %d events: %s", len(evs), evs)
	}

	unscoped := reader
	unscoped.Scopes = []string{core.ScopeEventsRead}
	sub2 := w.create(reader, core.SubscriptionRequest{SystemTypes: []string{typ}})
	send("con_a", "Ay")
	if n := len(w.read(unscoped, sub2.ID, "", 10).Events); n != 0 {
		t.Fatalf("a reader without catalog:read or ops:read got %d", n)
	}
	send("con_a", "Ay")
	opsOnly := reader
	opsOnly.Scopes = []string{core.ScopeEventsRead, core.ScopeOpsRead}
	if evs := w.read(opsOnly, sub2.ID, "", 10).Events; len(evs) != 1 {
		t.Fatalf("a reader with ops:read: %d events (the unscoped reader's copy is dropped)", len(evs))
	}
}

// An event about a connection says its name, so somebody who can't use the connection doesn't get it (GET
// /v1/connections hides it from them too), also when it was queued before they lost it.
func TestConnectionEventsOnlyForThoseWhoSeeTheConnection(t *testing.T) {
	w := newWorld(t, nil)
	reader := w.pat
	reader.Scopes, reader.Roles = []string{core.ScopeEventsRead, core.ScopeCatalogRead}, []string{store.RoleMember}
	owner := core.OwnerOf(reader)
	const typ = "connection.state.changed"
	sub := w.create(reader, core.SubscriptionRequest{SystemTypes: []string{typ}})
	open, lost := storetest.AddConnection(t, w.db, string(w.wsp), "open", ""), storetest.AddConnection(t, w.db, string(w.wsp), "payroll", "")
	for _, id := range []string{open, lost} {
		if err := w.q.System(w.ctx, w.wsp, core.Audience{Reach: func(r core.PrincipalID, client string) bool { return r == owner.Root && client == owner.Client }},
			typ, id, map[string]any{"connection": id, "state": "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	storetest.AddConnectionMember(t, w.db, string(w.wsp), lost, string(w.other.Chain.IDs[0]), "")
	if evs := w.read(reader, sub.ID, "", 10).Events; len(evs) != 1 || !strings.Contains(string(evs[0]), open) {
		t.Fatalf("got %d events: %s", len(evs), evs)
	}
}

// The events show a reader what the list does. An auditor's sign-in, which has no catalog:read, gets those about a shared
// connection they can't use and never one about somebody's personal connection; an owner's agent gets neither.
func TestConnectionEventsOfConnectionsSeenByRole(t *testing.T) {
	const typ = "connection.state.changed"
	for name, tc := range map[string]struct {
		role  string
		kind  core.PrincipalKind
		scope string
		want  []string
	}{
		"an auditor":         {store.RoleAuditor, ids.KindUser, core.ScopeAuditRead, []string{"open", "payroll"}},
		"an auditor's agent": {store.RoleAuditor, ids.KindAgent, core.ScopeAuditRead, []string{"open"}},
		"an owner":           {store.RoleOwner, ids.KindUser, core.ScopeCatalogRead, []string{"open", "payroll", "diary"}},
		"an owner's agent":   {store.RoleOwner, ids.KindAgent, core.ScopeCatalogRead, []string{"open"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			reader, other := w.pat, string(w.other.Chain.IDs[0])
			reader.Roles, reader.Scopes = []string{tc.role}, []string{core.ScopeEventsRead, tc.scope}
			if tc.kind == ids.KindAgent {
				reader.ID, reader.Kind = core.PrincipalID(ids.New(ids.PrefixAgent)), tc.kind
				reader.Chain.IDs = []core.PrincipalID{reader.Root(), reader.ID}
			}
			owner := core.OwnerOf(reader)
			sub := w.create(reader, core.SubscriptionRequest{SystemTypes: []string{typ}})
			payroll := storetest.AddConnection(t, w.db, string(w.wsp), "payroll", "")
			storetest.AddConnectionMember(t, w.db, string(w.wsp), payroll, other, "")
			for _, id := range []string{storetest.AddConnection(t, w.db, string(w.wsp), "open", ""), payroll,
				storetest.AddConnection(t, w.db, string(w.wsp), "diary", other)} {
				label := team.New(t, w.db).Scalar(`SELECT label FROM connections WHERE id = $1`, id)
				if err := w.q.System(w.ctx, w.wsp, core.Audience{Reach: func(r core.PrincipalID, client string) bool { return r == owner.Root && client == owner.Client }},
					typ, id, map[string]any{"connection": id, "label": label, "state": "ok"}); err != nil {
					t.Fatal(err)
				}
			}
			var got []string
			for _, e := range w.read(reader, sub.ID, "", 10).Events {
				var ev struct{ Data struct{ Label string } }
				if err := json.Unmarshal(e, &ev); err != nil {
					t.Fatal(err)
				}
				got = append(got, ev.Data.Label)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got events about %v, want %v", got, tc.want)
			}
		})
	}
}

// A reader without approvals:read neither receives approval events nor acks them away; a reader of the same
// subscription with the scope still gets them.
func TestScopedEventsWaitForAReaderWithTheScope(t *testing.T) {
	w := newWorld(t, nil)
	typ := "approval.requested"
	sub := w.create(w.appX, core.SubscriptionRequest{SystemTypes: []string{typ}})
	if err := w.q.System(w.ctx, w.wsp, core.Audience{Root: core.PrincipalID(w.ownerID)}, typ, "apr_1", nil); err != nil {
		t.Fatal(err)
	}
	w.enqueue(sub.ID, w.event(newSource(), "1", "v1", "a", core.TaintNone))
	plain := w.appX // events:read only
	page := w.read(plain, sub.ID, "", 10)
	if len(page.Events) != 1 || page.More {
		t.Fatalf("without the scope: %d events, more %v", len(page.Events), page.More)
	}
	if err := w.q.Ack(w.ctx, plain, sub.ID, page.Cursor); err != nil {
		t.Fatal(err)
	}
	scoped := w.appX
	scoped.Scopes = []string{core.ScopeEventsRead, core.ScopeApprovalsRead}
	page = w.read(scoped, sub.ID, "", 10)
	if len(page.Events) != 1 || !strings.Contains(string(page.Events[0]), "apr_1") {
		t.Fatalf("with the scope: %d events", len(page.Events))
	}
	if err := w.q.Ack(w.ctx, scoped, sub.ID, page.Cursor); err != nil {
		t.Fatal(err)
	}
	if n := w.queued([]core.SubscriptionID{sub.ID}); n != 0 {
		t.Fatalf("%d left after the scoped reader's ack", n)
	}
}
