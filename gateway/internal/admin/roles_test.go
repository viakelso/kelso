package admin_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	gen "viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
)

// Who creates and changes which connection (14 Roles): admin:connections, an admin's or owner's
// (connections.manage), covers every connection; admin:personal_connections, a member's (connections.personal),
// only the member's own personal connections. Each action is tried by a member, an admin and the owner, on a shared
// connection and on the member's own personal one: a member's change to a shared connection is level_required and
// leaves it as it was.
func TestConnectionChangesByRole(t *testing.T) {
	w := newWorld(t)
	member, adm := core.PrincipalID(ids.New(ids.PrefixUser)), core.PrincipalID(ids.New(ids.PrefixUser))
	w.q(func(q *store.Queries) error {
		for id, handle := range map[core.PrincipalID]string{member: "mia", adm: "ada"} {
			if _, err := q.CreateUser(w.ctx, store.CreateUserParams{WorkspaceID: string(w.wsp), ID: string(id), Handle: handle}); err != nil {
				return err
			}
		}
		return nil
	})
	as := func(id core.PrincipalID, role string) context.Context {
		return core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: id, Kind: ids.KindUser, Roles: []string{role},
			Scopes: roleScopes(role), Chain: core.Chain{IDs: []core.PrincipalID{id}}})
	}
	callers := []struct {
		role string
		ctx  context.Context
	}{{"member", as(member, "member")}, {"admin", as(adm, "admin")}, {"owner", w.as()}}
	if s := roleScopes("member"); !contains(s, core.ScopeAdminPersonalConnections) || contains(s, core.ScopeAdminConnections) {
		t.Fatalf("a member's scopes %v", s)
	}

	personal, shared := gen.ConnectionCreateScopePersonal, gen.ConnectionCreateScopeShared
	create := func(ctx context.Context, label string, scope *gen.ConnectionCreateScope, owner *string) error {
		_, err := w.admin.CreateConnection(ctx, gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
			BrokerGroup: "default", Connector: "github", Label: label, Scope: scope, Owner: owner}})
		return err
	}
	mine := func(ctx context.Context, label string) {
		t.Helper()
		if err := create(ctx, label, &personal, nil); err != nil {
			t.Fatalf("personal %s: %v", label, err)
		}
	}
	wantRefused := func(what string, err error) {
		t.Helper()
		if kelso.CodeOf(err) != problem.LevelRequired {
			t.Fatalf("%s: %v, want level_required", what, err)
		}
	}

	// Creating: a member creates only their own personal connection.
	for _, c := range callers {
		err := create(c.ctx, "new-"+c.role, nil, nil) // no scope: shared
		if c.role == "member" {
			wantRefused("member creates a shared connection", err)
			wantRefused("member creates one shared explicitly", create(c.ctx, "new-member", &shared, nil))
			wantRefused("member creates another user's personal one", create(c.ctx, "new-member", &personal, ptr(string(w.owner))))
			mine(c.ctx, "new-member")
			continue
		}
		if err != nil {
			t.Fatalf("%s creates a shared connection: %v", c.role, err)
		}
		if err := create(c.ctx, "for-member-"+c.role, &personal, ptr(string(member))); err != nil {
			t.Fatalf("%s creates a member's personal connection: %v", c.role, err)
		}
	}

	sealed := base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16))
	actions := []struct {
		name string
		do   func(ctx context.Context, label string) error
	}{
		{"rename", func(ctx context.Context, label string) error {
			_, err := w.admin.RenameConnection(ctx, gen.RenameConnectionRequestObject{Connection: label,
				Body: &gen.RenameConnectionJSONRequestBody{Label: label + "-x"}})
			return err
		}},
		{"narrow", func(ctx context.Context, label string) error {
			narrower := *w.get(label).StoredCeiling
			narrower.Ops = []string{"issues.*"}
			_, err := w.admin.NarrowConnectionCeiling(ctx, gen.NarrowConnectionCeilingRequestObject{Connection: label, Body: &narrower})
			return err
		}},
		{"credential", func(ctx context.Context, label string) error {
			tg, err := w.admin.GetSealTarget(ctx, gen.GetSealTargetRequestObject{Connection: label})
			if err != nil {
				return err
			}
			_, err = w.admin.PutConnectionCredential(ctx, gen.PutConnectionCredentialRequestObject{Connection: label,
				Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: tg.(gen.GetSealTarget200JSONResponse).Broker,
					Op: gen.Put, Slot: "default", Sealed: sealed, Number: testNumber}})
			return err
		}},
		{"oauth", func(ctx context.Context, label string) error {
			_, err := w.admin.BeginConnectionOAuth(ctx, gen.BeginConnectionOAuthRequestObject{Connection: label})
			return err
		}},
		{"disable", func(ctx context.Context, label string) error {
			_, err := w.admin.DisableConnection(ctx, gen.DisableConnectionRequestObject{Connection: label})
			return err
		}},
		{"remove", func(ctx context.Context, label string) error {
			_, err := w.admin.RemoveConnection(ctx, gen.RemoveConnectionRequestObject{Connection: label})
			return err
		}},
	}
	memberCtx := callers[0].ctx
	for _, a := range actions {
		for _, c := range callers {
			sharedLabel, ownLabel := "s-"+a.name+"-"+c.role, "p-"+a.name+"-"+c.role
			w.create(sharedLabel, gen.ShortcutReadOnly, nil)
			mine(memberCtx, ownLabel)
			before := w.get(sharedLabel)
			err := a.do(c.ctx, sharedLabel)
			if c.role == "member" {
				wantRefused("member: "+a.name+" a shared connection", err)
				if after := w.get(sharedLabel); after.Label != before.Label || after.Status != before.Status ||
					len(after.StoredCeiling.Ops) != len(before.StoredCeiling.Ops) {
					t.Fatalf("member: %s changed the shared connection: %+v", a.name, after)
				}
			} else if err != nil {
				t.Fatalf("%s: %s a shared connection: %v", c.role, a.name, err)
			}
			// The member's own personal connection is theirs to change. An admin or owner of the workspace only
			// disables or removes it (offboarding, a safety lever); anything else is personal_connection and
			// leaves it as it was.
			err = a.do(c.ctx, ownLabel)
			switch {
			case c.role == "member" || a.name == "disable" || a.name == "remove":
				if err != nil {
					t.Fatalf("%s: %s the member's personal connection: %v", c.role, a.name, err)
				}
			case kelso.CodeOf(err) != problem.PersonalConnection:
				t.Fatalf("%s: %s the member's personal connection: %v, want personal_connection", c.role, a.name, err)
			}
		}
	}
	// Adopting a locally created connection: as shared only by an admin or owner, as the member's own by the member.
	local := func(label, scope, owner string) {
		t.Helper()
		con := ids.New(ids.PrefixConnection)
		obj, err := brokerlocal.Marshal(brokerlocal.ConnectionRecord{V: 1, ID: con, Connector: "github", Major: 1,
			Config: map[string]string{}, Slots: []string{"default"}, Scope: scope, Owner: owner, Ceiling: brokerlocal.DefaultCreationCap(),
			Fence:  map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"}}},
			Status: "active"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sendReport(routing.NewState(w.st.WithWorkspace, nil), w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
			Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Kind: brokerv1.ChangeProposal_CREATE, Id: con,
				Object: obj, Label: label}}}); err != nil {
			t.Fatal(err)
		}
	}
	adopt := func(ctx context.Context, label string, scope gen.ConnectionAdoptScope) error {
		_, err := w.admin.AdoptConnection(ctx, gen.AdoptConnectionRequestObject{Connection: label,
			Body: &gen.ConnectionAdopt{Label: label + "-adopted", Record: w.recordDigest(label), Scope: scope}})
		return err
	}
	for _, c := range callers {
		local("local-"+c.role, "shared", "")
		err := adopt(c.ctx, "local-"+c.role, gen.ConnectionAdoptScopeShared)
		if c.role == "member" {
			wantRefused("member adopts as shared", err)
			// The broker recorded it as shared: the workspace's, not the member's to take as their own either.
			wantRefused("member adopts a shared-recorded connection as personal",
				adopt(c.ctx, "local-member", gen.ConnectionAdoptScopePersonal))
			if got := w.get("local-member"); got.Status != "pending" {
				t.Fatalf("after the member's adoption: %+v", got)
			}
			// One the broker recorded as the member's own personal connection is theirs to adopt.
			local("local-mine", brokerlocal.ScopePersonal, string(member))
			err = adopt(c.ctx, "local-mine", gen.ConnectionAdoptScopePersonal)
		}
		if err != nil {
			t.Fatalf("%s adopts: %v", c.role, err)
		}
	}
	// A local connection the broker records as another user's personal one: a member doesn't see it, so can't
	// adopt it as their own (that user's token); an admin can.
	local("local-owners", brokerlocal.ScopePersonal, string(w.owner))
	if err := adopt(memberCtx, "local-owners", gen.ConnectionAdoptScopePersonal); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("member adopts another user's local personal connection: %v, want not_found", err)
	}
	if got := w.get("local-owners"); got.Status != "pending" {
		t.Fatalf("after the member's adoption: %+v", got)
	}
	if err := adopt(callers[1].ctx, "local-owners", gen.ConnectionAdoptScopePersonal); err != nil {
		t.Fatalf("admin adopts a user's local personal connection: %v", err)
	}

	// Refreshing to the connector's defaults stays the owner's alone (refresh_test.go); a member is refused first.
	w.create("s-refresh", gen.ShortcutReadOnly, nil)
	_, err := w.admin.RefreshConnection(memberCtx, gen.RefreshConnectionRequestObject{Connection: "s-refresh"})
	wantRefused("member: refresh a shared connection", err)
}

// An admin's reach into a member's personal connection (14 Shared and personal connections): its metadata, and
// disabling or removing it as an offboarding and safety lever. That is audited with the owner named, on the owner's own
// connection, so the owner reads it in full. The admin doesn't check it (the probe uses its credential), refresh it, or
// read, release or drop its held mail.
func TestAdminOffboardsAMembersPersonalConnection(t *testing.T) {
	w := newWorld(t)
	member, adm := core.PrincipalID(ids.New(ids.PrefixUser)), core.PrincipalID(ids.New(ids.PrefixUser))
	w.q(func(q *store.Queries) error {
		for id, handle := range map[core.PrincipalID]string{member: "mia", adm: "ada"} {
			if _, err := q.CreateUser(w.ctx, store.CreateUserParams{WorkspaceID: string(w.wsp), ID: string(id), Handle: handle}); err != nil {
				return err
			}
		}
		return nil
	})
	as := func(id core.PrincipalID, role string) context.Context {
		return core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: id, Kind: ids.KindUser, Roles: []string{role},
			Scopes: roleScopes(role), Chain: core.Chain{IDs: []core.PrincipalID{id}}})
	}
	personal := gen.ConnectionCreateScopePersonal
	for _, l := range []string{"mia-mail", "mia-gone"} {
		if _, err := w.admin.CreateConnection(as(member, "member"), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
			BrokerGroup: "default", Connector: "github", Label: l, Scope: &personal}}); err != nil {
			t.Fatal(err)
		}
	}
	admin := as(adm, "admin")
	grants := len(w.broker.grants)
	refused := map[string]error{}
	_, refused["check"] = w.admin.CheckConnection(admin, gen.CheckConnectionRequestObject{Connection: "mia-mail"})
	_, refused["refresh"] = w.admin.RefreshConnection(admin, gen.RefreshConnectionRequestObject{Connection: "mia-mail"})
	_, refused["held mail"] = w.admin.ListHeldMail(admin, gen.ListHeldMailRequestObject{Connection: "mia-mail"})
	for what, err := range refused {
		if kelso.CodeOf(err) != problem.PersonalConnection {
			t.Errorf("admin: %s the member's personal connection: %v, want personal_connection", what, err)
		}
	}
	if len(w.broker.grants) != grants {
		t.Fatal("the broker was asked something for the admin")
	}
	// Disabling and removing are allowed, and the entry names the owner and says it was another's connection.
	if _, err := w.admin.DisableConnection(admin, gen.DisableConnectionRequestObject{Connection: "mia-mail"}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.RemoveConnection(admin, gen.RemoveConnectionRequestObject{Connection: "mia-gone"}); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range w.audit.Entries() {
		if e.Event != "connection.disabled" && e.Event != "connection.removed" {
			continue
		}
		seen[e.Event] = true
		if e.Fields["owner"] != string(member) || e.Fields["by_admin"] != true {
			t.Errorf("%s: %v, want the owner named and by_admin", e.Event, e.Fields)
		}
	}
	if !seen["connection.disabled"] || !seen["connection.removed"] {
		t.Fatalf("audited: %v", w.events())
	}
	// The owner's own disable is theirs: no by_admin.
	if _, err := w.admin.CreateConnection(as(member, "member"), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: "mia-own", Scope: &personal}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.DisableConnection(as(member, "member"), gen.DisableConnectionRequestObject{Connection: "mia-own"}); err != nil {
		t.Fatal(err)
	}
	es := w.audit.Entries()
	if last := es[len(es)-1]; last.Event != "connection.disabled" || last.Fields["by_admin"] != nil {
		t.Fatalf("the owner's own disable: %+v", last)
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Check now on a shared connection: a member who uses it (ops:read) may probe it and sees the outcome, but the
// connection's recorded health stays as it was, and a second probe within the check interval asks the broker
// nothing; a member who can't use connections is refused. An admin's check is recorded.
func TestCheckConnectionByRole(t *testing.T) {
	w := newWorld(t)
	member := core.PrincipalID(ids.New(ids.PrefixUser))
	w.q(func(q *store.Queries) error {
		_, err := q.CreateUser(w.ctx, store.CreateUserParams{WorkspaceID: string(w.wsp), ID: string(member), Handle: "mia"})
		return err
	})
	as := func(roles []string, scopes []string) context.Context {
		return core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: member, Kind: ids.KindUser, Roles: roles,
			Scopes: scopes, Chain: core.Chain{IDs: []core.PrincipalID{member}}})
	}
	w.create("work", gen.ShortcutReadOnly, nil)
	check := func(ctx context.Context) (gen.Connection, error) {
		out, err := w.admin.CheckConnection(ctx, gen.CheckConnectionRequestObject{Connection: "work"})
		if err != nil {
			return gen.Connection{}, err
		}
		return gen.Connection(out.(gen.CheckConnection200JSONResponse)), nil
	}

	// Without connections.use (only the personal connections scope): refused, nothing probed.
	grants := len(w.broker.grants)
	if _, err := check(as([]string{"member"}, []string{core.ScopeAdminPersonalConnections})); kelso.CodeOf(err) != problem.LevelRequired {
		t.Fatalf("a member who doesn't use connections: %v", err)
	}
	if len(w.broker.grants) != grants {
		t.Fatal("probed for a member who doesn't use connections")
	}

	memberCtx := as([]string{"member"}, roleScopes("member"))
	got, err := check(memberCtx)
	if err != nil || got.Health != "ok" || got.HealthCheckedAt == nil {
		t.Fatalf("a member's probe: %+v %v", got, err)
	}
	if len(w.broker.grants) != grants+1 {
		t.Fatal("the member's check didn't probe")
	}
	if stored := w.get("work"); stored.Health != "unknown" || stored.HealthCheckedAt != nil || stored.AccountLabel != nil {
		t.Fatalf("a member's probe was recorded: %+v", stored)
	}
	if _, err := check(memberCtx); err != nil || len(w.broker.grants) != grants+1 {
		t.Fatalf("a second probe within the interval: %v, %d grants", err, len(w.broker.grants)-grants)
	}

	// A check that a change overtook says to check again, and the next one asks the broker.
	w.clock.Advance(admin.CheckInterval)
	refuse := func(code string) {
		w.broker.mu.Lock()
		defer w.broker.mu.Unlock()
		w.broker.checkRefusal = code
	}
	refuse(grant.RefusalRequestMismatch)
	if _, err := check(memberCtx); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("an overtaken probe: %v", err)
	}
	refuse(grant.RefusalAccountProbeFailed)
	if got, err := check(memberCtx); err != nil || got.HealthCode == nil || *got.HealthCode != grant.RefusalAccountProbeFailed {
		t.Fatalf("the probe after an overtaken one: %+v %v", got, err)
	}
	refuse("")

	// An admin's check is the connection's health.
	adm := core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: w.owner, Kind: ids.KindUser, Roles: []string{"admin"},
		Scopes: roleScopes("admin"), Chain: core.Chain{IDs: []core.PrincipalID{w.owner}}})
	if _, err := check(adm); err != nil {
		t.Fatal(err)
	}
	if stored := w.get("work"); stored.Health != "ok" || stored.HealthCheckedAt == nil || stored.AccountLabel == nil {
		t.Fatalf("the admin's check wasn't recorded: %+v", stored)
	}
}

// A slot apart counts apart: a member's check of the connection just before doesn't leave the slot's outcome out, a
// repeated one gives the last outcome, and while the first still runs the answer is a conflict, never one without it.
func TestCheckOfAnotherSlotAlwaysHasItsOutcome(t *testing.T) {
	w := newWorld(t)
	member := core.PrincipalID(ids.New(ids.PrefixUser))
	w.q(func(q *store.Queries) error {
		_, err := q.CreateUser(w.ctx, store.CreateUserParams{WorkspaceID: string(w.wsp), ID: string(member), Handle: "mia"})
		return err
	})
	ctx := core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: member, Kind: ids.KindUser, Roles: []string{"member"},
		Scopes: roleScopes("member"), Chain: core.Chain{IDs: []core.PrincipalID{member}}})
	preset := gen.ShortcutReadOnly
	if _, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "slack", Label: "chat", Shortcut: &preset}}); err != nil {
		t.Fatal(err)
	}
	check := func(ctx context.Context, slot string) (*gen.ConnectionSlotCheck, error) {
		out, err := w.admin.CheckConnection(ctx, gen.CheckConnectionRequestObject{Connection: "chat", Body: &gen.ConnectionCheck{Slot: &slot}})
		if err != nil {
			return nil, err
		}
		return out.(gen.CheckConnection200JSONResponse).SlotCheck, nil
	}
	asked := func() int {
		w.broker.mu.Lock()
		defer w.broker.mu.Unlock()
		return len(w.broker.grants)
	}
	if _, err := check(ctx, "default"); err != nil {
		t.Fatal(err)
	}
	for _, slot := range []string{"mcp", "stream"} {
		before := asked()
		for i := range 2 {
			if sc, err := check(ctx, slot); err != nil || sc == nil || sc.Slot != slot {
				t.Errorf("%s, check %d: %+v %v", slot, i+1, sc, err)
			}
		}
		if n := asked() - before; n != 1 {
			t.Errorf("%s: a member's two checks asked the broker %d times", slot, n)
		}
	}

	w.clock.Advance(admin.CheckInterval)
	w.broker.mu.Lock()
	w.broker.checkHangs = true
	w.broker.mu.Unlock()
	hung, stop := context.WithCancel(ctx)
	reached := func() int { // how often a check came to the broker, an unanswered one too
		w.broker.mu.Lock()
		defer w.broker.mu.Unlock()
		return len(w.broker.waits)
	}
	before, done := reached(), make(chan struct{})
	go func() {
		defer close(done)
		_, _ = check(hung, "stream")
	}()
	defer func() { stop(); <-done }()
	for deadline := time.Now().Add(5 * time.Second); reached() == before; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the first check never reached the broker")
		}
	}
	if sc, err := check(ctx, "stream"); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("a check beside a running one: %+v %v", sc, err)
	}
}
