package admin_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/hpke"
)

// TestConnectionStateForApps follows one connection through the states a client app tells apart, on GET
// /v1/connections and in connection.state.changed: no credential, ok, no access (a 401 from the service),
// unavailable (disabled) and removed. Each change is announced once, the first state not at all; the event reaches
// the user's own clients and an app whose consent ticks the connection, not an app without it nor an agent.
func TestConnectionStateForApps(t *testing.T) {
	subs := &fakes.Subscriptions{}
	w := newWorldWith(t, func(c *admin.Config) { c.Events = subs })
	appOn, appOff := ids.New(ids.PrefixApp), ids.New(ids.PrefixApp)
	user := func(app string) core.Principal {
		return core.Principal{Workspace: w.wsp, ID: w.owner, Kind: ids.KindUser, Roles: []string{"owner"}, Scopes: roleScopes("owner"),
			Chain: core.Chain{IDs: []core.PrincipalID{w.owner}}, App: app, ClientID: app}
	}
	agent := core.PrincipalID(ids.New(ids.PrefixAgent))
	readers := map[string]core.Principal{"user": user(""), "consented app": user(appOn), "other app": user(appOff),
		"agent": {Workspace: w.wsp, ID: agent, Kind: ids.KindAgent, Roles: []string{"owner"}, Scopes: roleScopes("owner"),
			Chain: core.Chain{IDs: []core.PrincipalID{w.owner, agent}}}}
	sub := map[string]core.SubscriptionID{}
	for name, p := range readers {
		s, err := subs.Create(w.ctx, p, core.SubscriptionRequest{SystemTypes: []string{admin.SystemConnectionState}})
		if err != nil {
			t.Fatal(err)
		}
		sub[name] = s.ID
	}
	type change struct{ Connection, Label, State, Previous string }
	read := func(name string) []change {
		t.Helper()
		page, err := subs.Read(w.ctx, readers[name], sub[name], "", 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		var out []change
		for _, raw := range page.Events {
			var e struct {
				Type string
				Data change
			}
			if err := json.Unmarshal(raw, &e); err != nil || e.Type != admin.SystemConnectionState {
				t.Fatalf("%s: %s %v", name, raw, err)
			}
			out = append(out, e.Data)
		}
		return out
	}
	state := func(ref string) gen.ConnectionState {
		t.Helper()
		if s := w.get(ref).State; s != nil {
			return *s
		}
		return ""
	}

	c := w.create("work", gen.ShortcutReadOnly, nil)
	w.q(func(q *store.Queries) error {
		for _, app := range []string{appOn, appOff} {
			ticked := []string{}
			if app == appOn {
				ticked = []string{c.Id}
			}
			if err := q.AppInsert(w.ctx, store.AppInsertParams{WorkspaceID: string(w.wsp), ID: app, Name: "Board", ClientID: app,
				RedirectUris: []string{"https://board.test/cb"}, CreatedAt: time.Now()}); err != nil {
				return err
			}
			if err := q.AppUpsertConsent(w.ctx, store.AppUpsertConsentParams{WorkspaceID: string(w.wsp), UserID: string(w.owner),
				AppID: app, Scopes: []string{core.ScopeOpsRead}, Connections: ticked, ConsentedAt: time.Now()}); err != nil {
				return err
			}
		}
		return nil
	})
	if s := state("work"); s != gen.ConnectionStateDisconnected {
		t.Fatalf("new connection: %s", s)
	}
	for name := range readers {
		if got := read(name); len(got) != 0 {
			t.Fatalf("the first state is announced to %s: %v", name, got)
		}
	}

	// A credential: ok, announced once (the sweep after the admin action; the minute's sweep finds nothing new).
	tg, err := w.admin.GetSealTarget(w.as(), gen.GetSealTargetRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
		Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: tg.(gen.GetSealTarget200JSONResponse).Broker, Op: gen.Put,
			Slot: "default", Sealed: base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16)), Number: testNumber}}); err != nil {
		t.Fatal(err)
	}
	if n, err := w.admin.SweepConnectionStates(w.ctx, w.wsp); n != 0 || err != nil {
		t.Fatalf("a sweep without a change: %d %v", n, err)
	}
	if s := state("work"); s != gen.ConnectionStateOk {
		t.Fatalf("with a credential: %s", s)
	}
	want := []change{{c.Id, "work", "ok", "disconnected"}}
	for name, wantN := range map[string]int{"user": 1, "consented app": 1, "other app": 0, "agent": 0} {
		if got := read(name); len(got) != wantN || wantN == 1 && got[0] != want[0] {
			t.Fatalf("%s: %v", name, got)
		}
	}

	// The service answers 401 to a call: no access, found by the minute's sweep.
	w.q(func(q *store.Queries) error {
		return pipeline.StoreActivity{}.CallFailed(w.ctx, q, store.ConnectionActivityErrorParams{WorkspaceID: string(w.wsp),
			ConnectionID: c.Id, Now: time.Now().UTC().Add(time.Second), Code: "upstream_error", Detail: "auth_invalid",
			Op: "github.issue.get@1", Call: ids.New(ids.PrefixCall)})
	})
	if n, err := w.admin.SweepConnectionStates(w.ctx, w.wsp); n != 1 || err != nil {
		t.Fatalf("sweep after a 401: %d %v", n, err)
	}
	if s := state("work"); s != gen.ConnectionStateNoAccess {
		t.Fatalf("after a 401: %s", s)
	}

	if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "work"}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.RemoveConnection(w.as(), gen.RemoveConnectionRequestObject{Connection: "work"}); err != nil {
		t.Fatal(err)
	}
	got := read("consented app") // unacked, so from the first
	if want := []change{want[0], {c.Id, "work", "no_access", "ok"}, {c.Id, "work", "unavailable", "no_access"},
		{c.Id, "work", "removed", "unavailable"}}; !slices.Equal(got, want) {
		t.Fatalf("app events %v, want %v", got, want)
	}
	if got := read("other app"); len(got) != 0 {
		t.Fatalf("other app: %v", got)
	}

	// The app reads the removed connection when it asks for it; by default the list leaves it out.
	list := func(p core.Principal, req gen.ListConnectionsRequestObject) map[string]gen.ConnectionState {
		t.Helper()
		res, err := w.admin.ListConnections(core.WithPrincipal(w.ctx, p), req)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]gen.ConnectionState{}
		for _, x := range res.(gen.ListConnections200JSONResponse).Items {
			if x.State == nil {
				t.Fatalf("%s has no state", x.Id)
			}
			out[x.Id] = *x.State
		}
		return out
	}
	other := w.create("chat", gen.ShortcutReadOnly, nil)
	if got := list(user(""), gen.ListConnectionsRequestObject{}); len(got) != 1 || got[other.Id] != gen.ConnectionStateDisconnected {
		t.Fatalf("default list: %v", got)
	}
	yes := true
	if got := list(user(""), gen.ListConnectionsRequestObject{Params: gen.ListConnectionsParams{IncludeRemoved: &yes}}); len(got) != 2 ||
		got[c.Id] != gen.ConnectionStateRemoved {
		t.Fatalf("include_removed: %v", got)
	}
	removed := gen.ConnectionStatusRemoved
	if got := list(user(""), gen.ListConnectionsRequestObject{Params: gen.ListConnectionsParams{Status: &removed}}); len(got) != 1 ||
		got[c.Id] != gen.ConnectionStateRemoved {
		t.Fatalf("status=removed: %v", got)
	}
	if got := list(user(appOn), gen.ListConnectionsRequestObject{Params: gen.ListConnectionsParams{IncludeRemoved: &yes}}); len(got) != 1 ||
		got[c.Id] != gen.ConnectionStateRemoved {
		t.Fatalf("the app's list: %v", got)
	}
	if s := state(c.Id); s != gen.ConnectionStateRemoved {
		t.Fatalf("get removed: %s", s)
	}
}

// TestStateSweepAfterAnActionIsScoped: an admin action sweeps only the connections it touched, so a request never
// pays for a sweep of every connection; a change elsewhere waits for the serve loop's full sweep.
func TestStateSweepAfterAnActionIsScoped(t *testing.T) {
	subs := &fakes.Subscriptions{}
	w := newWorldWith(t, func(c *admin.Config) { c.Events = subs })
	p := core.Principal{Workspace: w.wsp, ID: w.owner, Kind: ids.KindUser, Roles: []string{"owner"}, Scopes: roleScopes("owner"),
		Chain: core.Chain{IDs: []core.PrincipalID{w.owner}}}
	s, err := subs.Create(w.ctx, p, core.SubscriptionRequest{SystemTypes: []string{admin.SystemConnectionState}})
	if err != nil {
		t.Fatal(err)
	}
	a := w.create("work", gen.ShortcutReadOnly, nil)
	b := w.create("chat", gen.ShortcutReadOnly, nil)
	// b changes behind the admin's back (no action of its own): disabled in the database.
	w.q(func(q *store.Queries) error {
		return q.ConnectionSetStatus(w.ctx, "disabled", time.Now(), string(w.wsp), b.Id)
	})
	if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "work"}); err != nil {
		t.Fatal(err)
	}
	announced := func() []string {
		t.Helper()
		page, err := subs.Read(w.ctx, p, s.ID, "", 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, raw := range page.Events {
			var e struct{ Data struct{ Connection string } }
			if err := json.Unmarshal(raw, &e); err != nil {
				t.Fatal(err)
			}
			out = append(out, e.Data.Connection)
		}
		return out
	}
	if got := announced(); !slices.Equal(got, []string{a.Id}) {
		t.Fatalf("after disabling work: %v, want only %s", got, a.Id)
	}
	if n, err := w.admin.SweepConnectionStates(w.ctx, w.wsp); n != 1 || err != nil {
		t.Fatalf("the full sweep finds chat's change: %d %v", n, err)
	}
	if got := announced(); !slices.Equal(got, []string{a.Id, b.Id}) {
		t.Fatalf("after the full sweep: %v", got)
	}
}

// A sweep changes the state of two connections whose labels sort the other way round than their ids, while another
// transaction (a broker's report) locks both by id. In the order of the list, by label, they would wait for each other.
func TestASweepLocksConnectionsByID(t *testing.T) {
	w := newWorld(t)
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	// More connections until two are in that order.
	first, last := w.create("c0", gen.ShortcutReadOnly, nil).Id, ""
	for i := 1; last == ""; i++ {
		if id := w.create(fmt.Sprintf("c%d", i), gen.ShortcutReadOnly, nil).Id; id < first {
			first, last = id, first
		} else {
			first = id
		}
	}
	if _, err := w.admin.SweepConnectionStates(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error { // the next sweep changes the state of both
		return errors.Join(q.ConnectionSetStatus(ctx, "disabled", time.Now(), string(w.wsp), first),
			q.ConnectionSetStatus(ctx, "disabled", time.Now(), string(w.wsp), last))
	})
	locks, swept := storetest.Open(t, w.db.AppDSN), make(chan error, 1)
	if err := w.st.WithWorkspace(ctx, w.wsp, func(q *store.Queries) error {
		if _, err := q.ConnectionGetForUpdate(ctx, string(w.wsp), first); err != nil {
			return err
		}
		go func() {
			_, err := w.admin.SweepConnectionStates(ctx, w.wsp)
			swept <- err
		}()
		if !locks.WaitBlocked(ctx) {
			t.Error("the sweep didn't wait")
		}
		_, err := q.ConnectionGetForUpdate(ctx, string(w.wsp), last)
		return err
	}); err != nil {
		t.Errorf("the other transaction: %v", err)
	}
	if err := <-swept; err != nil {
		t.Errorf("the sweep: %v", err)
	}
}
