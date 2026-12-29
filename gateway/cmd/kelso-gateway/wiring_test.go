package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/screen"
)

// TestTaintWiring runs through the services assemble wires (the taint tracker, the app registry, the event queue, the
// child session minter), not test doubles: an interactive app's read raises its family's reader session and leaves its
// user-action session clean (taint.Config.Apps); its subscription is read under that reader session, and delivering
// a high event raises it and records the event (QueueConfig.Taints and Apps); an agent the app mints starts at
// the app's floor, or at the taint of an event it names (ChildConfig.Taints).
func TestTaintWiring(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	cli(t, "init", "--origin", "https://gw.test", "--owner-handle", "alice")
	ctx := context.Background()
	g, err := assemble(ctx, serveFlags{dir: dir, listen: "127.0.0.1:0"}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	wsp := g.cfg.Workspace
	tx := func(fn func(q *store.Queries) error) {
		t.Helper()
		if err := g.st.WithWorkspace(ctx, wsp, fn); err != nil {
			t.Fatal(err)
		}
	}

	// A user, an interactive app with a base mint floor, and a token family of the app for the user.
	user := ids.New(ids.PrefixUser)
	app := ids.New(ids.PrefixApp)
	fam, ws := ids.New(ids.PrefixFamily), ids.New(ids.PrefixSession)
	now := time.Now()
	auto := string(core.AutomationInteractive)
	tx(func(q *store.Queries) error {
		if _, err := q.CreateUser(ctx, store.CreateUserParams{WorkspaceID: string(wsp), ID: user, Handle: "bob"}); err != nil {
			return err
		}
		if err := q.AppInsert(ctx, store.AppInsertParams{WorkspaceID: string(wsp), ID: app, Name: "Board", ClientID: app,
			RedirectUris: []string{"https://board.test/cb"}, CreatedAt: now}); err != nil {
			return err
		}
		if err := q.AppInsertClient(ctx, store.AppInsertClientParams{WorkspaceID: string(wsp), AppID: app,
			Jwks: []byte(`{"keys":[]}`), Grants: []string{}, Scopes: []string{}, MaxLevel: "standard", Automation: &auto,
			MintTaintFloor: string(core.TaintBase), ChangedBy: user, CreatedAt: now}); err != nil {
			return err
		}
		if _, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(wsp), ID: ws,
			RootPrincipalID: user, CreatorFamilyID: &fam, Taint: string(core.TaintNone), ConfMax: "public",
			CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}); err != nil {
			return err
		}
		_, err := q.InsertTokenFamily(ctx, store.InsertTokenFamilyParams{WorkspaceID: string(wsp), ID: fam, PrincipalID: user,
			RootPrincipalID: &user, Level: "standard", Scopes: []string{core.ScopeEventsRead, core.ScopeOpsRead},
			Constraints: []byte(`{}`), Wsid: &ws, ClientID: &app, ExpiresAt: now.Add(24 * time.Hour), AppID: &app})
		return err
	})
	p := core.Principal{Workspace: wsp, ID: core.PrincipalID(user), Kind: ids.KindUser, Level: core.LevelStandard,
		Scopes: []string{core.ScopeEventsRead, core.ScopeOpsRead}, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}},
		Family: core.FamilyID(fam), Session: core.SessionID(ws), App: app, ClientID: app}
	current := func(s core.SessionID) core.Taint {
		t.Helper()
		c, err := g.taint.Current(ctx, wsp, s)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	reader, err := g.taint.ReaderSession(ctx, wsp, p.Family)
	if err != nil || reader == p.Session {
		t.Fatalf("reader session %s (user-action %s): %v", reader, p.Session, err)
	}

	// The queue resolves the interactive app's reader session at creation; a delivered event raises it.
	sub, err := g.events.Create(ctx, p, core.SubscriptionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if sub.ReaderSession != reader {
		t.Fatalf("subscription reader session %s, want %s", sub.ReaderSession, reader)
	}
	ev := ids.New(ids.PrefixEvent)
	body, _ := json.Marshal(map[string]any{"id": ev, "type": "issue.updated", "time": "2026-12-06T09:00:00Z",
		"subject": map[string]any{"type": "github.issue", "id": "1"}, "taint": string(core.TaintHigh)})
	tx(func(q *store.Queries) error {
		return g.events.Enqueue(ctx, q, wsp, sub.ID, []core.QueuedEvent{{ID: ev, Type: "issue.updated",
			Taint: core.TaintHigh, Body: body}})
	})
	if current(reader) != core.TaintNone {
		t.Fatal("queueing raised the reader session")
	}
	pg, err := g.events.Read(ctx, p, sub.ID, "", 10, 0)
	if err != nil || len(pg.Events) != 1 {
		t.Fatalf("read: %d events, %v", len(pg.Events), err)
	}
	if current(reader) != core.TaintHigh || current(p.Session) != core.TaintNone {
		t.Fatalf("after delivery: reader %s, user-action %s", current(reader), current(p.Session))
	}

	// An agent the app mints starts at the app's floor, or at the taint of the delivered event it names.
	mint := func(refs ...core.Ref) core.Taint {
		t.Helper()
		var child core.WorkSession
		tx(func(q *store.Queries) (err error) {
			child, err = g.children.Mint(ctx, q, wsp, core.ChildRequest{Parent: p.Session, Owner: core.OwnerOf(p),
				Subject: p.Chain, App: core.AppID(app), TaintFrom: refs})
			return err
		})
		return current(child.ID)
	}
	if got := mint(); got != core.TaintBase {
		t.Fatalf("child without references: %s, want the app's floor base", got)
	}
	if got := mint(core.Ref(ev)); got != core.TaintHigh {
		t.Fatalf("child from the delivered event: %s, want high", got)
	}

	// The tracker knows the app is interactive: its own read raises a fresh family's reader session, never the
	// session it acts under.
	fam2, ws2 := ids.New(ids.PrefixFamily), ids.New(ids.PrefixSession)
	tx(func(q *store.Queries) error {
		if _, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(wsp), ID: ws2,
			RootPrincipalID: user, CreatorFamilyID: &fam2, Taint: string(core.TaintNone), ConfMax: "public",
			CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}); err != nil {
			return err
		}
		_, err := q.InsertTokenFamily(ctx, store.InsertTokenFamilyParams{WorkspaceID: string(wsp), ID: fam2, PrincipalID: user,
			RootPrincipalID: &user, Level: "standard", Scopes: []string{core.ScopeOpsRead}, Constraints: []byte(`{}`), Wsid: &ws2, ClientID: &app,
			ExpiresAt: now.Add(24 * time.Hour), AppID: &app})
		return err
	})
	p2 := p
	p2.Family, p2.Session = core.FamilyID(fam2), core.SessionID(ws2)
	sc := &screen.Screening{Fields: []screen.FieldScreening{{Path: "body",
		Injection: &screen.Injection{Level: "high", Reasons: []string{}}}}}
	if _, err := g.taint.Observe(ctx, p2, p2.Session, sc); err != nil {
		t.Fatal(err)
	}
	reader2, err := g.taint.ReaderSession(ctx, wsp, p2.Family)
	if err != nil {
		t.Fatal(err)
	}
	if current(reader2) != core.TaintHigh || current(p2.Session) != core.TaintNone {
		t.Fatalf("interactive read: reader %s, user-action %s", current(reader2), current(p2.Session))
	}
}
