package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/stack"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// While many more readers than the pool has connections read their events, people still sign in, and every reader keeps
// getting its events: a read holds one connection, never one while it waits for another.
func TestParallelEventReadsLeaveSignInWorking(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN+"&pool_max_conns=4")
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN+"&pool_max_conns=4")
	t.Setenv("KELSO_STATE_DIR", dir)
	in := initJSON(t, "--origin", "https://gw.localhost", "--owner-handle", "alice")
	g, err := assemble(context.Background(), serveFlags{dir: dir, listen: "127.0.0.1:0"}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	ca, err := stack.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	crt, err := ca.Issue("gw.localhost")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(g.handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{crt}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	owner, err := stack.NewBrowser("https://gw.localhost", ca.Pool, map[string]string{"gw.localhost": srv.Listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Enrol(in.EnrolCode); err != nil {
		t.Fatal(err)
	}

	const readers = 24
	wsp := g.cfg.Workspace
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	var wg sync.WaitGroup
	var reads [readers]atomic.Int64
	failed := make(chan error, readers)
	for i := range readers {
		// Each reads a subscription of its own: readers of one would wait for its row, not for the pool.
		user, fam, ws, now := ids.New(ids.PrefixUser), ids.New(ids.PrefixFamily), ids.New(ids.PrefixSession), time.Now()
		p := core.Principal{Workspace: wsp, ID: core.PrincipalID(user), Kind: ids.KindUser, Level: core.LevelStandard,
			Scopes: []string{core.ScopeEventsRead}, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}}, ClientID: "cli",
			Family: core.FamilyID(fam), Session: core.SessionID(ws)}
		if err := g.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			if _, err := q.CreateUser(ctx, store.CreateUserParams{WorkspaceID: string(wsp), ID: user, Handle: strings.ToLower(user[4:])}); err != nil {
				return err
			}
			if _, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(wsp), ID: ws,
				RootPrincipalID: user, CreatorFamilyID: &fam, Taint: string(core.TaintNone), ConfMax: "public",
				CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
				return err
			}
			client := "cli"
			_, err := q.InsertTokenFamily(ctx, store.InsertTokenFamilyParams{WorkspaceID: string(wsp), ID: fam, PrincipalID: user,
				RootPrincipalID: &user, Level: "standard", Scopes: p.Scopes, Constraints: []byte(`{}`), Wsid: &ws,
				ClientID: &client, ExpiresAt: now.Add(time.Hour)})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		sub, err := g.events.Create(ctx, p, core.SubscriptionRequest{SystemTypes: []string{"watch.paused"}})
		if err != nil {
			t.Fatal(err)
		}
		ev := ids.New(ids.PrefixEvent)
		body, _ := json.Marshal(map[string]any{"id": ev, "type": "watch.paused"})
		if err := g.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			return g.events.Enqueue(ctx, q, wsp, sub.ID, []core.QueuedEvent{{ID: ev, Type: "watch.paused", Body: body}})
		}); err != nil {
			t.Fatal(err)
		}
		wg.Go(func() {
			for ctx.Err() == nil {
				if _, err := g.events.Read(ctx, p, sub.ID, "", 10, 0); err != nil && ctx.Err() == nil {
					failed <- errors.Join(err, errors.Unwrap(err))
					return
				}
				reads[i].Add(1)
			}
		})
	}
	for range 3 {
		start := time.Now()
		if _, err := owner.SignIn(); err != nil {
			t.Fatalf("sign-in while events are read, after %v: %v", time.Since(start).Round(time.Millisecond), err)
		}
	}
	deadline := time.Now().Add(20 * time.Second)
	for i := range reads {
		for reads[i].Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if reads[i].Load() == 0 {
			select {
			case err := <-failed:
				t.Fatalf("a read failed: %v", err)
			default:
				t.Fatalf("reader %d got no answer", i)
			}
		}
	}
	stop()
	wg.Wait()
	select {
	case err := <-failed:
		t.Fatalf("a read failed: %v", err)
	default:
	}
}
