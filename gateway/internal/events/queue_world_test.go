package events_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/events"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/eventref"
)

// world is one bootstrapped workspace on real Postgres with the queue under test, a fake key backend, audit log,
// taint tracker and app registry, and the principals of the isolation tests: app X and app Z acting for the
// owner, a PAT of the owner, an agent app X minted, another user, and an admin.
type world struct {
	t      *testing.T
	ctx    context.Context
	db     *testkit.DB
	sdb    *storetest.DB // inspection and seeding no production query does
	store  *store.Store
	clock  *testkit.Clock
	keys   *keys.Manager
	kw     *fakes.KeyWrapper
	audit  *fakes.AuditLog
	taints *fakes.Taints
	apps   *fakes.Apps
	policy *denyPolicy
	logs   *syncBuffer
	q      *events.Queue
	wsp    core.WorkspaceID

	ownerID core.UserID
	appX    core.Principal // app X for the owner (automated unless registered otherwise)
	appZ    core.Principal // app Z for the owner
	pat     core.Principal // a PAT of the owner
	agentX  core.Principal // an agent minted by app X
	other   core.Principal // another user's client
	admin   core.Principal // the owner's admin client (admin:connections)
}

// denyPolicy is a DeliveryPolicy that refuses the sources in deny, and holds back those in hold.
type denyPolicy struct {
	mu   sync.Mutex
	deny map[core.SourceID]bool
	hold map[core.SourceID]bool
	rule error // the reason for those in hold
	err  error
}

func (d *denyPolicy) Deliverable(_ context.Context, _ core.Principal, _ core.SubscriptionID, src core.SourceID) (events.Verdict, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.deny[src]:
		return events.Refuse, d.err
	case d.hold[src]:
		return events.Hold, cmp.Or(d.rule, d.err)
	}
	return events.Allow, d.err
}

func (d *denyPolicy) set(src core.SourceID, deny bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.deny == nil {
		d.deny = map[core.SourceID]bool{}
	}
	d.deny[src] = deny
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.b.Bytes())
}

func newWorld(t *testing.T, mod func(*events.QueueConfig)) *world {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	dsn := withAppName(t, db.AppDSN)
	st, err := store.Open(ctx, dsn, store.Options{MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	clock := testkit.NewClock(time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC))
	kw := fakes.NewKeyWrapper()
	km := keys.New(st, kw, keys.WithClock(clock.Now))
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner", OwnerName: "The Owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, ctx: ctx, db: db, sdb: storetest.Open(t, dsn), store: st, clock: clock, keys: km, kw: kw, wsp: res.WorkspaceID,
		ownerID: res.OwnerID, audit: &fakes.AuditLog{}, taints: &fakes.Taints{Clock: clock}, apps: &fakes.Apps{Clock: clock},
		policy: &denyPolicy{}, logs: &syncBuffer{}}
	own := core.PrincipalID(w.ownerID)
	otherID := core.UserID(ids.New(ids.PrefixUser))
	w.tx(func(q *store.Queries) error {
		_, err := q.CreateUser(w.ctx, store.CreateUserParams{WorkspaceID: string(w.wsp), ID: string(otherID), Handle: "other"})
		return err
	})
	read := []string{core.ScopeEventsRead}
	mk := func(id core.PrincipalID, kind core.PrincipalKind, chain []core.PrincipalID, client, app string) core.Principal {
		p := core.Principal{Workspace: w.wsp, ID: id, Kind: kind, Level: core.LevelStandard, Scopes: read,
			Chain: core.Chain{IDs: chain}, ClientID: client, App: app, Family: core.FamilyID(ids.New(ids.PrefixFamily))}
		p.Session = w.session(chain[0], p.Family)
		return p
	}
	w.appX = mk(own, "user", []core.PrincipalID{own}, "app_x_client", "app_x")
	w.appZ = mk(own, "user", []core.PrincipalID{own}, "app_z_client", "app_z")
	w.pat = mk(own, "user", []core.PrincipalID{own}, "pat_"+ids.New(ids.PrefixFamily)[4:], "")
	agt := core.PrincipalID(ids.New(ids.PrefixAgent))
	w.agentX = mk(agt, "agent", []core.PrincipalID{own, agt}, "app_x_client", "app_x")
	w.other = mk(core.PrincipalID(otherID), "user", []core.PrincipalID{core.PrincipalID(otherID)}, "kelso-cli", "")
	w.admin = mk(own, "user", []core.PrincipalID{own}, "kelso-cli", "")
	w.admin.Scopes = []string{core.ScopeEventsRead, core.ScopeAdminConnections}

	cfg := events.QueueConfig{Store: st, Keys: km, Wrapper: kw, Audit: w.audit, Delivery: w.policy,
		Taints: w.taints, Apps: w.apps, Clock: clock, Recheck: 2 * time.Second,
		Access: func(_ context.Context, p core.Principal) (core.Principal, error) { return p, nil },
		Log:    slog.New(slog.NewTextHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	if mod != nil {
		mod(&cfg)
	}
	w.q, err = events.NewQueue(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// run starts the queue's listener for the rest of the test and waits until it listens.
func (w *world) run() {
	w.t.Helper()
	ctx, cancel := context.WithCancel(w.ctx)
	done := make(chan struct{})
	go func() { defer close(done); _ = w.q.Run(ctx) }()
	w.t.Cleanup(func() { cancel(); <-done })
	// The listener calls back with "" once LISTEN is in place; observe it through a long-poll that a notification
	// wakes: poll until an enqueue is seen promptly.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if w.backends().Listeners > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	w.t.Fatal("the queue listener did not start")
}

// tx runs fn in a transaction of the world's workspace and fails the test on an error.
func (w *world) tx(fn func(q *store.Queries) error) {
	w.t.Helper()
	if err := w.store.WithWorkspace(w.ctx, w.wsp, fn); err != nil {
		w.t.Fatal(err)
	}
}

// backends counts the queue's pool's connections (storetest.DB.Backends).
func (w *world) backends() (b struct{ Listeners, Busy, Total int }) {
	w.t.Helper()
	b.Listeners, b.Busy, b.Total = w.sdb.Backends()
	return b
}

func subStrings(subs []core.SubscriptionID) []string {
	ss := make([]string, len(subs))
	for i, s := range subs {
		ss[i] = string(s)
	}
	return ss
}

// queued counts the queued events of the subscriptions subs plus those with the ids evs.
func (w *world) queued(subs []core.SubscriptionID, evs ...string) int {
	w.t.Helper()
	return w.sdb.QueuedEvents(w.wsp, subStrings(subs), append([]string{}, evs...))
}

// session inserts a work session of root and returns its id.
func (w *world) session(root core.PrincipalID, fam core.FamilyID) core.SessionID {
	w.t.Helper()
	id := core.SessionID(ids.New(ids.PrefixSession))
	w.insertSession(id, root, fam)
	return id
}

func (w *world) insertSession(id core.SessionID, root core.PrincipalID, fam core.FamilyID) {
	w.t.Helper()
	f := string(fam)
	exp := time.Now() // the later of the fake and the real clock, a day on
	if c := w.clock.Now(); c.After(exp) {
		exp = c
	}
	w.tx(func(q *store.Queries) error {
		_, err := q.InsertWorkSession(w.ctx, store.InsertWorkSessionParams{WorkspaceID: string(w.wsp), ID: string(id),
			RootPrincipalID: string(root), CreatorFamilyID: &f, Taint: string(core.TaintNone), ConfMax: "public",
			CreatedAt: w.clock.Now(), ExpiresAt: exp.Add(24 * time.Hour)})
		return err
	})
}

func (w *world) create(p core.Principal, req core.SubscriptionRequest) core.Subscription {
	w.t.Helper()
	sub, err := w.q.Create(w.ctx, p, req)
	if err != nil {
		w.t.Fatalf("create: %v", err)
	}
	return sub
}

// event builds a service event of a source with a stable id from the item and version, carrying text.
func (w *world) event(src core.SourceID, item, version, text string, taint core.Taint) core.QueuedEvent {
	id, err := eventref.EventID(eventref.Item{Connection: "con_test", Type: "github.issue", ID: item, Version: version})
	if err != nil {
		w.t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"id": id, "type": "issue.updated",
		"source":  map[string]any{"connection": "con_test", "kind": "github.issue.changed"},
		"subject": map[string]any{"type": "github.issue", "id": item, "url": "https://example.test/" + item, "title": text},
		"time":    "2026-12-06T09:00:00Z", "seen": "2026-12-06T09:00:01Z", "taint": string(taint),
		"item": map[string]any{"title": text, "body": text},
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return core.QueuedEvent{ID: id, Type: "issue.updated", Source: src, Taint: taint, Body: body}
}

func (w *world) enqueue(sub core.SubscriptionID, evs ...core.QueuedEvent) {
	w.t.Helper()
	if err := w.enqueueErr(sub, evs...); err != nil {
		w.t.Fatalf("enqueue: %v", err)
	}
}

func (w *world) enqueueErr(sub core.SubscriptionID, evs ...core.QueuedEvent) error {
	return w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		return w.q.Enqueue(w.ctx, q, w.wsp, sub, evs)
	})
}

func (w *world) read(p core.Principal, sub core.SubscriptionID, after string, limit int) core.EventPage {
	w.t.Helper()
	page, err := w.q.Read(w.ctx, p, sub, after, limit, 0)
	if err != nil {
		w.t.Fatalf("read: %v", err)
	}
	return page
}

// ids returns the event ids of a page.
func pageIDs(t *testing.T, page core.EventPage) []string {
	t.Helper()
	out := make([]string, 0, len(page.Events))
	for _, e := range page.Events {
		var v struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(e, &v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v.ID)
	}
	return out
}

func wantCode(t *testing.T, err error, code problem.Code, what string) {
	t.Helper()
	if kelso.CodeOf(err) != code {
		t.Fatalf("%s: err = %v, want %s", what, err, code)
	}
}

func newSource() core.SourceID { return core.SourceID(ids.New(ids.PrefixSource)) }

func (w *world) auditEvents(event string) []core.AuditEntry {
	var out []core.AuditEntry
	for _, e := range w.audit.Entries() {
		if e.Event == event {
			out = append(out, e)
		}
	}
	return out
}

func fmtIDs(evs ...core.QueuedEvent) []string {
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = e.ID
	}
	return out
}

// seedSource inserts a source of the given kind (on a fresh broker group and connection) owned by the owner.
func (w *world) seedSource(id core.SourceID, kind string) {
	w.t.Helper()
	grp, con := ids.New(ids.PrefixBrokerGroup), ids.New(ids.PrefixConnection)
	now := w.clock.Now()
	w.tx(func(q *store.Queries) error {
		if _, err := q.BrokerGroupInsert(w.ctx, store.BrokerGroupInsertParams{WorkspaceID: string(w.wsp), ID: grp, Name: "g",
			Labels: json.RawMessage(`{}`), RequiredAssurance: "none", Now: now}); err != nil {
			return err
		}
		if _, err := q.ConnectionInsert(w.ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: con, Label: "gh",
			Connector: "github", ConnectorMajor: 1, ConnectorVersion: "1.0.0", Scope: "shared", BrokerGroupID: &grp,
			Config: json.RawMessage(`{}`), Status: "active", Health: "ok", Origin: "tunnel",
			RequestedCeiling: json.RawMessage(`{}`), Now: now}); err != nil {
			return err
		}
		return nil
	})
	w.sdb.SeedSource(w.wsp, string(id), con, kind, string(w.ownerID), now)
}

// withAppName gives the test's pools their own application_name, so storetest's Backends counts only them
// while other packages' tests share the server.
func withAppName(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	v := u.Query()
	v.Set("application_name", "kelso-events-"+strings.ToLower(ids.New(ids.PrefixSubscription)[4:]))
	u.RawQuery = v.Encode()
	return u.String()
}
