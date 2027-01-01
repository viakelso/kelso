package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/watchwire"
	"viakelso.com/kelso/screen/filter"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// The test connector: a code host's issues, watched by "gitlab.issue.changed" through the read op
// "gitlab.issue.list@1", whose items sit at /items with their id at /id.
const (
	testKind = "gitlab.issue.changed"
	testOp   = "gitlab.issue.list"
	testItem = "gitlab.issue"
)

// testWatchKind canonicalises {project, labels} and normalises pages {"items": [{id, updated_at, kind, …}]}:
// kind "comment" is issue.commented, "close" issue.closed, anything else issue.updated.
type testWatchKind struct{}

func (testWatchKind) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: testKind, Op: testOp + "@1", Item: testItem,
		Args:   json.RawMessage(`{"type":"object","properties":{"project":{"type":"integer"},"labels":{"type":"array"}}}`),
		Events: []string{"issue.updated", "issue.commented", "issue.closed"}}
}

func (testWatchKind) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	out := map[string]any{}
	var project int64
	switch v := args["project"].(type) {
	case float64:
		project = int64(v)
	case int:
		project = int64(v)
	case int64:
		project = v
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return nil, &kit.Error{Class: kit.ErrInvalidInput, Message: "project"}
		}
		project = n
	default:
		return nil, &kit.Error{Class: kit.ErrInvalidInput, Message: "project"}
	}
	if project <= 0 {
		return nil, &kit.Error{Class: kit.ErrInvalidInput, Message: "project"}
	}
	out["project"] = project
	if ls, ok := args["labels"].([]any); ok && len(ls) > 0 {
		var labels []string
		for _, l := range ls {
			s, ok := l.(string)
			if !ok {
				return nil, &kit.Error{Class: kit.ErrInvalidInput, Message: "labels"}
			}
			labels = append(labels, s)
		}
		sort.Strings(labels)
		labels = slices.Compact(labels)
		out["labels"] = labels
	}
	return out, nil
}

type testPage struct {
	Items []json.RawMessage `json:"items"`
}

type testIssue struct {
	ID        json.Number `json:"id"`
	UpdatedAt string      `json:"updated_at"`
	Kind      string      `json:"kind"`
	Author    string      `json:"author"`
	Title     string      `json:"title"`
	WebURL    string      `json:"web_url"`
	Variant   string      `json:"variant"`
}

func (testWatchKind) Normalize(_ kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	var p testPage
	if err := json.Unmarshal(page.Body, &p); err != nil {
		return nil, &kit.Error{Class: kit.ErrInvalidInput, Message: "page"}
	}
	var out []kit.Event
	for _, raw := range p.Items {
		var it testIssue
		if json.Unmarshal(raw, &it) != nil {
			out = append(out, kit.UnusableItem())
			continue
		}
		t, _ := time.Parse(time.RFC3339, it.UpdatedAt)
		typ := "issue.updated"
		switch it.Kind {
		case "comment":
			typ = "issue.commented"
		case "close":
			typ = "issue.closed"
		case "bogus":
			typ = "pull.merged" // not a type of the kind: dropped
		}
		ev := kit.Event{Type: typ, Subject: kit.Subject{Type: testItem, ID: it.ID.String(), Title: it.Title,
			URL: it.WebURL}, Version: it.UpdatedAt, Variant: it.Variant, Time: t, Item: raw}
		if it.Author != "" {
			ev.Actor = &kit.Actor{ID: it.Author, Name: it.Author}
		}
		out = append(out, ev)
	}
	return out, nil
}

// testManifest is the connector's manifest: the read op with its item identity, the watch kind, a rate group of
// rps 0.1 at the default poll share (0.05 polls a second: three sources at the 60 s cap).
func testManifest() manifest.Manifest {
	return manifest.Manifest{ID: "gitlab", Version: "1.0.0", Contract: manifest.ContractVersion,
		RateGroups: map[string]manifest.RateGroup{"rest": {RPS: 0.112, Assumption: "test", SourcesAtCap: 3}},
		Ops: []manifest.Op{{ID: testOp, Version: 1, Kind: manifest.KindRead,
			Identity: &manifest.ItemIdentity{Type: testItem, List: "/items", ID: "/id"}}},
		Watches: map[string]manifest.WatchSpec{testKind: {Op: testOp + "@1",
			Item:    manifest.PollItem{List: "/items", ID: "/id", Version: "/updated_at", VersionOrder: manifest.VersionTime},
			Cadence: manifest.PollCadence{MinS: 30, DefaultS: 60, MaxS: 294},
			Events: map[string]manifest.EventClass{"issue.updated": {Class: "activity"},
				"issue.commented": {Class: "comment"}, "issue.closed": {Class: "activity"}},
			IDVariants:      map[string]string{"left_involvement": manifest.IDVariantChanges},
			RequestsPerPoll: 1, RateGroup: "rest"}}}
}

// testTunnel is a broker tunnel: Pick answers Broker (or Unavailable), Propose answers Status/Code and records
// every proposal; renewals are recorded.
type testTunnel struct {
	mu          sync.Mutex
	Broker      core.BrokerID
	Unavailable bool
	Status      string
	Code        string
	Old         bool          // it doesn't know a source's consumer
	NoUse       bool          // it doesn't know a source's use
	Mute        bool          // no proposal reaches it
	Behind      time.Duration // the broker's clock is behind: it clips a source's lifetime by that much
	Proposals   []*brokerv1.ChangeProposal
	Renewals    []*brokerv1.SourceRenew
	Hook        func(ctx context.Context, source string) error // comes before the answer to a proposal
}

func (t *testTunnel) Pick(context.Context, core.WorkspaceID, core.ConnectionID) (core.BrokerID, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Unavailable {
		return "", kelso.New(problem.BrokerUnavailable, "")
	}
	return t.Broker, nil
}

func (t *testTunnel) Propose(ctx context.Context, _ core.WorkspaceID, _ core.BrokerID, p *brokerv1.ChangeProposal) (core.ChangeOutcome, error) {
	if t.Hook != nil {
		rec, err := brokerlocal.DecodeSource(p.GetObject())
		if err == nil {
			err = t.Hook(ctx, rec.ID)
		}
		if err != nil {
			return core.ChangeOutcome{}, err
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Mute {
		return core.ChangeOutcome{}, kelso.New(problem.BrokerUnavailable, "")
	}
	t.Proposals = append(t.Proposals, p)
	st := t.Status
	if st == "" {
		st = "applied"
	}
	if rec, err := brokerlocal.DecodeSource(p.GetObject()); t.Behind > 0 && err == nil && !rec.Removal() {
		rec.Exp -= uint64(t.Behind / time.Second)
		obj, err := brokerlocal.Marshal(rec)
		return core.ChangeOutcome{ChangeOutcome: &brokerv1.ChangeOutcome{ChangeId: p.GetChangeId(), Status: "clipped", Object: obj, Kind: p.GetKind()}}, err
	}
	return core.ChangeOutcome{ChangeOutcome: &brokerv1.ChangeOutcome{ChangeId: p.GetChangeId(), Status: st, Code: t.Code, Kind: p.GetKind()}}, nil
}

// ConsumerProtocol is a present broker's unless Old or NoUse is set.
func (t *testTunnel) ConsumerProtocol(core.WorkspaceID, core.BrokerID) uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Old {
		return grant.ConsumerProtocol - 1
	}
	if t.NoUse {
		return grant.SourceUseProtocol - 1
	}
	return grant.SourceUseProtocol
}

func (t *testTunnel) RenewSource(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, r *brokerv1.SourceRenew) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Renewals = append(t.Renewals, r)
	return nil
}

func (t *testTunnel) proposals() []*brokerv1.ChangeProposal {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.Proposals)
}

// testCatalog is fakes.Catalog with connections hidden per principal root (Hide) and ops denied (DenyOps).
type testCatalog struct {
	fakes.Catalog
	mu   sync.Mutex
	Hide map[core.PrincipalID]bool
	Fail bool // Connection fails internally
}

func (c *testCatalog) hidden(p core.Principal) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Hide[p.Root()]
}

func (c *testCatalog) setFail(f bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Fail = f
}

func (c *testCatalog) Connection(ctx context.Context, p core.Principal, con string) (core.ConnectionRef, error) {
	c.mu.Lock()
	fail := c.Fail
	c.mu.Unlock()
	if fail {
		return core.ConnectionRef{}, errors.New("catalog down")
	}
	if c.hidden(p) || !tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(con)) { // as the real one
		return core.ConnectionRef{}, kelso.New(problem.NotFound, "connection")
	}
	return c.Catalog.Connection(ctx, p, con)
}

func (c *testCatalog) Resolve(ctx context.Context, p core.Principal, con, opID string, version int) (core.OpDef, kit.AnyOp, error) {
	if c.hidden(p) || !tokens.ConnectionAllowed(p.Constraints, core.ConnectionID(con)) {
		return core.OpDef{}, nil, kelso.New(problem.NotFound, "connection")
	}
	return c.Catalog.Resolve(ctx, p, con, opID, version)
}

// world is a gateway with the events over a real store, the content filter and fakes of the rest.
type world struct {
	t       *testing.T
	ctx     context.Context
	db      *testkit.DB
	st      *store.Store
	km      *keys.Manager // the workspace's keys (the withheld store seals with them)
	wsp     core.WorkspaceID
	owner   core.UserID
	con     core.ConnectionID
	clock   *testkit.Clock
	tunnel  *testTunnel
	cat     *testCatalog
	audit   *fakes.AuditLog
	sink    *Queue // the subscription store and event sink, the real one
	policy  *fakes.PolicyEngine
	kinds   *WatchKinds
	sources *Sources
	watches *Watches
	intake  *Intake
	mayUse  core.MayUse      // nil: always
	stops   int64            // of the workspace so far
	ceiling *core.AppCeiling // of the app that manages the workspace now, nil: none does
	lowered int64            // how often that ceiling was, so far
	pl      *pipeline.Pipeline
	subs    map[core.SubscriptionID]core.Principal // every subscription made, with its owner
	holders map[core.FamilyID]core.Principal       // what the token families of the world may do now
	refused error                                  // what Standing answers for everyone, if set
	asked   func()                                 // runs when Standing is asked, if set
	readers int                                    // how often QueueConfig.Reader was told
	entries []byte                                 // what decides beside the policy document
}

// deciding is WatchConfig.PolicyVersion: the document's hash, and what the test put beside it.
func (w *world) deciding(_ context.Context, _ core.WorkspaceID, doc []byte) ([]byte, error) {
	return append(bytes.Clone(doc), w.entries...), nil
}

// standsNow answers what a token family may do now, as the token service does.
func (w *world) standsNow(ctx context.Context, wsp core.WorkspaceID, fam core.FamilyID) (core.Principal, error) {
	var f store.TokenFamily
	if err := w.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		f, err = q.GetTokenFamily(ctx, string(wsp), string(fam))
		return err
	}); err != nil && !store.IsNotFound(err) {
		return core.Principal{}, err
	}
	if w.asked != nil {
		w.asked()
	}
	if w.refused != nil {
		return core.Principal{}, w.refused
	}
	p, ok := w.holders[fam]
	if !ok || f.RevokedAt != nil {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "revoked")
	}
	p.ManagedEpoch, p.Ceiling = w.stops, w.ceiling
	if c := w.ceiling; c != nil {
		p.Scopes = slices.DeleteFunc(slices.Clone(p.Scopes), func(sc string) bool { return !c.AllowsScope(sc) })
	}
	return p, nil
}

func newWorld(t *testing.T) *world {
	t.Helper()
	return newWorldWith(t, store.Options{}, func(*store.Store) keywrap.KeyWrapper { return fakes.NewKeyWrapper() })
}

func newWorldWith(t *testing.T, opts store.Options, wrapper func(*store.Store) keywrap.KeyWrapper) *world {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	kw := wrapper(st)
	km := keys.New(st, kw)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner",
		Provision: func(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) error {
			if err := km.Backend(ctx, wsp); err != nil {
				return err
			}
			return km.Provision(ctx, q, wsp)
		}})
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, ctx: ctx, db: db, st: st, wsp: core.WorkspaceID(res.WorkspaceID), owner: core.UserID(res.OwnerID),
		clock: testkit.NewClock(time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)), tunnel: &testTunnel{Broker: "brk_test"},
		audit: &fakes.AuditLog{}, policy: &fakes.PolicyEngine{}, km: km}
	if w.sink, err = NewQueue(QueueConfig{Store: st, Keys: km, Wrapper: kw, Audit: w.audit, Clock: w.clock,
		Access: func(_ context.Context, p core.Principal) (core.Principal, error) { return p, nil }}); err != nil {
		t.Fatal(err)
	}
	w.con = core.ConnectionID(ids.New(ids.PrefixConnection))
	w.connect()
	ref := core.ConnectionRef{ID: w.con, Label: "code", Connector: "gitlab", Scope: "shared"}
	w.cat = &testCatalog{Catalog: fakes.Catalog{Defs: []core.OpDef{{Connection: ref,
		Op: core.OpRef{ID: testOp, Version: 1, Kind: "read"}, Title: "List issues"}}}, Hide: map[core.PrincipalID]bool{}}
	w.kinds, err = NewWatchKinds(catalogSource())
	if err != nil {
		t.Fatal(err)
	}
	inUse := func(ctx context.Context, wsp core.WorkspaceID) (core.Begun, bool, error) {
		if w.mayUse == nil {
			return core.Begun{Stops: w.stops, Narrowings: w.lowered}, true, nil
		}
		ok, err := w.mayUse(ctx, wsp)
		return core.Begun{Stops: w.stops, Narrowings: w.lowered}, ok, err
	}
	w.sources, err = NewSources(SourceConfig{Tx: st.WithWorkspace, Kinds: w.kinds, Tunnel: w.tunnel, Audit: w.audit, Clock: w.clock, InUse: inUse})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.sources.Wait) // before the store closes

	ceiling := func(context.Context, core.WorkspaceID) (*core.AppCeiling, error) { return w.ceiling, nil }
	w.watches, err = NewWatches(WatchConfig{Tx: st.WithWorkspace, Kinds: w.kinds, Catalog: w.cat, Describer: &fakes.OpRuntime{},
		Policy: w.policy, Sources: w.sources, Audit: w.audit, Events: w.sink, Clock: w.clock, InUse: inUse,
		Standing: w.standsNow, PolicyVersion: w.deciding, Ceiling: ceiling})
	if err != nil {
		t.Fatal(err)
	}
	w.pl, err = pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: w.cat, Runtime: &fakes.OpRuntime{}, Policy: w.policy,
		Approvals: &fakes.ApprovalService{}, Filter: filter.New(), Audit: w.audit, Tx: st.WithWorkspace, Clock: w.clock})
	if err != nil {
		t.Fatal(err)
	}
	w.sink.cfg.Reader = func(core.WorkspaceID) { w.readers++ }
	w.sink.cfg.Delivery, w.sink.cfg.Sources = w.watches, w.sources // the queue checks deliveries with the watches' policy
	w.intake, err = NewIntake(IntakeConfig{Tx: st.WithWorkspace, Kinds: w.kinds, Catalog: w.cat, Screen: w.pl, Sink: w.sink,
		Audit: w.audit, Clock: w.clock, InUse: inUse})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// connect adds the connection w.con to the workspace.
func (w *world) connect() {
	w.t.Helper()
	group := ids.New(ids.PrefixBrokerGroup)
	w.q(func(q *store.Queries) error {
		if _, err := q.BrokerGroupInsert(w.ctx, store.BrokerGroupInsertParams{WorkspaceID: string(w.wsp), ID: group,
			Name: "default", Labels: json.RawMessage(`{}`), RequiredAssurance: "none", Now: w.clock.Now()}); err != nil {
			return err
		}
		_, err := q.ConnectionInsert(w.ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: string(w.con),
			Label: "code", Connector: "gitlab", ConnectorMajor: 1, Scope: "shared", BrokerGroupID: &group,
			Config: json.RawMessage(`{}`), Status: "active", Health: "ok", Origin: "tunnel", Now: w.clock.Now()})
		return err
	})
}

// second is another workspace of the same gateway, with a connection and a broker of the same ids.
func (w *world) second() *world {
	w.t.Helper()
	made := storetest.NewWorkspace(w.t, w.db, w.st, "second", func(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) error {
		return errors.Join(w.km.Backend(ctx, wsp), w.km.Provision(ctx, q, wsp))
	})
	o := *w
	o.wsp, o.owner, o.subs = made.ID, made.Owner, nil
	o.connect()
	return &o
}

// round runs what the gateway's job for watches does. A test that breaks something expects its error.
func (w *world) round() time.Duration {
	w.t.Helper()
	next, err := w.watches.Round(w.ctx, w.wsp)
	if err != nil {
		w.t.Logf("round: %v", err)
	}
	w.sources.Wait()
	return next
}

// q runs fn in the workspace's scope.
func (w *world) q(fn func(q *store.Queries) error) {
	w.t.Helper()
	if err := w.st.WithWorkspace(w.ctx, w.wsp, fn); err != nil {
		w.t.Fatal(err)
	}
}

// user returns a principal of a chain rooted at root: a user's own token (client "cli"), or, with app, an app
// acting for the user.
func (w *world) user(root core.UserID, app string, roles ...string) core.Principal {
	p := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(root), Kind: ids.KindUser, Level: "standard", Roles: roles,
		Scopes: []string{core.ScopeEventsWatch, core.ScopeEventsRead, core.ScopeOpsRead},
		Chain:  core.Chain{IDs: []core.PrincipalID{core.PrincipalID(root)}}, ClientID: "cli"}
	if app != "" {
		p.App, p.ClientID = app, app
	}
	return p
}

// newUser creates an active user of the workspace and returns its id.
func (w *world) newUser() core.UserID {
	w.t.Helper()
	id := ids.New(ids.PrefixUser)
	w.q(func(q *store.Queries) error {
		_, err := q.CreateUser(w.ctx, store.CreateUserParams{WorkspaceID: string(w.wsp), ID: id, Handle: id})
		return err
	})
	return core.UserID(id)
}

// subscription creates a subscription owned by p's chain through the queue.
func (w *world) subscription(p core.Principal, content string) core.SubscriptionID {
	w.t.Helper()
	ap := p
	ap.Scopes = append(slices.Clone(p.Scopes), core.ScopeAdminConnections) // only admins may ask for thin events
	sub, err := w.sink.Create(w.ctx, ap, core.SubscriptionRequest{Content: core.SubscriptionContent(content),
		SystemTypes: []string{"watch.paused", "watch.resumed", "subscription.gap"}})
	if err != nil {
		w.t.Fatal(err)
	}
	id := string(sub.ID)
	if w.subs == nil {
		w.subs = map[core.SubscriptionID]core.Principal{}
	}
	w.subs[core.SubscriptionID(id)] = p
	return core.SubscriptionID(id)
}

func (w *world) create(p core.Principal, sub core.SubscriptionID, args map[string]any, evs ...string) (core.Watch, error) {
	return w.watches.Create(w.ctx, p, core.WatchRequest{Connection: string(w.con), Kind: testKind, Args: args,
		Events: evs, Subscription: sub})
}

func (w *world) mustCreate(p core.Principal, sub core.SubscriptionID, args map[string]any, evs ...string) core.Watch {
	w.t.Helper()
	wt, err := w.create(p, sub, args, evs...)
	if err != nil {
		w.t.Fatal(err)
	}
	w.sources.Wait() // its background sync reads the world, which a test changes next
	return wt
}

func (w *world) source(id core.SourceID) store.Source {
	w.t.Helper()
	var out store.Source
	w.q(func(q *store.Queries) error {
		rows, err := q.SourceGet(w.ctx, string(w.wsp), string(id))
		if err != nil || len(rows) == 0 {
			return fmt.Errorf("source %s: %w (%d rows)", id, err, len(rows))
		}
		out = rows[0]
		return nil
	})
	return out
}

func (w *world) liveSources() int {
	w.t.Helper()
	var n int64
	w.q(func(q *store.Queries) (err error) {
		n, err = q.SourceCountConnection(w.ctx, string(w.wsp), string(w.con))
		return err
	})
	return int(n)
}

// audited returns the audit entries of an event.
func (w *world) audited(event string) []core.AuditEntry {
	var out []core.AuditEntry
	for _, e := range w.audit.Entries() {
		if e.Event == event {
			out = append(out, e)
		}
	}
	return out
}

// issue is a page item.
func issue(id int, updated string, kind string, extra map[string]any) json.RawMessage {
	m := map[string]any{"id": id, "updated_at": updated, "kind": kind, "title": "Issue " + strconv.Itoa(id),
		"web_url": "https://code.example/issues/" + strconv.Itoa(id)}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

func page(items ...json.RawMessage) []byte {
	b, _ := json.Marshal(testPage{Items: items})
	return b
}

// batch builds a WatchBatch with its hash.
func batch(src core.SourceID, epoch, seq uint64, gap bool, pages ...[]byte) *brokerv1.WatchBatch {
	cur := []byte("cursor-" + strconv.FormatUint(seq, 10))
	h, err := watchwire.BatchHash(cur, pages, gap)
	if err != nil {
		panic(err)
	}
	return &brokerv1.WatchBatch{SourceId: string(src), Epoch: epoch, Seq: seq, CursorAfter: cur, Pages: pages, Gap: gap,
		Receipt: []byte("receipt"), BatchHash: h[:]}
}

// read returns every event queued for a subscription, decoded, without acking.
func (w *world) read(p core.Principal, sub core.SubscriptionID) []Body {
	w.t.Helper()
	pg, err := w.sink.Read(w.ctx, p, sub, "", 1000, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	out := make([]Body, 0, len(pg.Events))
	for _, e := range pg.Events {
		var b Body
		if err := json.Unmarshal(e, &b); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// sync tells the fake broker about source changes.
// activate creates and activates policy version n (distinct documents per n) and returns its hash.
func (w *world) activate(n int) [32]byte {
	w.t.Helper()
	ps := policy.NewStore(policy.StoreConfig{WithWorkspace: w.st.WithWorkspace, Clock: w.clock,
		Log: slog.New(slog.DiscardHandler)})
	src := fmt.Sprintf("version: 1\nrules:\n  - { id: reads-%d, match: { op: { kind: read } }, outcome: allow }\n", n)
	v, err := ps.Create(w.ctx, w.wsp, core.PrincipalID(w.owner), src)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := ps.Activate(w.ctx, w.wsp, v.Version, core.PrincipalID(w.owner), "", true); err != nil {
		w.t.Fatal(err)
	}
	h, _, err := w.watches.activeHash(w.ctx, w.wsp)
	if err != nil || len(h) != 32 {
		w.t.Fatalf("active hash %x: %v", h, err)
	}
	return [32]byte(h)
}

// family creates a live token family for p with the given scopes and sets p.Family.
func (w *world) family(p *core.Principal, scopes ...string) {
	w.t.Helper()
	w.familyUntil(p, nil, scopes...)
}

// familyUntil creates a live token family for p with an absolute end (nil: none).
func (w *world) familyUntil(p *core.Principal, notAfter *time.Time, scopes ...string) {
	w.t.Helper()
	id := ids.New(ids.PrefixFamily)
	root := string(p.Root())
	w.q(func(q *store.Queries) error {
		_, err := q.InsertTokenFamily(w.ctx, store.InsertTokenFamilyParams{WorkspaceID: string(w.wsp), ID: id,
			PrincipalID: string(p.ID), RootPrincipalID: &root, Level: "standard", Scopes: scopes,
			Constraints: json.RawMessage(`{}`), NotAfter: notAfter})
		return err
	})
	p.Family = core.FamilyID(id)
	if w.holders == nil {
		w.holders = map[core.FamilyID]core.Principal{}
	}
	w.holders[p.Family] = *p
}

// status returns a watch's status and pause reason as its owner sees it.
func (w *world) status(p core.Principal, id core.WatchID) (core.WatchStatus, core.WatchPauseReason) {
	w.t.Helper()
	got, err := w.watches.Get(w.ctx, p, id)
	if err != nil {
		w.t.Fatal(err)
	}
	return got.Status, got.PausedReason
}

// sync waits for the background syncs and runs one more, so the brokers have heard everything.
func (w *world) sync() {
	w.t.Helper()
	w.sources.Wait()
	if _, err := w.sources.Sync(w.ctx, w.wsp); err != nil {
		w.t.Fatal(err)
	}
}

func codeOf(err error) problem.Code { return kelso.CodeOf(err) }

func settingOf(err error) string {
	var e *kelso.Error
	if errors.As(err, &e) {
		return e.Setting
	}
	return ""
}

func detailOf(err error) string {
	var e *kelso.Error
	if errors.As(err, &e) {
		return e.Detail
	}
	return ""
}

// readRaw reads every queued event of sub as a generic JSON object (system events included).
func (w *world) readRaw(p core.Principal, sub core.SubscriptionID) []map[string]any {
	w.t.Helper()
	pg, err := w.sink.Read(w.ctx, p, sub, "", 1000, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	out := make([]map[string]any, 0, len(pg.Events))
	for _, e := range pg.Events {
		var m map[string]any
		if err := json.Unmarshal(e, &m); err != nil {
			w.t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

// catalogSource is the test connector as the catalog registers it.
func catalogSource() catalog.Source {
	return catalog.Source{Connector: kit.Connector{ID: "gitlab", Major: 1, Watches: []kit.WatchKind{testWatchKind{}}},
		Manifest: testManifest()}
}
