package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/screen"
)

type storeEnv struct {
	db    *testkit.DB
	clock *testkit.Clock
	audit *fakes.AuditLog
	s     *Store
	tx    TxRunner
	ta    core.WorkspaceID // two bootstrapped workspaces
	tb    core.WorkspaceID
}

// desc is the package's desc on workspace ta.
func (e *storeEnv) desc(opts ...func(*core.Descriptor)) core.Descriptor {
	return desc(append([]func(*core.Descriptor){func(d *core.Descriptor) { d.Workspace = e.ta }}, opts...)...)
}

func newStoreEnv(t *testing.T, replay ReplaySource) *storeEnv {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	ctx := context.Background()
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	e := &storeEnv{db: db, clock: testkit.NewClock(time.Time{}), audit: &fakes.AuditLog{}, tx: st.WithWorkspace}
	for _, wsp := range []*core.WorkspaceID{&e.ta, &e.tb} {
		res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "t", OwnerHandle: "owner"})
		if err != nil {
			t.Fatal(err)
		}
		*wsp = res.WorkspaceID
		seedConnections(t, db, string(*wsp), "github-org", "slack", "slack-x", "slack-y", "slack-z", "work", "work-mail", "other", "billing")
	}
	e.s = NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock, Audit: e.audit, Replay: replay})
	return e
}

// seedConnections adds connections with the ids the tests give their labels.
func seedConnections(t *testing.T, db *testkit.DB, wsp string, labels ...string) {
	t.Helper()
	f := team.New(t, db)
	group := ids.New(ids.PrefixBrokerGroup)
	f.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $3)`, wsp, group, group)
	for _, l := range labels {
		f.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope)
			VALUES ($1, $2, $3, 'github', 1, $4, 'active', 'local', 'shared')`, wsp, string(conID(l)), l, group)
	}
}

func code(err error) problem.Code { return kelso.CodeOf(err) }

const (
	srcV1 = `
version: 1
connections: { github-org: { shortcut: approve-writes } }
rules:
  - { id: reads, match: { op: { kind: read } }, outcome: allow }
`
	// v2 only narrows v1: reads by bots are denied.
	srcV2 = srcV1 + `  - { id: bots, match: { principal: { kind: [app] } }, outcome: deny }
`
	// v3 widens v2: trusted writes.
	srcV3 = `
version: 1
connections: { github-org: { shortcut: trusted-writes } }
rules:
  - { id: reads, match: { op: { kind: read } }, outcome: allow }
  - { id: bots, match: { principal: { kind: [app] } }, outcome: deny }
`
)

func TestStoreLifecycle(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s := e.s

	if _, err := s.Active(ctx, e.ta); code(err) != problem.NotFound {
		t.Fatalf("no active yet: %v", err)
	}
	v1, err := s.Create(ctx, e.ta, owner, srcV1)
	if err != nil {
		t.Fatal(err)
	}
	if v1.Version != 1 || v1.Active || !v1.Widening || v1.Source != string(byID([]byte(srcV1))) || v1.Author != owner {
		t.Fatalf("v1: %+v", v1)
	}
	if again, _ := s.Create(ctx, e.ta, owner, srcV1+"\n# same policy\n"); again.Version != 1 {
		t.Fatalf("an identical document is the same version: %+v", again)
	}
	// The first activation widens (from nothing): step-up needed.
	if _, err := s.Activate(ctx, e.ta, 1, owner, "", false); code(err) != problem.StepUpRequired {
		t.Fatalf("activate without step-up: %v", err)
	}
	a1, err := s.Activate(ctx, e.ta, 1, owner, "", true)
	if err != nil || !a1.Active || a1.ETag == "" {
		t.Fatalf("activate v1: %+v %v", a1, err)
	}
	// A narrowing version activates without step-up, and If-Match guards the pointer.
	v2, err := s.Create(ctx, e.ta, owner, srcV2)
	if err != nil || v2.Widening || len(v2.WideningReasons) != 0 {
		t.Fatalf("v2: %+v %v", v2, err)
	}
	if _, err := s.Activate(ctx, e.ta, 2, owner, `"stale"`, false); code(err) != problem.Conflict {
		t.Fatalf("stale If-Match: %v", err)
	}
	if _, err := s.Activate(ctx, e.ta, 2, owner, a1.ETag, false); err != nil {
		t.Fatalf("activate v2: %v", err)
	}
	// A widening version, and a rollback to a wider version, need step-up.
	v3, err := s.Create(ctx, e.ta, owner, srcV3)
	if err != nil || !v3.Widening {
		t.Fatalf("v3: %+v %v", v3, err)
	}
	if _, err := s.Activate(ctx, e.ta, 3, owner, "", false); code(err) != problem.StepUpRequired {
		t.Fatalf("widening without step-up: %v", err)
	}
	if v1now, _ := s.Get(ctx, e.ta, 1); !v1now.Widening || len(v1now.WideningReasons) == 0 {
		t.Fatal("v1 relative to v2 is widening (it lacks the bots deny)")
	}
	// The active version doesn't widen itself.
	if v2now, _ := s.Get(ctx, e.ta, 2); !v2now.Active || v2now.Widening || len(v2now.WideningReasons) != 0 {
		t.Fatalf("the active version: %+v", v2now)
	}
	if _, err := s.Activate(ctx, e.ta, 1, owner, "", false); code(err) != problem.StepUpRequired {
		t.Fatalf("rollback to a wider version without step-up: %v", err)
	}
	if _, err := s.Activate(ctx, e.ta, 99, owner, "", true); code(err) != problem.NotFound {
		t.Fatalf("unknown version: %v", err)
	}
	act, err := s.Active(ctx, e.ta)
	if err != nil || act.Version != 2 || !act.Active {
		t.Fatalf("active: %+v %v", act, err)
	}
	// Re-activating the active version is a no-op.
	if _, err := s.Activate(ctx, e.ta, 2, owner, act.ETag, false); err != nil {
		t.Fatal(err)
	}

	// Listing, newest first, with a cursor.
	page, err := s.List(ctx, e.ta, 2, "")
	if err != nil || len(page.Items) != 2 || page.Items[0].Version != 3 || page.Next == "" {
		t.Fatalf("page 1: %+v %v", page, err)
	}
	page2, err := s.List(ctx, e.ta, 2, page.Next)
	if err != nil || len(page2.Items) != 1 || page2.Items[0].Version != 1 || page2.Next != "" {
		t.Fatalf("page 2: %+v %v", page2, err)
	}
	if _, err := s.List(ctx, e.ta, 2, "garbage"); code(err) != problem.CursorInvalid {
		t.Fatalf("bad cursor: %v", err)
	}

	// Audit: three creations, one per version, and two activations.
	var events []string
	for _, en := range e.audit.Entries() {
		if en.Kind != core.AuditConfig || en.Workspace != e.ta {
			t.Fatalf("entry %+v", en)
		}
		events = append(events, en.Event)
	}
	want := "policy.created policy.activated policy.created policy.activated policy.created"
	if strings.Join(events, " ") != want {
		t.Fatalf("audit events: %v", events)
	}

	// Workspace isolation: workspace B sees none of it.
	if p, err := s.List(ctx, e.tb, 10, ""); err != nil || len(p.Items) != 0 {
		t.Fatalf("workspace B list: %+v %v", p, err)
	}
	if _, err := s.Get(ctx, e.tb, 1); code(err) != problem.NotFound {
		t.Fatalf("workspace B get: %v", err)
	}
}

func TestStoreEngineAndCache(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s := e.s
	eng := NewEngine(s)
	if got := eng.Decide(ctx, e.desc(), core.DecisionContext{}); got.Outcome != core.OutcomeDeny {
		t.Fatalf("no policy: %+v", got)
	}
	if _, err := s.Create(ctx, e.ta, owner, srcV1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(ctx, e.ta, 1, owner, "", true); err != nil {
		t.Fatal(err)
	}
	bot := func(d *core.Descriptor) { d.Principal.Kind = "app" }
	if got := eng.Decide(ctx, e.desc(bot), core.DecisionContext{}); got.Outcome != core.OutcomeAllow {
		t.Fatalf("v1: %+v", got)
	}
	v1hash := eng.Decide(ctx, e.desc(), core.DecisionContext{}).PolicyVersion
	if _, err := s.Create(ctx, e.ta, owner, srcV2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(ctx, e.ta, 2, owner, "", false); err != nil {
		t.Fatal(err)
	}
	// Activation on this instance invalidates at once.
	if got := eng.Decide(ctx, e.desc(bot), core.DecisionContext{}); got.Outcome != core.OutcomeDeny {
		t.Fatalf("v2: %+v", got)
	}
	// Another instance caches until MaxAge or Invalidate.
	s2 := NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock})
	eng2 := NewEngine(s2)
	if got := eng2.Decide(ctx, e.desc(bot), core.DecisionContext{}); got.Outcome != core.OutcomeDeny {
		t.Fatalf("second instance: %+v", got)
	}
	if _, err := s.Activate(ctx, e.ta, 1, owner, "", true); err != nil {
		t.Fatal(err)
	}
	if got := eng2.Decide(ctx, e.desc(bot), core.DecisionContext{}); got.Outcome != core.OutcomeDeny {
		t.Fatal("second instance re-read before MaxAge")
	}
	e.clock.Advance(6 * time.Second)
	if got := eng2.Decide(ctx, e.desc(bot), core.DecisionContext{}); got.Outcome != core.OutcomeAllow {
		t.Fatalf("second instance after MaxAge: %+v", got)
	}
	// Pinned version by hash.
	if got := eng2.Decide(ctx, e.desc(bot), core.DecisionContext{PolicyVersion: v1hash}); got.Outcome != core.OutcomeAllow {
		t.Fatalf("pinned: %+v", got)
	}
}

func TestStoreCreateErrors(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	c := canary.GitHubPAT("policy-store")
	_, err := e.s.Create(ctx, e.ta, owner, "version: 1\nrules: [{id: a, outcome: "+c+", match: {}}]")
	if code(err) != problem.InvalidInput {
		t.Fatalf("invalid document: %v", err)
	}
	var ke *kelso.Error
	if !errors.As(err, &ke) || !strings.Contains(ke.Detail, "rules[0].outcome") {
		t.Fatalf("detail names the path: %v", err)
	}
	canary.AssertAbsent(t, "create error", []byte(ke.Detail))
	if p, _ := e.s.List(ctx, e.ta, 10, ""); len(p.Items) != 0 {
		t.Fatal("an invalid document was stored")
	}
}

// A database that doesn't answer is no fault of the document: neither a save nor a check may say so.
func TestStoreDatabaseFailureIsNotAnInvalidDocument(t *testing.T) {
	s := NewStore(StoreConfig{WithWorkspace: func(context.Context, core.WorkspaceID, func(*store.Queries) error) error {
		return errors.New("no connection")
	}})
	if _, err := s.Create(context.Background(), wspA, owner, srcV1); code(err) != problem.Internal {
		t.Errorf("create: %v", err)
	}
	if c, err := s.Check(context.Background(), wspA, srcV1, ""); code(err) != problem.Internal {
		t.Errorf("check: %+v %v", c, err)
	}
}

func TestStoreEnsureConnection(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s := e.s
	// On an empty workspace: a first document with the connection.
	v, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("github-org"), Label: "github-org"}, "", nil, owner)
	if err != nil || !v.Active || v.Version != 1 {
		t.Fatalf("first: %+v %v", v, err)
	}
	// Idempotent.
	if again, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("github-org"), Label: "github-org"}, ShortcutTrustedWrites, nil, owner); err != nil || again.Version != 1 {
		t.Fatalf("again: %+v %v", again, err)
	}
	// A label in the form of a connection id is refused: matchers name connections by label or id.
	const idLabel = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("x"), Label: idLabel}, "", nil, owner); code(err) != problem.InvalidInput {
		t.Fatalf("id-like label: %v", err)
	}
	// Keeps everything else of the active document.
	if _, err := s.Create(ctx, e.ta, owner, srcV2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(ctx, e.ta, 2, owner, "", true); err != nil {
		t.Fatal(err)
	}
	v3, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("slack"), Label: "slack"}, ShortcutReadOnly, nil, owner)
	if err != nil || v3.Version != 3 || !v3.Active {
		t.Fatalf("slack: %+v %v", v3, err)
	}
	doc, err := documentNamed(v3.Document)
	if err != nil {
		t.Fatal(err)
	}
	svc := doc.Permissions.Services
	if len(doc.Rules) != 2 || MatchShortcut(svc[string(conID("slack"))].CategoryPermissions, nil, core.PermissionReach{}) != ShortcutReadOnly ||
		MatchShortcut(svc[string(conID("github-org"))].CategoryPermissions, nil, core.PermissionReach{}) != ShortcutApproveWrites {
		t.Fatalf("document: %+v", doc)
	}
	if _, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("bad label!"), Label: "bad label!"}, "", nil, owner); code(err) != problem.InvalidInput {
		t.Fatalf("bad label: %v", err)
	}
	if _, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("x"), Label: "x"}, "yolo", nil, owner); code(err) != problem.InvalidInput {
		t.Fatalf("bad shortcut: %v", err)
	}
}

// Every write that makes a version active tells the change it is a step of, and only when it was made over the version that
// change builds on: otherwise somebody else's version would pass for the change's own.
func TestStoreWritesMoveTheExpectedVersion(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s := e.s
	create := func(shortcut string) int {
		t.Helper()
		v, err := s.Create(ctx, e.ta, owner, "version: 1\nconnections:\n  work: { shortcut: "+shortcut+" }\n")
		if err != nil {
			t.Fatal(err)
		}
		return v.Version
	}
	first, second := create("approve-writes"), create("read-only")
	expected := &core.PolicyExpected{}
	ectx := core.WithPolicyExpected(ctx, expected)
	v, err := s.Activate(ectx, e.ta, first, owner, "", true)
	if err != nil || *expected != (core.PolicyExpected{ETag: v.ETag, Version: first}) {
		t.Fatalf("first activation: %v, expected %+v", err, expected)
	}
	if v, err = s.Create(ectx, e.ta, owner, "version: 1\nconnections:\n  other: { shortcut: read-only }\n"); err != nil || expected.Version != first {
		t.Fatalf("a version that is only stored: %v, expected %+v", err, expected)
	}
	con := func(label string) core.ConnectionRef { return core.ConnectionRef{ID: conID(label), Label: label} }
	seedConnections(t, e.db, string(e.ta), "mail", "chat")
	if v, err = s.EnsureConnection(ectx, e.ta, con("mail"), "", nil, owner); err != nil || *expected != (core.PolicyExpected{ETag: v.ETag, Version: v.Version}) || v.Version == first {
		t.Fatalf("a new connection: %+v %v, expected %+v", v, err, expected)
	}
	own := *expected
	if _, err := s.Activate(ctx, e.ta, second, owner, "", true); err != nil { // somebody else
		t.Fatal(err)
	}
	if v, err = s.EnsureConnection(ectx, e.ta, con("chat"), "", nil, owner); err != nil || v.Version == own.Version || *expected != own {
		t.Fatalf("a new connection over another version: %+v %v, expected %+v", v, err, expected)
	}
	none := core.WithPolicyExpected(ctx, &core.PolicyExpected{})
	if _, err := s.Activate(none, e.ta, first, owner, "", true); code(err) != problem.Conflict {
		t.Fatalf("an activation expecting no version, over one: %v", err)
	}
	if now, err := s.Active(ctx, e.ta); err != nil || now.Version != v.Version {
		t.Fatalf("after the refusal: %+v %v", now, err)
	}
}

// A condition that may read connection.label is found however it spells the label, so that none is left unconverted;
// reading other fields of the connection isn't one.
func TestWhenMayReadLabel(t *testing.T) {
	for src, want := range map[string]bool{
		`connection.label == "work"`:                    true,
		`connection.label.startsWith("prod-")`:          true,
		`connection.label.matches("^work-gi")`:          true,
		`connection.label == "work-" + "github"`:        true,
		`connection.label == "work\x2dgithub"`:          true,
		`has(connection.label)`:                         true,
		`[connection].exists(c, c.label == "x")`:        true,
		`connection["label"] == "x"`:                    true,
		`connection.id == "con_x" && op.kind == "read"`: false,
		`connection.connector == "github"`:              false,
		`op.risk > 2`:                                   false,
	} {
		got, err := whenMayReadLabel(src)
		if err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", src, got, err, want)
		}
	}
}

type replayFake []Replayed

func (r replayFake) Recent(_ context.Context, _ core.WorkspaceID, _ time.Time, limit int) ([]Replayed, error) {
	return r[:min(len(r), limit)], nil
}

func TestStorePolicyTest(t *testing.T) {
	items := replayFake{
		{Seq: 1, Descriptor: desc(), Outcome: core.OutcomeAllow},
		{Seq: 2, Descriptor: desc(write), Outcome: core.OutcomeAsk},
		{Seq: 3, Descriptor: desc(op("github.repo.delete", "write", 4, "destructive"))}, // compared with the active policy
	}
	e := newStoreEnv(t, items)
	ctx := context.Background()
	if _, err := e.s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("github-org"), Label: "github-org"}, ShortcutApproveWrites, nil, owner); err != nil {
		t.Fatal(err)
	}
	res, err := e.s.Test(ctx, e.ta, core.PolicyTestRequest{
		Source: "version: 1\nconnections: { github-org: { shortcut: read-only } }\n",
		Fixtures: `
- name: reads stay allowed
  descriptor: { connection: { label: github-org, scope: shared }, tier: op, op: { id: github.issue.get, kind: read, risk: 1 } }
  expect: allow
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	testkit.GoldenJSON(t, "policy-test", jsonNamed(t, res))
	if res.Replayed != 3 || len(res.Changed) != 2 || res.Changed[0].Seq != 2 || res.Changed[1].Seq != 3 ||
		res.Changed[1].Before != core.OutcomeAsk || res.Changed[1].After != core.OutcomeDeny || !res.Fixtures[0].Passed {
		t.Fatalf("%+v", res)
	}
	// Check runs the same fixtures without the replay: it reads no recorded decision.
	draft := "version: 1\nconnections: { github-org: { shortcut: read-only } }\n"
	fx := `
- name: reads stay allowed
  descriptor: { connection: { label: github-org, scope: shared }, tier: op, op: { id: github.issue.get, kind: read, risk: 1 } }
  expect: allow
- name: writes are allowed
  descriptor: { connection: { label: github-org, scope: shared }, tier: op, op: { id: github.issue.create, kind: write, risk: 2 } }
  expect: allow
`
	chk, err := e.s.Check(ctx, e.ta, draft, fx)
	if err != nil || !chk.Valid || len(chk.Fixtures) != 2 || !chk.Fixtures[0].Passed || chk.Fixtures[1].Passed {
		t.Fatalf("check with fixtures: %+v %v", chk, err)
	}
	if _, err := e.s.Check(ctx, e.ta, draft, "- [not a fixture"); code(err) != problem.InvalidInput {
		t.Fatalf("check with bad fixtures: %v", err)
	}
	if _, err := e.s.Test(ctx, e.ta, core.PolicyTestRequest{Source: "version: 3"}); code(err) != problem.InvalidInput {
		t.Fatalf("bad draft: %v", err)
	}
	if _, err := e.s.Test(ctx, e.ta, core.PolicyTestRequest{Source: "version: 1", Since: 365 * 24 * time.Hour}); code(err) != problem.InvalidInput {
		t.Fatalf("since too long: %v", err)
	}
}

// The compiled-version cache is keyed by workspace and hash: a warm cache never serves another workspace's version.
func TestStorePolicyByHashAcrossWorkspaces(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	v, err := e.s.Create(ctx, e.ta, owner, srcV1)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := e.s.PolicyByHash(ctx, e.ta, v.Hash); err != nil || p == nil {
		t.Fatalf("own workspace: %v", err)
	}
	if p, err := e.s.PolicyByHash(ctx, e.tb, v.Hash); code(err) != problem.NotFound || p != nil {
		t.Fatalf("workspace B got workspace A's version from the cache: %v %v", p != nil, err)
	}
	eng := NewEngine(e.s)
	if got := eng.Decide(ctx, e.desc(func(d *core.Descriptor) { d.Workspace = e.tb }), core.DecisionContext{PolicyVersion: v.Hash}); got.Outcome != core.OutcomeDeny || got.Rules[0] != policyErrorRuleID {
		t.Fatalf("pinned to another workspace's hash: %+v", got)
	}
}

// A load that raced with Invalidate is used for its own call but not cached.
func TestStoreInvalidateDuringLoad(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	if _, err := e.s.Create(ctx, e.ta, owner, srcV1); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Activate(ctx, e.ta, 1, owner, "", true); err != nil {
		t.Fatal(err)
	}
	var s *Store
	s = NewStore(StoreConfig{Clock: e.clock, WithWorkspace: func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		s.Invalidate(wsp) // a NOTIFY arrives while the load is in flight
		return e.tx(ctx, wsp, fn)
	}})
	if _, err := s.ActivePolicy(ctx, e.ta); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	_, cached := s.active[e.ta]
	s.mu.Unlock()
	if cached {
		t.Fatal("a load that raced with Invalidate was cached")
	}
}

// jsonb rewrites number formatting; comparison values survive the round trip through the database.
func TestStoreNumbersRoundTrip(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	src := `
version: 1
connections: { github-org: { shortcut: read-only } }
rules:
  - { id: big, match: { args: { amount_micros: { lte: 9007199254740993 } } }, outcome: deny }
  - { id: frac, match: { args: { ratio: { gt: 0.1, lt: 1e3 } } }, outcome: deny }
`
	v, err := e.s.Create(ctx, e.ta, owner, src)
	if err != nil {
		t.Fatal(err)
	}
	fresh := NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock})
	p, err := fresh.PolicyByHash(ctx, e.ta, v.Hash)
	if err != nil {
		t.Fatalf("stored version does not reload with the same hash: %v", err)
	}
	if got := decide(p, desc(args("amount_micros", int64(9007199254740993)))); got.Outcome != core.OutcomeDeny {
		t.Fatalf("big integer bound: %+v", got)
	}
	if got := decide(p, desc(args("amount_micros", int64(9007199254740994)), args("ratio", 5000.0))); got.Outcome != core.OutcomeAllow {
		t.Fatalf("above both bounds: %+v", got)
	}
	if got := decide(p, desc(args("ratio", 0.5), args("amount_micros", int64(9007199254740994)))); got.Outcome != core.OutcomeDeny {
		t.Fatalf("fraction bound: %+v", got)
	}
}

func TestCloneDocumentRefusesBrokenDocument(t *testing.T) {
	d := &Document{Version: 1, Rules: []Rule{{ID: "a", Outcome: "bogus"}}}
	if _, err := cloneDocument(d); err == nil {
		t.Fatal("a document that doesn't round-trip was cloned")
	}
	c, err := cloneDocument(nil)
	if err != nil || c.Connections == nil || c.Defaults.Unmatched != core.OutcomeDeny {
		t.Fatalf("%+v %v", c, err)
	}
}

// A stored document that doesn't match its hash is refused (corruption), and nothing is cached for it.
func TestCompiledRefusesHashMismatch(t *testing.T) {
	doc, p, err := parseNamed([]byte("version: 1\nrules: [{id: a, match: {}, outcome: allow}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := doc.Canonical()
	h := p.Hash()
	s := NewStore(StoreConfig{})
	row := store.PolicyVersion{WorkspaceID: string(wspA), Hash: h[:], Document: b}
	if got, err := s.compiled(row); err != nil || got.Hash() != h {
		t.Fatalf("intact row: %v", err)
	}
	tampered := strings.Replace(string(b), `"allow"`, `"deny"`, 1)
	other := NewStore(StoreConfig{})
	if _, err := other.compiled(store.PolicyVersion{WorkspaceID: string(wspA), Hash: h[:], Document: []byte(tampered)}); code(err) != problem.Internal {
		t.Fatalf("tampered row: %v", err)
	}
	if len(other.versions) != 0 {
		t.Fatal("a refused version was cached")
	}
	if _, err := other.compiled(store.PolicyVersion{WorkspaceID: string(wspA), Hash: h[:5], Document: b}); err == nil {
		t.Fatal("short hash accepted")
	}
}

// Rule targets are canonicalised on save and on load: a mixed-case rule stored by one instance matches the GitHub
// connector's lower-case targets on another.
func TestStoreCanonicalisesTargets(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s := NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock, Targets: connectorTargets})
	src := `
version: 1
connections: { github-org: { shortcut: approve-writes } }
rules:
  - { id: no-api, match: { op: { id: ["github.*"] }, targets: { repo: ["Acme/API"] } }, outcome: deny }
`
	v, err := s.Create(ctx, e.ta, owner, src)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v.Source, "Acme/API") {
		t.Fatal("the stored source lost the author's spelling")
	}
	if _, err := s.Create(ctx, e.ta, owner, `{version: 1, rules: [{id: r, match: {targets: {repo: ["no-slash"]}}, outcome: deny}]}`); code(err) != problem.InvalidInput {
		t.Fatalf("unmatchable target saved: %v", err)
	}
	if _, err := s.Activate(ctx, e.ta, v.Version, owner, "", true); err != nil {
		t.Fatal(err)
	}
	fresh := NewEngine(NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock, Targets: connectorTargets}))
	d := githubCall(t, github.IssueGet, `{"owner":"acme","name":"api","number":1}`)
	d.Workspace = e.ta
	if got := fresh.Decide(ctx, d, core.DecisionContext{}); got.Outcome != core.OutcomeDeny || got.Rules[0] != "no-api" {
		t.Fatalf("loaded policy: %+v", got)
	}
}

// A version saved before a canonicaliser changed (here: saved without one) loads on a gateway that would refuse it
// at save: the finding is logged, the policy still decides, and a new save is refused.
func TestStoreLoadsAVersionASaveWouldRefuse(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	src := "version: 1\nrules:\n  - {id: r, match: {op: {id: [\"github.*\"]}}, when: \"matchesTarget('repo', ['Acme/API'])\", outcome: deny}\n"
	v, err := e.s.Create(ctx, e.ta, owner, src)
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	upgraded := NewStore(StoreConfig{WithWorkspace: e.tx, Clock: e.clock, Targets: connectorTargets, Log: slog.New(slog.NewTextHandler(&logged, nil))})
	if _, err := upgraded.PolicyByHash(ctx, e.ta, v.Hash); err != nil {
		t.Fatalf("the stored version does not load: %v", err)
	}
	if !strings.Contains(logged.String(), "rules[0].when") {
		t.Fatalf("nothing logged: %q", logged.String())
	}
	if _, err := upgraded.Create(ctx, e.ta, owner, src); err == nil {
		t.Fatal("saved again")
	}
	// The active version keeps deciding and shows its warnings where admins look (kelso policy show).
	if _, err := e.s.Activate(ctx, e.ta, v.Version, owner, "", true); err != nil {
		t.Fatal(err)
	}
	act, err := upgraded.Active(ctx, e.ta)
	if err != nil || !act.Active || len(act.Warnings) != 1 || !strings.HasPrefix(act.Warnings[0], "rules[0].when") {
		t.Fatalf("the active version: %+v %v", act, err)
	}
	// Rolling back to it is an author's choice, and passes the save-time checks.
	v2, err := upgraded.Create(ctx, e.ta, owner, "version: 1\nrules: []\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := upgraded.Activate(ctx, e.ta, v2.Version, owner, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := upgraded.Activate(ctx, e.ta, v.Version, owner, "", true); code(err) != problem.InvalidInput {
		t.Fatalf("rolling back to it: %v", err)
	}
	if got, err := upgraded.Get(ctx, e.ta, v.Version); err != nil || got.Active || len(got.Warnings) != 1 {
		t.Fatalf("the rolled-back-to version: %+v %v", got, err)
	}
}

// While a new version commits, this process serves no cached policy: a call that reads the policy during the change gets
// the one before it, and that one isn't kept for the calls after it.
func TestNoPolicyIsCachedDuringAChange(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s := e.s
	s.MaxAge = time.Hour
	src := "version: 1\nconnections: { work: { shortcut: read-only } }\nrules: [ { id: writes, match: { op: { kind: write } }, outcome: allow } ]\n"
	if _, err := s.Create(ctx, e.ta, owner, src); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(ctx, e.ta, 1, owner, "", true); err != nil {
		t.Fatal(err)
	}
	before, err := s.ActivePolicy(ctx, e.ta)
	if err != nil {
		t.Fatal(err)
	}
	next, _, err := parseNamed([]byte(strings.Replace(src, "outcome: allow", "outcome: deny", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.insertWith(ctx, e.ta, owner, true, "policy.created", insertOpts{within: func(*store.Queries, core.PolicyVersion) error {
		// Inside the change: the active policy is read from the database (still version 1, uncommitted) and not
		// cached, so it can't be served after the commit. The reader is another request, so another goroutine.
		var p *Policy
		var err error
		done := make(chan struct{})
		go func() { defer close(done); p, err = s.ActivePolicy(ctx, e.ta) }()
		<-done
		if err != nil || p.Hash() != before.Hash() {
			t.Errorf("inside the change: %v", err)
		}
		s.mu.Lock()
		_, cached := s.active[e.ta]
		s.mu.Unlock()
		if cached {
			t.Error("a policy read during the change was cached")
		}
		return nil
	}}, func(*Document) (*Document, *Policy, string, bool, error) { return s.regenerated(e.ta, next) }); err != nil {
		t.Fatal(err)
	}
	after, err := s.ActivePolicy(ctx, e.ta)
	if err != nil || after.Hash() == before.Hash() {
		t.Fatalf("after the change the cache served the old policy: %v", err)
	}
}

// An install whose active version was stored before the permissions section existed must be redeployed: the version is
// refused, never read without one.
func TestStoreOldVersionRefused(t *testing.T) {
	for _, v := range oldVersions(t) {
		t.Run(v.Name, func(t *testing.T) {
			e := newStoreEnv(t, nil)
			ctx := context.Background()
			h := v.hash(t)
			err := e.tx(ctx, e.ta, func(q *store.Queries) error {
				row, err := q.PolicyInsertVersion(ctx, store.PolicyInsertVersionParams{WorkspaceID: string(e.ta),
					ID: ids.New(ids.PrefixPolicyVersion), Version: 1, Hash: h[:], Document: json.RawMessage(v.Document),
					Source: "# stored before the permissions section", AuthorID: string(owner), CreatedAt: e.clock.Now(), Format: formatOld})
				if err != nil {
					return err
				}
				return q.PolicySetActive(ctx, string(e.ta), row.ID, string(owner), e.clock.Now())
			})
			if err != nil {
				t.Fatal(err)
			}
			// The version doesn't load (30 No migration): the active policy is unavailable, which denies every call,
			// until the install is redeployed.
			_, err = e.s.ActivePolicy(ctx, e.ta)
			if !errors.Is(err, errPredatesPermissions) || !strings.Contains(err.Error(), "redeploy") {
				t.Fatalf("an old version: %v", err)
			}
		})
	}
}

// TestStoreEnsureConnectionDefaultLocks: a connector's default locks are written into the document as ordinary
// masking locks naming the new connection, so the filter applies them and the owner sees them; removing one is a
// widening; a connection already in the document gets nothing.
func TestStoreEnsureConnectionDefaultLocks(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s := e.s
	lock := core.DefaultLock{Scope: map[string]string{"mailbox": "*"}, NeverPass: []string{"otp", "auth_link", "auth_mail"}}
	v, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("work-mail"), Label: "work-mail"}, "", []core.DefaultLock{lock}, owner)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := documentNamed(v.Document)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Masking == nil || len(doc.Masking.Locks) != 1 || doc.Masking.Locks[0].Connection != string(conID("work-mail")) ||
		doc.Masking.Locks[0].Scope["mailbox"] != "*" || len(doc.Masking.Locks[0].NeverPass) != 3 {
		t.Fatalf("masking %+v", doc.Masking)
	}
	if !strings.Contains(v.Source, "never_pass") {
		t.Fatalf("the lock isn't in the source the owner sees:\n%s", v.Source)
	}
	_, p, err := parseNamed([]byte(v.Document))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := p.FilterConnection(core.ConnectionRef{ID: conID("work-mail"), Label: "work-mail", Connector: "google"})
	want := screen.Lock{Connection: string(conID("work-mail")), Scope: map[string]string{"mailbox": "*"}, NeverPass: []string{"auth_link", "auth_mail", "otp"}}
	if !ok || len(c.Locks) != 1 || !sameLock(c.Locks[0], want) {
		t.Fatalf("filter connection %v %+v", ok, c)
	}
	// Removing it is a loosening.
	next, err := cloneDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	next.Masking.Locks = nil
	if len(wideningReasons(doc, next, nil)) == 0 {
		t.Fatal("removing the default lock isn't a widening")
	}
	// Already there: nothing more is written, even with defaults.
	if again, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("work-mail"), Label: "work-mail"}, "", []core.DefaultLock{lock}, owner); err != nil || again.Version != v.Version {
		t.Fatalf("again: %+v %v", again, err)
	}
}

// TestStoreEnsureConnectionDefaultLocksEntryAhead: a document that names the connection before it is added (policy
// written ahead) still gets the connector's default locks for it, once; its entry keeps its own settings.
func TestStoreEnsureConnectionDefaultLocksEntryAhead(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	s := e.s
	src := `
version: 1
connections: { work-mail: { shortcut: read-only } }
rules:
  - { id: reads, match: { op: { kind: read } }, outcome: allow }
`
	v1, err := s.Create(ctx, e.ta, owner, src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Activate(ctx, e.ta, v1.Version, owner, "", true); err != nil {
		t.Fatal(err)
	}
	lock := core.DefaultLock{Scope: map[string]string{"mailbox": "*"}, NeverPass: []string{"otp", "auth_link", "auth_mail"}}
	v, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("work-mail"), Label: "work-mail"}, ShortcutTrustedWrites, []core.DefaultLock{lock}, owner)
	if err != nil || v.Version == v1.Version {
		t.Fatalf("ensure: %+v %v", v, err)
	}
	doc, err := documentNamed(v.Document)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Masking == nil || len(doc.Masking.Locks) != 1 || doc.Masking.Locks[0].Connection != string(conID("work-mail")) {
		t.Fatalf("masking %+v", doc.Masking)
	}
	if svc := doc.Permissions.Services[string(conID("work-mail"))]; MatchShortcut(svc.CategoryPermissions, nil, core.PermissionReach{}) != ShortcutReadOnly {
		t.Fatalf("the entry's settings changed: %+v", svc)
	}
	if again, err := s.EnsureConnection(ctx, e.ta, core.ConnectionRef{ID: conID("work-mail"), Label: "work-mail"}, "", []core.DefaultLock{lock}, owner); err != nil || again.Version != v.Version {
		t.Fatalf("again: %+v %v", again, err)
	}
}

// A rename moves nothing in the policy: the connection keeps its rules under the new name, and another connection that
// gets the old name gets none of them. The version stays the same.
func TestStoreRenameKeepsRights(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	src := "version: 1\nconnections: { work: { shortcut: full-access, rules: [ { id: own, match: { op: { kind: write } }, outcome: allow } ] } }\n" +
		"rules: [ { id: named, match: { connection: work, op: { kind: read } }, outcome: deny } ]\n"
	if _, err := e.s.Create(ctx, e.ta, owner, src); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Activate(ctx, e.ta, 1, owner, "", true); err != nil {
		t.Fatal(err)
	}
	work := func(label string, id core.ConnectionID) func(*core.Descriptor) {
		return func(d *core.Descriptor) { d.Connection.ID, d.Connection.Label = id, label }
	}
	p, err := e.s.ActivePolicy(ctx, e.ta)
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range []func(*core.Descriptor){write, op("github.issue.get", "read", 1)} {
		before := decide(p, desc(call, work("work", conID("work"))))
		renamed := decide(p, desc(call, work("renamed", conID("work"))))
		if before.Outcome != renamed.Outcome || !slices.Equal(before.Rules, renamed.Rules) {
			t.Errorf("before the rename %+v, after it %+v", before, renamed)
		}
		if want := map[string]core.Outcome{"write": core.OutcomeAllow, "read": core.OutcomeDeny}[desc(call).Op.Kind]; before.Outcome != want {
			t.Errorf("before the rename %+v, want %s", before, want)
		}
		other := decide(p, desc(call, work("work", conID("slack"))))
		if other.Outcome != core.OutcomeDeny || slices.Contains(other.Rules, "named") || slices.Contains(other.Rules, "connections.work.own") {
			t.Errorf("another connection with the old name: %+v", other)
		}
	}
	// The same file applied again changes nothing, also when it names the connection by its id.
	for _, again := range []string{src, string(byID([]byte(src)))} {
		if v, err := e.s.Create(ctx, e.ta, owner, again); err != nil || v.Version != 1 || !v.Active {
			t.Errorf("the same source again: version %d, active %t, %v", v.Version, v.Active, err)
		}
	}
	// A name nobody has is refused, and says what comes first.
	if _, err := e.s.Create(ctx, e.ta, owner, "version: 1\nconnections: { nobody: {} }\n"); code(err) != problem.InvalidInput ||
		!strings.Contains(err.Error(), "Connections come first") {
		t.Errorf("an unknown name: %v", err)
	}
}
