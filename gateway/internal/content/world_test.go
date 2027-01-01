package content_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/content"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/taint"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

const (
	origin = "https://kelso.example.org"
	rpID   = "kelso.example.org"
)

// world is one bootstrapped workspace on real Postgres with the release path as serve.go wires it: the content
// service over the real key manager, the real approval service (the owner approves with a passkey), the real
// policy engine (whose floor asks for every release), the real taint tracker, and a pipeline that runs approved
// internal ops. The audit log and the log are captured, so tests can look for canaries in them.
type world struct {
	t         *testing.T
	ctx       context.Context
	db        *testkit.DB
	st        *store.Store
	clock     *testkit.Clock
	keys      *keys.Manager
	audit     *fakes.AuditLog
	logs      *syncBuffer
	tracker   *taint.Tracker
	apr       *approvals.Service
	svc       *content.Service
	cfg       content.Config // the service's configuration, for variants (service)
	p         *pipeline.Pipeline
	results   *pipeline.Results
	rules     []screen.DataRule // the connection's data rules (FilterConfig)
	issuer    string            // the gateway's own, as the filter knows it
	sensitive string            // the connection's setting for sensitive text
	wsp       core.WorkspaceID
	con       catalog.Connection
	tokens    *fakes.TokenService
	manifest  manifest.Manifest // of the connection's connector
	gone      bool              // the connector is no part of this kelso any more

	ownerKey *webauthntest.Key
	owner    core.Principal // the owner in the web UI: the approver
	agent    core.Principal // an agent of the owner, in its own work session: the requester
	dev      core.FamilyID
	previews *previews         // the approvals' preview source: the content service
	made     []core.WithheldID // every id withhold stored
}

// syncBuffer is a log sink safe for concurrent writers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// previews is the approvals' preview source, set once the content service exists (as serve.go does).
type previews struct{ src approvals.PreviewSource }

func (p *previews) ViewPreview(ctx context.Context, viewer core.Principal, a core.Approval) (kit.Preview, bool) {
	return p.src.ViewPreview(ctx, viewer, a)
}

type conns struct{ c *catalog.Connection }

func (c conns) Get(_ context.Context, _ core.WorkspaceID, ref string) (catalog.Connection, error) {
	if ref == string(c.c.Ref.ID) || ref == c.c.Ref.Label {
		return *c.c, nil
	}
	return catalog.Connection{}, kelso.New("not_found", "connection")
}

func newWorld(t *testing.T) *world {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	clock := testkit.NewClock(time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC))
	km := keys.New(st, fakes.NewKeyWrapper(), keys.WithClock(clock.Now))
	idn, err := store.OpenIdentity(ctx, db.IdentityDSN, db.IdentitySchema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	res, err := authn.InitInstance(ctx, st, idn, rpID, origin, store.BootstrapParams{WorkspaceName: "Test", Slug: store.DefaultSlug,
		OwnerHandle: "owner", OwnerName: "The Owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, ctx: ctx, db: db, st: st, clock: clock, keys: km, wsp: res.WorkspaceID, audit: &fakes.AuditLog{},
		logs: &syncBuffer{}, ownerKey: webauthntest.New(origin, rpID, webauthntest.ES256)}
	log := slog.New(slog.NewTextHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	tokens := &fakes.TokenService{}
	w.tokens = tokens
	an, err := authn.New(authn.Config{Workspace: w.wsp, Store: st, Identity: idn, Audit: w.audit, Keys: km,
		Clock: clock, AllowUnboundSessions: true})
	if err != nil {
		t.Fatal(err)
	}
	w.enrol(an, res.OwnerID, w.ownerKey)
	group := ids.New(ids.PrefixBrokerGroup)
	w.con = catalog.Connection{Ref: core.ConnectionRef{ID: core.ConnectionID(ids.New(ids.PrefixConnection)),
		Label: "github", Connector: "github", Scope: "shared", Broker: core.BrokerRef{Group: core.BrokerGroupID(group)}},
		Major: 1, Status: catalog.StatusActive}
	w.exec(fmt.Sprintf(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ('%[1]s', '%[2]s', 'default');
	  INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
	  VALUES ('%[1]s', '%[3]s', 'github', 'github', 1, '%[2]s', 'active', 'tunnel')`, w.wsp, group, w.con.Ref.ID))

	own := core.PrincipalID(res.OwnerID)
	w.owner = core.Principal{Workspace: w.wsp, ID: own, Kind: "user", Level: core.LevelStandard, Roles: []string{"owner"},
		Chain: core.Chain{IDs: []core.PrincipalID{own}}, WebSession: ids.New(ids.PrefixWebSession),
		Scopes: []string{core.ScopeApprovalsDecide}}
	w.dev = core.FamilyID(ids.New(ids.PrefixFamily))
	w.agent = w.agentIn(w.session("", own))

	doc, err := policy.ParseDocument([]byte(`{version: 1, connections: {` + string(w.con.Ref.ID) + `: {shortcut: trusted-writes}}}`))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Compile(doc)
	if err != nil {
		t.Fatal(err)
	}
	src := policy.NewStaticSource()
	src.Set(w.wsp, pol)
	engine := policy.NewEngine(src)
	if w.tracker, err = taint.New(taint.Config{Tx: st.WithWorkspace, Audit: w.audit, Clock: clock}); err != nil {
		t.Fatal(err)
	}
	// The real tunnel hub, with no broker connected: an internal op's statement names no broker.
	gid := make([]byte, 32)
	hub, err := tunnelhub.New(tunnelhub.Config{Tx: st.WithWorkspace, Locators: idn, Data: km, Grant: km, GID: gid, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	w.previews = &previews{}
	if w.apr, err = approvals.New(approvals.Config{Lease: idn.NewLease(), Store: st, Keys: km, Passkeys: an, Policy: engine, Tokens: tokens,
		Brokers: hub, Audit: w.audit, Clock: clock, Previews: w.previews, InternalOps: []string{content.OpName},
		Recording: func(core.WorkspaceID, core.ApprovalID) bool { return false },
		Connection: func(context.Context, core.Principal, string) (core.ConnectionRef, error) {
			return core.ConnectionRef{}, nil
		},
		Access: &fakes.AccessWatcher{}, Taint: w.tracker.Current, Taints: w.tracker, Poll: 20 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	w.cfg = content.Config{Tx: st.WithWorkspace, Keys: km, Audit: w.audit, Approvals: w.apr, Raise: w.tracker,
		Policy: engine, Connections: conns{&w.con}, Manifest: w.manifestOf, Taints: w.tracker, Filter: filter.New(), Clock: clock, Log: log,
		Filters: fakes.FilterConfig(func(core.WorkspaceID, core.ConnectionRef) (screen.Connection, error) {
			if len(w.rules) == 0 {
				return screen.Connection{}, core.ErrNoFilterRules
			}
			return screen.Connection{ID: string(w.con.Ref.ID), Label: "github", Connector: "github", Mode: "enforce",
				Rules: w.rules, Sensitive: w.sensitive, Issuer: w.issuer}, nil
		})}
	w.svc = w.service(nil)
	w.previews.src = w.svc
	w.results = pipeline.NewResults(clock, 0, 0)
	if w.p, err = pipeline.New(pipeline.Config{Consents: consents.New(st.WithWorkspace), Catalog: &fakes.Catalog{}, Runtime: &fakes.OpRuntime{}, Policy: engine,
		Approvals: w.apr, Filter: filter.New(), Audit: w.audit, Tx: st.WithWorkspace, Clock: clock, Results: w.results,
		Withheld: w.svc, InternalOps: w.svc.Ops()}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) manifestOf(connector string, major int) (*manifest.Manifest, bool) {
	return &w.manifest, connector == "github" && major == 1 && !w.gone
}

// service returns a content service over the world, with alter's changes to its configuration.
func (w *world) service(alter func(*content.Config)) *content.Service {
	w.t.Helper()
	cfg := w.cfg
	if alter != nil {
		alter(&cfg)
	}
	s, err := content.New(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// exec runs setup or tampering SQL as the schema owner (row-level security doesn't apply). The statements are
// built from ids this test generated.
func (w *world) exec(sql string) {
	w.t.Helper()
	if err := testkit.Seed(w.ctx, w.db.Admin, fstest.MapFS{"seed.sql": {Data: []byte("-- +goose Up\n" + sql + ";\n")}}); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) enrol(an *authn.Service, user core.UserID, key *webauthntest.Key) {
	w.t.Helper()
	code, _, err := an.NewEnrolCode(w.ctx, user)
	if err != nil {
		w.t.Fatal(err)
	}
	ci := core.ClientInfo{RemoteAddr: "192.0.2.7"}
	opts, err := an.EnrolOptions(w.ctx, core.EnrolRequest{Code: code}, ci)
	if err != nil {
		w.t.Fatal(err)
	}
	resp, err := key.Register(opts.PublicKey)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := an.EnrolComplete(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "key", Credential: resp}, ci); err != nil {
		w.t.Fatal(err)
	}
}

// tx runs fn in a transaction of the world's workspace.
func (w *world) tx(fn func(q *store.Queries) error) {
	w.t.Helper()
	if err := w.st.WithWorkspace(w.ctx, w.wsp, fn); err != nil {
		w.t.Fatal(err)
	}
}

// session creates a work session of root (a child of parent when set) and returns its id.
func (w *world) session(parent core.SessionID, root core.PrincipalID) core.SessionID {
	w.t.Helper()
	id := ids.New(ids.PrefixSession)
	fam := string(w.dev)
	var par *string
	if parent != "" {
		v := string(parent)
		par = &v
	}
	w.tx(func(q *store.Queries) error {
		_, err := q.InsertWorkSession(w.ctx, store.InsertWorkSessionParams{WorkspaceID: string(w.wsp), ID: id,
			RootPrincipalID: string(root), CreatorFamilyID: &fam, ParentSessionID: par, Taint: "none",
			ConfMax: "public", CreatedAt: w.clock.Now(), ExpiresAt: w.clock.Now().Add(7 * 24 * time.Hour)})
		return err
	})
	return core.SessionID(id)
}

// agentIn is a new agent of the owner (under a device) whose token carries session.
func (w *world) agentIn(session core.SessionID) core.Principal {
	own := w.owner.ID
	dev := core.PrincipalID(ids.New(ids.PrefixDevice))
	agt := core.PrincipalID(ids.New(ids.PrefixAgent))
	return core.Principal{Workspace: w.wsp, ID: agt, Kind: "agent", Level: core.LevelStandard, Roles: []string{"owner"},
		Scopes: []string{core.ScopeOpsRead, core.ScopeContentRelease}, Chain: core.Chain{IDs: []core.PrincipalID{own, dev, agt}},
		Family: core.FamilyID(ids.New(ids.PrefixFamily)), Session: session}
}

// withhold runs the real content filter over a GitHub-like output with a rule that withholds every body, stores
// what it withheld for a call of p, and returns the withheld id.
func (w *world) withhold(p core.Principal, body string) core.WithheldID {
	w.t.Helper()
	vals := w.filtered(body)
	w.tx(func(q *store.Queries) error {
		return w.svc.Put(w.ctx, q, w.wsp, core.WithheldOwner{Session: p.Session, Call: core.CallID(ids.New(ids.PrefixCall)),
			Connection: w.con.Ref.ID}, core.CameBy(w.con.Ref.ID, ""), vals)
	})
	w.made = append(w.made, core.WithheldID(vals[0].ID))
	return core.WithheldID(vals[0].ID)
}

// filtered runs the real filter with the withhold rule over one issue whose body is body.
func (w *world) filtered(body string) []screen.WithheldValue {
	w.t.Helper()
	rules := append([]screen.DataRule{{Name: "bodies", Match: screen.Match{Path: "body"}, Action: screen.ActionWithhold}}, w.rules...)
	out, _ := json.Marshal(map[string]any{"number": 7, "title": "Report", "body": body})
	f, _ := filter.New().FilterResponse(w.ctx, screen.Connection{ID: string(w.con.Ref.ID), Label: "github",
		Connector: "github", Mode: "enforce", Rules: rules},
		screen.Op{ID: "github.issue.get", Version: 1, PrincipalKind: "agent"}, screen.FieldMap{FreeText: []string{"body", "title"}}, out)
	if len(f.Withheld) != 1 || !strings.Contains(string(f.JSON), string(f.Withheld[0].ID)) {
		w.t.Fatalf("the filter withheld %d values: %s", len(f.Withheld), f.JSON)
	}
	return f.Withheld
}

// approve signs and submits the owner's approve for id.
func (w *world) approve(id core.ApprovalID) {
	w.t.Helper()
	sts, err := w.apr.Statement(w.ctx, w.owner, []core.ApprovalID{id})
	if err != nil {
		w.t.Fatal(err)
	}
	options, _ := json.Marshal(map[string]any{"challenge": base64.RawURLEncoding.EncodeToString(sts.Challenge[:]), "rpId": rpID})
	a, err := w.ownerKey.AssertRaw(options, webauthntest.Options{})
	if err != nil {
		w.t.Fatal(err)
	}
	ev, err := evidence.Evidence{ST: sts.Statement, Who: string(w.owner.Root()), Cred: a.CredentialID,
		WA: evidence.Assertion{AD: a.AuthenticatorData, CDJ: a.ClientDataJSON, Sig: a.Signature}}.Encode()
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.apr.Decide(w.ctx, w.owner, core.DecisionInput{IDs: []core.ApprovalID{id}, Verdict: approvals.VerdictApprove,
		ChallengeID: sts.ChallengeID, Evidence: ev, PreviewSeen: true, PreviewMS: 1500}); err != nil {
		w.t.Fatalf("approve: %v", err)
	}
}

func (w *world) deny(id core.ApprovalID) {
	w.t.Helper()
	if _, err := w.apr.Decide(w.ctx, w.owner, core.DecisionInput{IDs: []core.ApprovalID{id}, Verdict: approvals.VerdictDeny}); err != nil {
		w.t.Fatalf("deny: %v", err)
	}
}

// item is the withheld row of id in the world's workspace, if there is one.
func (w *world) item(id core.WithheldID) (store.WithheldItem, bool) {
	w.t.Helper()
	var rows []store.WithheldGetRow
	w.tx(func(q *store.Queries) error {
		var err error
		rows, err = q.WithheldGet(w.ctx, string(w.wsp), string(id))
		return err
	})
	if len(rows) != 1 {
		return store.WithheldItem{}, false
	}
	return rows[0].WithheldItem, true
}

// stored reports whether the withheld row exists.
func (w *world) stored(id core.WithheldID) bool {
	w.t.Helper()
	_, ok := w.item(id)
	return ok
}

// taintOf is a session's stored taint.
func (w *world) taintOf(s core.SessionID) core.Taint {
	w.t.Helper()
	t, err := w.tracker.Current(w.ctx, w.wsp, s)
	if err != nil {
		w.t.Fatal(err)
	}
	return t
}

// auditJSON is every audit entry so far, as JSON.
func (w *world) auditJSON() string {
	b, _ := json.Marshal(w.audit.Entries())
	return string(b)
}

// plain checks that a released value is a string wrapped in the untrusted delimiters whose key its note names, and
// returns the text inside.
func plain(t *testing.T, rel content.Released) string {
	t.Helper()
	var s string
	if err := json.Unmarshal(rel.Value, &s); err != nil {
		t.Fatalf("released value %s is not a string", rel.Value)
	}
	_, rest, ok := strings.Cut(rel.Note, taint.DelimOpen)
	key, _, ok2 := strings.Cut(rest, taint.DelimEnd)
	if !ok || !ok2 || len(key) != taint.KeyLen {
		t.Fatalf("note %q names no delimiter key", rel.Note)
	}
	open, end := taint.DelimOpen+key+taint.DelimEnd, taint.DelimClose+key+taint.DelimEnd
	if !strings.HasPrefix(s, open) || !strings.HasSuffix(s, end) {
		t.Fatalf("released value %q is not delimited with %s", s, key)
	}
	return strings.TrimSuffix(strings.TrimPrefix(s, open), end)
}
