package browsers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/authn"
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
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/screen/filter"
)

const (
	origin = "https://kelso.example.org"
	rpID   = "kelso.example.org"
)

// world is a workspace on real Postgres with one browser host, and with everything that decides about a session as the
// gateway has it: token families, membership, policy, approvals and taint.
type world struct {
	*testing.T
	ctx    context.Context
	db     *testkit.DB
	st     *store.Store
	clock  *clock.Fake
	audit  *fakes.AuditLog
	logs   *syncBuffer
	tokens *tokens.Service
	policy *policy.Store
	taint  *taint.Tracker
	authn  *authn.Service
	apr    *approvals.Service
	hub    *tunnelhub.Hub
	cfg    Config
	wsp    core.WorkspaceID
	owner  core.Principal // signed in to the web pages
	host   string
	svc    atomic.Pointer[Service]
}

// committed has an entry only once its transaction has committed, like the real log. A case that cuts the link just then
// would otherwise find what was rolled back.
type committed struct {
	*fakes.AuditLog
	t *testing.T
}

func (l committed) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	store.AfterCommit(store.Join(ctx, q), func(ctx context.Context) {
		if err := l.AuditLog.Append(ctx, nil, e); err != nil {
			l.t.Error(err)
		}
	})
	return nil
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

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newWorld(t *testing.T, c *clock.Fake) *world {
	t.Helper()
	ctx := context.Background()
	w := &world{T: t, ctx: ctx, db: testkit.NewDB(t, migrations.FS), clock: c, audit: &fakes.AuditLog{}, logs: &syncBuffer{}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var err error
	w.st, err = store.Open(ctx, w.db.AppDSN, store.Options{MaxConns: 6})
	must(err)
	t.Cleanup(w.st.Close)
	idn, err := store.OpenIdentity(ctx, w.db.IdentityDSN, w.db.IdentitySchema, store.Options{MaxConns: 2})
	must(err)
	t.Cleanup(idn.Close)
	km := keys.New(w.st, fakes.NewKeyWrapper(), keys.WithClock(c.Now))
	res, err := authn.InitInstance(ctx, w.st, idn, rpID, origin, store.BootstrapParams{WorkspaceName: "Test", Slug: store.DefaultSlug,
		OwnerHandle: "owner", OwnerName: "The Owner", Provision: km.Provision})
	must(err)
	w.wsp = res.WorkspaceID
	own := core.PrincipalID(res.OwnerID)
	w.owner = core.Principal{Workspace: w.wsp, ID: own, Kind: "user", Level: core.LevelStandard, Roles: []string{"owner"},
		Chain: core.Chain{IDs: []core.PrincipalID{own}}, WebSession: ids.New(ids.PrefixWebSession), Scopes: []string{core.ScopeApprovalsDecide}}
	w.authn, err = authn.New(authn.Config{Workspace: w.wsp, Store: w.st, Identity: idn, Audit: w.audit, Keys: km, Clock: c, AllowUnboundSessions: true})
	must(err)
	w.tokens, err = tokens.New(tokens.Config{Issuer: origin, DisableDPoPNonces: true}, tokens.Deps{Store: w.st, Keys: km, Clock: c, Audit: w.audit})
	must(err)
	w.taint, err = taint.New(taint.Config{Tx: w.st.WithWorkspace, Audit: w.audit, Clock: c})
	must(err)
	w.policy = policy.NewStore(policy.StoreConfig{WithWorkspace: w.st.WithWorkspace, Clock: c, Audit: w.audit})
	engine := policy.NewEngine(w.policy)
	w.hub, err = tunnelhub.New(tunnelhub.Config{Tx: w.st.WithWorkspace, Locators: idn, Data: km, Grant: km, GID: make([]byte, 32), Clock: c})
	must(err)
	w.apr, err = approvals.New(approvals.Config{Lease: idn.NewLease(), Store: w.st, Keys: km, Passkeys: w.authn, Policy: engine, Tokens: w.tokens, Brokers: w.hub,
		Audit: w.audit, Clock: c, InternalOps: []string{core.OpBrowserOpenName}, Approvers: approvals.NewResolver(w.st),
		Recording: func(core.WorkspaceID, core.ApprovalID) bool { return false },
		Connection: func(context.Context, core.Principal, string) (core.ConnectionRef, error) {
			return core.ConnectionRef{}, nil
		},
		Taint: w.taint.Current, Taints: w.taint, Poll: 20 * time.Millisecond})
	must(err)
	w.host = ids.New(ids.PrefixBrowserHost)
	w.exec("INSERT INTO browser_hosts (workspace_id, id, name) VALUES ('%s', '%s', 'den')", w.wsp, w.host)
	w.cfg = Config{Workspace: w.wsp, Origin: origin, Outbound: pipeline.SecretCheck{Issuer: origin}, Tx: w.st.WithWorkspace, Tokens: w.tokens, Members: team.NewMembership(w.st), Policy: engine,
		Policies: w.policy, Approvals: w.apr, Taints: w.taint, Audit: committed{w.audit, t}, Clock: c,
		Log:  slog.New(slog.NewTextHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Host: func(context.Context) (string, error) { return w.host, nil }}
	w.restart()
	return w
}

// restart puts a new service in place of the one there is, as a restart of the gateway does.
func (w *world) restart() {
	w.Helper()
	s, err := New(w.cfg)
	if err != nil {
		w.Fatal(err)
	}
	if old := w.svc.Swap(s); old != nil {
		old.line(w.host).cut()
	}
}

func (w *world) s() *Service { return w.svc.Load() }

// serve makes the service reachable for a host. After a restart the same address leads to the new one.
func (w *world) serve() (string, *http.Client) { return w.serveFrom(w.s) }

func (w *world) serveOne(s *Service) (string, *http.Client) {
	return w.serveFrom(func() *Service { return s })
}

func (w *world) serveFrom(from func() *Service) (string, *http.Client) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, h := from().Handler()
		h.ServeHTTP(rw, r)
	}))
	s.EnableHTTP2 = true
	Windows(s.Config)
	s.StartTLS()
	s.Client().Transport.(*http.Transport).HTTP2 = s.Config.HTTP2 // a host's windows are the same
	w.Cleanup(func() { s.CloseClientConnections(); s.Close() })
	return s.URL, s.Client()
}

// exec runs SQL as the schema's owner. The values are ids and words of the test.
func (w *world) exec(sql string, args ...any) {
	w.Helper()
	if err := w.try(fmt.Sprintf(sql, args...)); err != nil {
		w.Fatal(err)
	}
}

func (w *world) try(sql string) error {
	return testkit.Seed(w.ctx, w.db.Admin, fstest.MapFS{"seed.sql": {Data: []byte("-- +goose Up\n" + sql + ";\n")}})
}

func (w *world) tx(fn func(q *store.Queries) error) {
	w.Helper()
	if err := w.st.WithWorkspace(w.ctx, w.wsp, fn); err != nil {
		w.Fatal(err)
	}
}

// profile makes a shared profile.
func (w *world) profile(label string) string {
	w.Helper()
	con, err := w.s().CreateProfile(w.ctx, w.owner, Profile{Label: label, Host: w.host, Hosts: []string{"shop.example"}, MaxFileBytes: 1 << 20})
	if err != nil {
		w.Fatal(err)
	}
	return string(con)
}

// agent is a new agent of user with a device's family above its own, and with a work session.
func (w *world) agent(user core.PrincipalID, more ...string) core.Principal {
	w.Helper()
	dev, agt, devFam, fam, ws := ids.New(ids.PrefixDevice), ids.New(ids.PrefixAgent), ids.New(ids.PrefixFamily), ids.New(ids.PrefixFamily), ids.New(ids.PrefixSession)
	now := w.clock.Now().UTC().Format(time.RFC3339)
	const family = `INSERT INTO token_families (workspace_id, id, principal_id, parent_family_id, level, scopes, wsid, depth, root_principal_id)
	  VALUES ('%s', '%s', '%s', %s, 'standard', '{ops:read,ops:write}', %s, %d, '%s');`
	w.exec(`INSERT INTO devices (workspace_id, id, user_id) VALUES ('%[1]s', '%[2]s', '%[3]s');
	  INSERT INTO agents (workspace_id, id, parent_id, owner_user_id, name, jkt) VALUES ('%[1]s', '%[4]s', '%[2]s', '%[3]s', '%[4]s', 'k')`, w.wsp, dev, user, agt)
	w.exec(family, w.wsp, devFam, dev, "NULL", "NULL", 0, user)
	w.exec(`INSERT INTO work_sessions (workspace_id, id, root_principal_id, creator_family_id, created_at, last_active_at, expires_at)
	  VALUES ('%s', '%s', '%s', '%s', '%[5]s', '%[5]s', timestamptz '%[5]s' + interval '7 days')`, w.wsp, ws, user, devFam, now)
	w.exec(family, w.wsp, fam, agt, "'"+devFam+"'", "'"+ws+"'", 1, user)
	p, err := w.tokens.CheckLineage(w.ctx, w.wsp, core.FamilyID(fam), core.Descriptor{})
	if err != nil {
		w.Fatal(err)
	}
	return p
}

func (w *world) member(handle string) core.PrincipalID {
	w.Helper()
	id := ids.New(ids.PrefixUser)
	w.tx(func(q *store.Queries) error {
		if _, err := q.CreateUser(w.ctx, store.CreateUserParams{WorkspaceID: string(w.wsp), ID: id, Handle: handle}); err != nil {
			return err
		}
		r, err := q.GetRoleByName(w.ctx, string(w.wsp), store.RoleMember)
		if err != nil {
			return err
		}
		_, err = q.CreateRoleBinding(w.ctx, store.CreateRoleBindingParams{WorkspaceID: string(w.wsp), ID: ids.New(ids.PrefixRoleBinding),
			UserID: id, RoleID: r.ID, Scope: "workspace"})
		return err
	})
	return core.PrincipalID(id)
}

// rules makes a policy the active one.
func (w *world) rules(source string, args ...any) {
	w.Helper()
	v, err := w.policy.Create(w.ctx, w.wsp, w.owner.ID, fmt.Sprintf(source, args...))
	if err != nil {
		w.Fatal(err)
	}
	if _, err := w.policy.Activate(w.ctx, w.wsp, v.Version, w.owner.ID, "", true); err != nil {
		w.Fatal(err)
	}
}

// allowed lets everybody open the profile label without asking.
const allowed = `{version: 1, connections: {%[1]s: {}}, permissions: {shortcut: approve-writes, services: {%[1]s: {ops: {kelso.browser.open: {permission: allow, categories: [high_risk]}}}}}}`

func request(profile string) OpenRequest {
	return OpenRequest{Profile: profile, Purpose: "order paper", StartURL: "https://shop.example/basket", Length: time.Hour}
}

func (w *world) row(id string) store.BrowserSession {
	w.Helper()
	var rows []store.BrowserSession
	w.tx(func(q *store.Queries) (err error) {
		rows, err = q.BrowserSessionGet(w.ctx, string(w.wsp), id)
		return err
	})
	if len(rows) != 1 {
		w.Fatalf("%d sessions %s", len(rows), id)
	}
	return rows[0]
}

func (w *world) wanted(con string) store.BrowserProfile {
	w.Helper()
	var rows []store.BrowserProfile
	w.tx(func(q *store.Queries) (err error) {
		rows, err = q.BrowserProfileGet(w.ctx, string(w.wsp), con)
		return err
	})
	if len(rows) != 1 {
		w.Fatalf("%d profiles %s", len(rows), con)
	}
	return rows[0]
}

func (w *world) isOver(id, state, reason string) {
	w.Helper()
	if b := w.row(id); b.State != state || deref(b.EndReason) != reason {
		w.Errorf("%s is %s (%s), want %s (%s)", id, b.State, deref(b.EndReason), state, reason)
	}
}

func (w *world) refused(err error, want problem.Code) {
	w.Helper()
	if err == nil || kelso.CodeOf(err) != want {
		w.Errorf("got %v, want %s", err, want)
	}
}

// enrol gives the owner a passkey.
func (w *world) enrol() *webauthntest.Key {
	w.Helper()
	key := webauthntest.New(origin, rpID, webauthntest.ES256)
	code, _, err := w.authn.NewEnrolCode(w.ctx, core.UserID(w.owner.ID))
	if err != nil {
		w.Fatal(err)
	}
	ci := core.ClientInfo{RemoteAddr: "192.0.2.7"}
	opts, err := w.authn.EnrolOptions(w.ctx, core.EnrolRequest{Code: code}, ci)
	if err != nil {
		w.Fatal(err)
	}
	resp, err := key.Register(opts.PublicKey)
	if err != nil {
		w.Fatal(err)
	}
	if _, err := w.authn.EnrolComplete(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "key", Credential: resp}, ci); err != nil {
		w.Fatal(err)
	}
	return key
}

// approveOnly has the owner approve with the passkey, without running the request.
func (w *world) approveOnly(key *webauthntest.Key, id core.ApprovalID) {
	w.Helper()
	sts, err := w.apr.Statement(w.ctx, w.owner, []core.ApprovalID{id})
	if err != nil {
		w.Fatal(err)
	}
	options, _ := json.Marshal(map[string]any{"challenge": base64.RawURLEncoding.EncodeToString(sts.Challenge[:]), "rpId": rpID})
	a, err := key.AssertRaw(options, webauthntest.Options{})
	if err != nil {
		w.Fatal(err)
	}
	ev, err := evidence.Evidence{ST: sts.Statement, Who: string(w.owner.Root()), Cred: a.CredentialID,
		WA: evidence.Assertion{AD: a.AuthenticatorData, CDJ: a.ClientDataJSON, Sig: a.Signature}}.Encode()
	if err != nil {
		w.Fatal(err)
	}
	if _, err := w.apr.Decide(w.ctx, w.owner, core.DecisionInput{IDs: []core.ApprovalID{id}, Verdict: approvals.VerdictApprove,
		ChallengeID: sts.ChallengeID, Evidence: ev, PreviewSeen: true, PreviewMS: 1500}); err != nil {
		w.Fatal(err)
	}
}

// approve has the owner approve with the passkey, and runs what was approved.
func (w *world) approve(key *webauthntest.Key, id core.ApprovalID) error {
	w.Helper()
	w.approveOnly(key, id)
	pl, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: &fakes.Catalog{}, Runtime: &fakes.OpRuntime{}, Policy: w.cfg.Policy, Approvals: w.apr,
		Filter: filter.New(), Audit: w.audit, Tx: w.st.WithWorkspace, Clock: w.clock, InternalOps: w.s().Ops()})
	if err != nil {
		w.Fatal(err)
	}
	_, err = pl.ExecuteApproved(w.ctx, w.wsp, id)
	return err
}

// session stores one that p has asked for.
func session(w *world, p core.Principal, con string) store.BrowserSession {
	w.Helper()
	ws := string(p.Session)
	b := store.BrowserSession{WorkspaceID: string(w.wsp), ID: ids.New(ids.PrefixBrowserSession), ConnectionID: con, FamilyID: new(string(p.Family)),
		WorkSessionID: &ws, Purpose: "order paper", StartUrl: "https://shop.example/basket", LengthS: 3600, State: stateAsked}
	w.tx(func(q *store.Queries) error {
		return q.BrowserSessionInsert(w.ctx, store.BrowserSessionInsertParams{WorkspaceID: b.WorkspaceID, ID: b.ID, ConnectionID: con,
			FamilyID: b.FamilyID, WorkSessionID: &ws, Purpose: b.Purpose, StartUrl: b.StartUrl, LengthS: b.LengthS, Now: w.clock.Now()})
	})
	return b
}

// control gives control of the browser to a viewer, or back to the agent for "". Taking over comes with viewers; the
// states it leads to are here already.
func (s *Service) control(ctx context.Context, p core.Principal, id, viewer string) error {
	return s.of(ctx, p, id, func(p *profile, b *store.BrowserSession) error {
		if p.cur == nil || p.cur.ID != id || b.State != stateReady && b.State != stateActive && b.State != statePerson {
			return kelso.New(problem.Conflict, "nobody has control")
		}
		return p.want(viewer)
	})
}
