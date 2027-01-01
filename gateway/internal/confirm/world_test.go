package confirm_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/core"
	corefakes "viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/twoperson"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mcpwire"
)

// ADR-0027: the Confirmer in both methods against the fake provider of conformance/fakes, with the real relying party,
// passkey service and approval service on Postgres.

const (
	origin   = "https://kelso.example.org"
	rpID     = "kelso.example.org"
	clientID = "kelso-test"
	secret   = "s3cret-0f9e8d7c"
	broker   = core.BrokerID("brk_aaaaaaaaaaaaaaaaaaaaaaaaaa")
)

// world is one workspace: the owner (linked to "owner" at the fake, signed in through it) and bob (a member linked
// to "bob"), an agent of the owner whose calls are held, and the services under test.
type world struct {
	t      *testing.T
	ctx    context.Context
	db     *testkit.DB
	store  *store.Store
	keys   *keys.Manager
	clock  *testkit.Clock
	audit  *corefakes.AuditLog // every entry, as the services appended it
	log    *audit.Log          // the real audit log as well, with opts.realAudit
	op     *fakes.OIDC
	up     *upstream.Service
	authn  *authn.Service
	apr    *approvals.Service
	conf   *confirm.Service
	tp     *twoperson.Service
	wsp    core.WorkspaceID
	idp    core.IdentityProviderID
	con    core.ConnectionID
	binder string
	ran    []core.ApprovalID // what the Service handed its executor (WireExecutor)

	// leave, when set, runs inside a decision's or a spend's transaction, right before it returns: the caller goes
	// away just before the transaction commits or rolls back.
	leave func()

	ownerID, bobID core.UserID
	owner          core.Principal // the owner's web session (admitted by the provider)
	agent          core.Principal
}

type opts struct {
	amrAny    []string // default {"hwk"}; nil keeps the default, an empty slice configures none
	skew      int
	realAudit bool // also append to the real, signed audit log (w.log), for offline verification
	// team wires the two-person rule and this package's internal ops: the approvers resolver, the rule's ops and these,
	// held for a second owner or admin (w.tp).
	team bool
	// floor is the floor classifier of step-up requests (nil: every step-up is a floor action under floor_passkey).
	floor confirm.FloorClassifier
	// lifetime of the fake provider's ID tokens (default its own).
	lifetime time.Duration
	// perPerson keeps the workspace's default setting, per_person; otherwise the world starts in passkey, as the
	// tests written before per_person expect (stored directly: no change, no entry).
	perPerson bool
}

func newWorld(t *testing.T, o opts) *world {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	clock := testkit.NewClock(time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC))
	km := keys.New(st, corefakes.NewKeyWrapper(), keys.WithClock(clock.Now))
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
	w := &world{t: t, ctx: ctx, db: db, store: st, keys: km, clock: clock, audit: &corefakes.AuditLog{}, wsp: res.WorkspaceID,
		ownerID: res.OwnerID}
	var sink core.AuditLog = w.audit
	if o.realAudit {
		pins, err := audit.NewFilePins(t.TempDir(), km)
		if err != nil {
			t.Fatal(err)
		}
		w.log, err = audit.New(st, km, audit.Config{Host: rpID, Now: clock.Now, CheckpointEvery: 1000,
			CheckpointInterval: time.Minute, Pins: pins})
		if err != nil {
			t.Fatal(err)
		}
		sink = teeAudit{Log: w.log, rec: w.audit}
	}
	op := fakes.StartOIDC(t, fakes.OIDCOptions{Lifetime: o.lifetime})
	op.SetClock(clock.Now)
	w.op = op
	// The relying party asks the method of the Confirmer, which is built from the relying party.
	ref := &confRef{}
	dir, err := authn.NewDirectory(st, idn, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	w.tp, err = twoperson.New(twoperson.Config{Store: st, Audit: sink, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	w.up, err = upstream.New(upstream.Config{Workspace: w.wsp, Store: st, Keys: km, Audit: sink, PublicOrigin: origin,
		Confirmer: ref, Passkeys: dir, RootCAs: op.CA.Pool, Clock: clock, Log: slog.New(slog.DiscardHandler), Rule: w.tp})
	if err != nil {
		t.Fatal(err)
	}
	w.conf, err = confirm.New(confirm.Config{Workspace: w.wsp, Store: st, Upstream: w.up, Audit: sink, Clock: clock,
		Directory: dir, Rule: w.tp, Floor: o.floor})
	if err != nil {
		t.Fatal(err)
	}
	ref.Confirmer = w.conf
	amr := []string{"hwk"}
	if o.amrAny != nil {
		amr = o.amrAny
	}
	in := upstream.ProviderInput{Issuer: op.Issuer, ClientID: clientID, ClientAuth: upstream.ClientSecretBasic,
		ClientSecret: &secret2, AllowPrivateNetwork: ptr(true)}
	if len(amr) > 0 {
		in.AMRAny = &amr
	}
	if o.skew > 0 {
		in.SkewSeconds = &o.skew
	}
	p, err := w.up.Create(ctx, in, upstream.ChangeOptions{By: w.ownerID, Host: true})
	if err != nil {
		t.Fatal(err)
	}
	w.idp = p.ID
	op.Register(fakes.OIDCClient{ID: clientID, Secret: secret, RedirectURIs: []string{w.up.RedirectURI()}})
	w.authn, err = authn.New(authn.Config{Workspace: w.wsp, Store: st, Identity: idn, Audit: sink,
		Keys: km, Clock: clock, AllowUnboundSessions: true, Upstream: w.up, Confirmer: leavingConfirmer{w.conf, w},
		RegistrationGate: w.conf})
	if err != nil {
		t.Fatal(err)
	}
	acfg := approvals.Config{QuestionVisible: func(context.Context, core.Principal, core.Approval, mcpwire.Pending) error { return nil }, Lease: idn.NewLease(), Store: st, Keys: km, Passkeys: w.authn, Policy: &corefakes.PolicyEngine{},
		Tokens: &corefakes.TokenService{}, Brokers: &corefakes.BrokerRouter{Broker: broker}, Audit: sink, Clock: clock,
		Recording: func(core.WorkspaceID, core.ApprovalID) bool { return false },
		Connection: func(context.Context, core.Principal, string) (core.ConnectionRef, error) {
			return core.ConnectionRef{}, nil
		},
		Directory: w.authn.Directory(), Sessions: w.authn, Confirmer: w.conf, Verifier: w.conf, Poll: 20 * time.Millisecond}
	if o.team {
		acfg.Approvers = approvals.NewResolver(st)
		acfg.InternalOps = append(append(twoperson.OpNames(), confirm.OpNames()...), upstream.OpNames()...)
		acfg.RuleOps = append(append(twoperson.RuleOps(), confirm.RuleOps()...), upstream.OpNames()...)
		acfg.MemberRuleOps = confirm.RuleOps()
	}
	w.apr, err = approvals.New(acfg)
	if err != nil {
		t.Fatal(err)
	}
	w.conf.Wire(leavingApprovals{w.apr, w}, w.authn)
	w.conf.WireExecutor(func(_ context.Context, ids []core.ApprovalID) { w.ran = append(w.ran, ids...) })
	w.tp.Use(w.apr, nil)

	if !o.perPerson {
		w.exec(fmt.Sprintf(`UPDATE workspaces SET settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{confirmations}',
		  '{"method":"passkey"}'::jsonb) WHERE workspace_id = '%s'`, w.wsp))
	}
	fx := team.New(t, db)
	w.bobID = core.UserID(fx.Member(string(w.wsp), fx.Account("Bob"), "bob", "approver"))
	si := w.enrolLink(w.ownerID, "owner")
	w.owner = w.sessionPrincipal(w.ownerID, si.Principal.WebSession)
	w.enrolLink(w.bobID, "bob")

	group := ids.New(ids.PrefixBrokerGroup)
	w.con = core.ConnectionID(ids.New(ids.PrefixConnection))
	w.exec(fmt.Sprintf(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ('%[1]s', '%[2]s', 'default');
	  INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
	  VALUES ('%[1]s', '%[3]s', 'github', 'github', 1, '%[2]s', 'active', 'tunnel')`, w.wsp, group, w.con))
	own := core.PrincipalID(w.ownerID)
	dev := core.PrincipalID(ids.New(ids.PrefixDevice))
	agt := core.PrincipalID(ids.New(ids.PrefixAgent))
	w.agent = core.Principal{Workspace: w.wsp, ID: agt, Kind: "agent", Level: core.LevelStandard, Roles: []string{"owner"},
		Scopes: []string{core.ScopeOpsWrite}, Chain: core.Chain{IDs: []core.PrincipalID{own, dev, agt}},
		Family: core.FamilyID(ids.New(ids.PrefixFamily)), Session: core.SessionID(ids.New(ids.PrefixSession))}
	return w
}

var secret2 = secret

// teeAudit appends to the real audit log and records the entry for the test's checks.
type teeAudit struct {
	*audit.Log
	rec *corefakes.AuditLog
}

func (t teeAudit) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	if err := t.Log.Append(ctx, q, e); err != nil {
		return err
	}
	return t.rec.Append(ctx, q, e)
}

func ptr[T any](v T) *T { return &v }

// leavingApprovals and leavingConfirmer run w.leave at the end of a decision and of a spend.
type leavingApprovals struct {
	*approvals.Service
	w *world
}

func (l leavingApprovals) DecideUpstream(ctx context.Context, q *store.Queries, p core.Principal, d approvals.UpstreamDecision) ([]core.ApprovalID, error) {
	if l.w.leave != nil {
		defer l.w.leave()
	}
	return l.Service.DecideUpstream(ctx, q, p, d)
}

type leavingConfirmer struct {
	*confirm.Service
	w *world
}

func (l leavingConfirmer) Spend(ctx context.Context, q *store.Queries, p core.Principal, id core.ConfirmChallengeID, purpose core.ConfirmPurpose,
	bound []byte) ([]core.ConfirmEvidence, error) {
	if l.w.leave != nil {
		defer l.w.leave()
	}
	return l.Service.Spend(ctx, q, p, id, purpose, bound)
}

// confRef is the Confirmer the relying party asks for the method, set once the Confirmer exists.
type confRef struct{ core.Confirmer }

// exec runs setup SQL as the schema owner, through the test harness.
func (w *world) exec(sql string) {
	w.t.Helper()
	if err := testkit.Seed(w.ctx, w.db.Admin, fstest.MapFS{"seed.sql": {Data: []byte("-- +goose Up\n" + sql + ";\n")}}); err != nil {
		w.t.Fatal(err)
	}
}

// setMethod sets the workspace's confirmation settings as the host command would.
func (w *world) setMethod(m core.ConfirmMethod, allowPasswordOnly bool) {
	w.t.Helper()
	if err := w.conf.SetSettings(w.ctx, confirm.Settings{Method: m, AllowPasswordOnly: allowPasswordOnly}, ""); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) sessionPrincipal(user core.UserID, session string) core.Principal {
	w.t.Helper()
	p, err := w.authn.SessionPrincipal(w.ctx, user, session)
	if err != nil {
		w.t.Fatalf("session principal: %v", err)
	}
	return p
}

// authorize plays the browser at the provider and returns the callback query.
func (w *world) authorize(red core.UpstreamRedirect) map[string]string {
	w.t.Helper()
	if red.SetBinder != "" {
		w.binder = red.SetBinder
	}
	resp, err := w.op.Client().Get(red.URL)
	if err != nil {
		w.t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		w.t.Fatalf("authorize answered %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		w.t.Fatal(err)
	}
	q := map[string]string{}
	for k, v := range loc.Query() {
		q[k] = v[0]
	}
	return q
}

// begin starts a round trip for b with login signed in at the fake, and returns the callback query.
func (w *world) begin(b upstream.BeginRequest, login fakes.OIDCLogin) map[string]string {
	w.t.Helper()
	b.Workspace, b.Binder = w.wsp, w.binder
	if b.ReturnTo == "" {
		b.ReturnTo = "/"
	}
	red, err := w.up.BeginFor(w.ctx, b)
	if err != nil {
		w.t.Fatalf("begin: %v", err)
	}
	if login.Subject != "" {
		w.op.SignIn(login)
	}
	return w.authorize(red)
}

// enrolLink links sub to user with an enrol code; it signs them in through the provider.
func (w *world) enrolLink(user core.UserID, sub string) *core.SignedIn {
	w.t.Helper()
	return w.enrolLinkWith(user, strong(sub))
}

// enrolLinkWith is enrolLink with the sign-in at the provider it makes.
func (w *world) enrolLinkWith(user core.UserID, login fakes.OIDCLogin) *core.SignedIn {
	w.t.Helper()
	c, _, err := w.authn.NewEnrolCode(w.ctx, user)
	if err != nil {
		w.t.Fatal(err)
	}
	cl := core.ClientInfo{RemoteAddr: "192.0.2.7"}
	got, codeID, err := w.authn.UpstreamEnrolCode(w.ctx, c, cl)
	if err != nil || got != user {
		w.t.Fatalf("enrol code: %v %v", got, err)
	}
	q := w.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamLink}, User: user, EnrolCode: codeID},
		login)
	res, err := w.up.CompleteRequest(w.ctx, q, w.binder)
	if err != nil {
		w.t.Fatalf("link callback: %v", err)
	}
	si, err := w.authn.CompleteUpstream(w.ctx, res, cl)
	if err != nil || si == nil {
		w.t.Fatalf("link: %v", err)
	}
	return si
}

// callback is the upstream callback as the HTTP layer runs it: the relying party, then the Confirmer.
func (w *world) callback(q map[string]string) error {
	return w.callbackWith(q, w.binder)
}

func (w *world) callbackWith(q map[string]string, binder string) error {
	res, err := w.up.CompleteRequest(w.ctx, q, binder)
	if err != nil {
		if res.Purpose == core.UpstreamConfirm {
			return w.conf.Refused(w.ctx, res, err)
		}
		return err
	}
	_, err = w.conf.Complete(w.ctx, res, core.ClientInfo{})
	return err
}

// confirmAs begins the confirmation of challenge as p and signs login in at the fake: the callback's query.
func (w *world) confirmAs(p core.Principal, challenge string, login fakes.OIDCLogin) map[string]string {
	w.t.Helper()
	return w.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamConfirm,
		Challenge: core.ConfirmChallengeID(challenge)}, User: core.UserID(p.Root()), Session: p.WebSession}, login)
}

// strong is a fresh, strong sign-in of sub at the fake.
func strong(sub string) fakes.OIDCLogin { return fakes.OIDCLogin{Subject: sub, AMR: []string{"hwk"}} }

// hold holds a comment by the agent and returns the approval.
func (w *world) hold(body string) core.Approval {
	return w.holdWith(body)
}

func (w *world) holdWith(body string, alter ...func(*core.HoldRequest)) core.Approval {
	w.t.Helper()
	input, _ := json.Marshal(map[string]any{"owner": "acme", "repo": "api", "number": 412, "body": body})
	op := "github.issue.comment.create"
	dh, err := grant.DescriptorHash(string(w.wsp), string(w.con), op+"@1", input)
	if err != nil {
		w.t.Fatal(err)
	}
	rh := sha256.Sum256(append([]byte("POST /repos/acme/api/issues/412/comments "), input...))
	req := kit.Request{Method: "POST", PathTemplate: "/repos/{owner}/{repo}/issues/{number}/comments",
		PathParams: map[string]string{"owner": "acme", "repo": "api", "number": "412"},
		Body:       []byte(`{"body":"` + body + `"}`), ContentType: "application/json"}
	b, err := approvals.BuildBinding([]string{"owner", "repo", "number"}, []kit.Request{req})
	if err != nil {
		w.t.Fatal(err)
	}
	d := core.Descriptor{Workspace: w.wsp, Tier: core.TierOp, Action: core.ActionCall, Principal: w.agent, Now: w.clock.Now(),
		Connection: core.ConnectionRef{ID: w.con, Label: "github", Connector: "github", Scope: "shared"},
		Op:         &core.OpRef{ID: op, Version: 1, Kind: "write", Risk: 3, Effects: []string{"outward"}, Wire: "single"},
		Args:       map[string]any{"owner": "acme", "repo": "api", "number": 412, "body": body},
		Targets:    map[string][]string{"repo": {"acme/api"}},
		Session:    core.SessionRef{ID: w.agent.Session, Taint: core.TaintNone}}
	h := core.HoldRequest{Origin: core.CameBy(d.Connection.ID, d.Principal.Consumer()), Call: core.CallID(ids.New(ids.PrefixCall)), Descriptor: d, DH: [32]byte(dh),
		RH: rh[:], Bind: b.Bind, BH: b.BH, N: 1,
		Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes"}, Taint: core.TaintNone},
		Summary:  "Comment on acme/api#412", Preview: kit.Preview{After: body}, Input: input}
	for _, f := range alter {
		f(&h)
	}
	a, err := w.apr.Hold(w.ctx, h)
	if err != nil {
		w.t.Fatalf("hold: %v", err)
	}
	return a
}

// status reads an approval's status.
func (w *world) status(id core.ApprovalID) core.ApprovalStatus {
	w.t.Helper()
	a, err := w.apr.Get(w.ctx, w.wsp, id)
	if err != nil {
		w.t.Fatal(err)
	}
	return a.Status
}

// failures returns the reasons of confirm.failed entries so far.
func (w *world) failures() []string {
	var out []string
	for _, e := range w.audit.Entries() {
		if e.Event == audit.EventConfirmFailed {
			out = append(out, fmt.Sprint(e.Fields["reason"]))
		}
	}
	return out
}

// wantFailure checks err's problem code and that the last confirm.failed entry has reason.
func (w *world) wantFailure(err error, code kelso.Code, reason string) {
	w.t.Helper()
	if kelso.CodeOf(err) != code {
		w.t.Fatalf("want %s, got %v", code, err)
	}
	f := w.failures()
	if len(f) == 0 || f[len(f)-1] != reason {
		w.t.Fatalf("want confirm.failed %q, got %v", reason, f)
	}
}

func code(t *testing.T, err error, c kelso.Code) {
	t.Helper()
	if kelso.CodeOf(err) != c {
		t.Fatalf("want %s, got %v", c, err)
	}
}

// beginConfirm is the begin request of a confirmation by the owner's session.
func beginConfirm(w *world, challenge string) upstream.BeginRequest {
	return upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamConfirm,
		Challenge: core.ConfirmChallengeID(challenge)}, User: w.ownerID, Session: w.owner.WebSession}
}

// statement builds the statement of list for the owner.
func (w *world) statement(list ...core.ApprovalID) core.StatementToSign {
	w.t.Helper()
	sts, err := w.apr.Statement(w.ctx, w.owner, list)
	if err != nil {
		w.t.Fatalf("statement: %v", err)
	}
	return sts
}

// stepUpRequest is a step-up request: adopting connection con (any id; a request names what it changes).
func (w *world) stepUpRequest(con string) (core.StepUpRequest, [32]byte) {
	w.t.Helper()
	req := core.StepUpRequest{Workspace: string(w.wsp), Method: "POST", Route: "/v1/admin/connections/{connection}/adopt",
		Params: map[string]string{"connection": "con_" + con}}
	h, err := authn.StepUpRequestHash(req)
	if err != nil {
		w.t.Fatal(err)
	}
	return req, h
}

// stepUpChallenge creates p's confirmation of a step-up request (POST /v1/confirm, purpose step_up).
func (w *world) stepUpChallenge(p core.Principal, con string) core.ConfirmChallenge {
	w.t.Helper()
	req, h := w.stepUpRequest(con)
	ch, err := w.conf.CreateStepUp(w.ctx, p, req, h)
	if err != nil {
		w.t.Fatalf("step-up challenge: %v", err)
	}
	return ch
}

// confirmStatus polls a challenge as p.
func (w *world) confirmStatus(p core.Principal, id string) string {
	w.t.Helper()
	_, st, _, err := w.conf.Status(w.ctx, p, id)
	if err != nil {
		w.t.Fatalf("status: %v", err)
	}
	return st
}

// confirmTTL is how long an upstream challenge lives.
const confirmTTL = confirm.ChallengeTTL

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// newStepUpRow stores a confirmed step-up challenge of the owner's session in method for hash (a challenge left
// from before a method switch).
func (w *world) newStepUpRow(m core.ConfirmMethod, hash [32]byte) string {
	w.t.Helper()
	id := ids.New(ids.PrefixConfirmChallenge)
	w.exec(fmt.Sprintf(`INSERT INTO confirm_challenges (workspace_id, id, purpose, method, user_id, principal_id,
	  session_id, bound_hash, created_at, expires_at, confirmed_at)
	  VALUES ('%s', '%s', 'step_up', '%s', '%s', '%s', '%s', '\x%x', '%s', '%s', '%s')`, w.wsp, id, m, w.ownerID,
		w.ownerID, w.owner.WebSession, hash[:], w.clock.Now().Format(time.RFC3339Nano),
		w.clock.Now().Add(time.Minute).Format(time.RFC3339Nano), w.clock.Now().Format(time.RFC3339Nano)))
	return id
}

// enrolPasskey registers key as a passkey of user through an enrol code.
func (w *world) enrolPasskey(user core.UserID, key *webauthntest.Key) {
	w.t.Helper()
	c, _, err := w.authn.NewEnrolCode(w.ctx, user)
	if err != nil {
		w.t.Fatal(err)
	}
	cl := core.ClientInfo{RemoteAddr: "192.0.2.7"}
	o, err := w.authn.EnrolOptions(w.ctx, core.EnrolRequest{Code: c}, cl)
	if err != nil {
		w.t.Fatal(err)
	}
	resp, err := key.Register(o.PublicKey)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.authn.EnrolComplete(w.ctx, core.WebAuthnResponse{ChallengeID: o.ChallengeID, Name: "key", Credential: resp}, cl); err != nil {
		w.t.Fatal(err)
	}
}

// update changes the provider as the host does.
func (w *world) update(in upstream.ProviderInput) (upstream.Provider, error) {
	in.Issuer, in.ClientID, in.ClientAuth = w.op.Issuer, clientID, upstream.ClientSecretBasic
	return w.up.Update(w.ctx, w.idp, in, upstream.ChangeOptions{By: w.ownerID, Host: true})
}

// signIn signs sub in through the provider: a new web session.
func (w *world) signIn(sub string) *core.SignedIn {
	w.t.Helper()
	return w.signInWith(strong(sub))
}

// signInWith signs login in through the provider.
func (w *world) signInWith(login fakes.OIDCLogin) *core.SignedIn {
	w.t.Helper()
	q := w.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamSignIn}}, login)
	res, err := w.up.CompleteRequest(w.ctx, q, w.binder)
	if err != nil {
		w.t.Fatal(err)
	}
	si, err := w.authn.CompleteUpstream(w.ctx, res, core.ClientInfo{RemoteAddr: "192.0.2.7"})
	if err != nil || si == nil {
		w.t.Fatalf("sign-in: %v", err)
	}
	return si
}
