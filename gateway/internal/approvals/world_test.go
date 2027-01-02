package approvals_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/grant"
)

const (
	origin = "https://kelso.example.org"
	rpID   = "kelso.example.org"
	broker = core.BrokerID("brk_aaaaaaaaaaaaaaaaaaaaaaaaaa")
)

// world is one bootstrapped workspace on real Postgres: the owner and a second user (alice, role approver) with
// passkeys registered through the real passkey service, a device and an agent of the owner, one GitHub connection, and
// the approval service under test with fake policy, tokens, brokers and audit log. Each test builds its own (a schema
// of its own, its own clock, keys and fakes), so the package's tests run in parallel.
type world struct {
	t     *testing.T
	ctx   context.Context
	db    *testkit.DB
	store *store.Store
	clock *testkit.Clock
	keys  *keys.Manager
	kw    *fakes.KeyWrapper // keys' wrapper
	authn *authn.Service
	// sessions holds the web sessions a family-less request came from (identity-side rows).
	sessions *fakes.WebSessions
	idn      *store.Identity
	audit    *fakes.AuditLog
	tokens   *fakes.TokenService
	policy   *fakes.PolicyEngine
	broker   *fakes.BrokerRouter
	svc      *approvals.Service
	wsp      core.WorkspaceID
	con      core.ConnectionID

	ownerID, aliceID core.UserID
	ownerKey         *webauthntest.Key
	aliceKey         *webauthntest.Key

	owner core.Principal // the owner in the web UI
	alice core.Principal // another user, role approver
	dev   core.Principal // the owner's laptop CLI (device), may decide
	agent core.Principal // an agent under the device: the requester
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
	kw := fakes.NewKeyWrapper()
	km := keys.New(st, kw, keys.WithClock(clock.Now))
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
	w := &world{
		t: t, ctx: ctx, db: db, store: st, clock: clock, keys: km, kw: kw, wsp: res.WorkspaceID, ownerID: res.OwnerID,
		audit: &fakes.AuditLog{}, tokens: &fakes.TokenService{}, policy: &fakes.PolicyEngine{},
		broker:   &fakes.BrokerRouter{Broker: broker},
		ownerKey: webauthntest.New(origin, rpID, webauthntest.ES256),
		aliceKey: webauthntest.New(origin, rpID, webauthntest.Ed25519),
		sessions: &fakes.WebSessions{},
		idn:      idn,
	}
	w.authn, err = authn.New(authn.Config{Workspace: w.wsp, Store: st, Identity: idn, Audit: w.audit, Keys: km,
		Clock: clock, AllowUnboundSessions: true})
	if err != nil {
		t.Fatal(err)
	}
	// alice is a member through her account, on both sides (passkeys are the account's).
	fx := team.New(t, db)
	w.aliceID = core.UserID(fx.Member(string(w.wsp), fx.Account("Alice"), "alice", "approver"))
	w.enrol(w.ownerID, w.ownerKey)
	w.enrol(w.aliceID, w.aliceKey)
	group := ids.New(ids.PrefixBrokerGroup)
	w.con = core.ConnectionID(ids.New(ids.PrefixConnection))
	w.exec(fmt.Sprintf(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ('%[1]s', '%[2]s', 'default');
	  INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
	  VALUES ('%[1]s', '%[3]s', 'github', 'github', 1, '%[2]s', 'active', 'tunnel')`, w.wsp, group, w.con))

	dev := core.PrincipalID(ids.New(ids.PrefixDevice))
	agt := core.PrincipalID(ids.New(ids.PrefixAgent))
	own := core.PrincipalID(w.ownerID)
	w.owner = core.Principal{Workspace: w.wsp, ID: own, Kind: "user", Level: core.LevelStandard, Roles: []string{"owner"},
		Chain: core.Chain{IDs: []core.PrincipalID{own}}, WebSession: ids.New(ids.PrefixWebSession)}
	w.alice = core.Principal{Workspace: w.wsp, ID: core.PrincipalID(w.aliceID), Kind: "user", Level: core.LevelStandard,
		Roles: []string{"approver"}, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(w.aliceID)}},
		WebSession: ids.New(ids.PrefixWebSession)}
	w.dev = core.Principal{Workspace: w.wsp, ID: dev, Kind: "device", Level: core.LevelStandard, Roles: []string{"owner"},
		Scopes: []string{core.ScopeApprovalsDecide, core.ScopeOpsWrite}, Chain: core.Chain{IDs: []core.PrincipalID{own, dev}},
		Family: core.FamilyID(ids.New(ids.PrefixFamily)), Access: "fam_dev"}
	w.agent = core.Principal{Workspace: w.wsp, ID: agt, Kind: "agent", Level: core.LevelStandard, Roles: []string{"owner"},
		Scopes: []string{core.ScopeOpsWrite}, Chain: core.Chain{IDs: []core.PrincipalID{own, dev, agt}},
		Family: core.FamilyID(ids.New(ids.PrefixFamily)), Access: agentAccess, Session: core.SessionID(ids.New(ids.PrefixSession))}
	w.svc = w.service(approvals.Config{})
	t.Cleanup(w.namesAccess)
	return w
}

// Without Recording an approval's end could be read before its result is there, so a service that lacks it doesn't start.
func TestRecordingIsRequired(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	_, err := approvals.New(approvals.Config{Store: w.store, Keys: w.keys, Passkeys: w.authn, Policy: w.policy, Tokens: w.tokens,
		Brokers: w.broker, Audit: w.audit, Clock: w.clock, Lease: w.idn.NewLease()})
	if err == nil || !strings.Contains(err.Error(), "Recording") {
		t.Fatalf("started: %v", err)
	}
}

func anyConnection(context.Context, core.Principal, string) (core.ConnectionRef, error) {
	return core.ConnectionRef{}, nil
}

func notRecording(core.WorkspaceID, core.ApprovalID) bool { return false }

// service returns an approval service over the world with cfg's overrides, as another gateway process has it unless cfg
// brings a lease.
func (w *world) service(cfg approvals.Config) *approvals.Service {
	w.t.Helper()
	cfg.Store, cfg.Keys, cfg.Passkeys, cfg.Policy, cfg.Tokens = w.store, w.keys, w.authn, w.policy, w.tokens
	cfg.Brokers, cfg.Clock = w.broker, w.clock
	if cfg.Audit == nil {
		cfg.Audit = w.audit
	}
	if cfg.Sessions == nil {
		cfg.Sessions = w.sessions
	}
	if cfg.Lease == nil {
		cfg.Lease = w.idn.NewLease()
	}
	if cfg.Recording == nil {
		cfg.Recording = notRecording
	}
	if cfg.Connection == nil {
		cfg.Connection = anyConnection
	}
	if cfg.Access == nil {
		cfg.Access = &fakes.AccessWatcher{}
	}
	if cfg.Poll == 0 {
		cfg.Poll = 20 * time.Millisecond
	}
	s, err := approvals.New(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// exec runs setup or tampering SQL as the schema owner (row-level security doesn't apply), through the test
// harness: only the store and testkit touch SQL. The statements are built from ids this test generated.
func (w *world) exec(sql string) {
	w.t.Helper()
	if err := testkit.Seed(w.ctx, w.db.Admin, fstest.MapFS{"seed.sql": {Data: []byte("-- +goose Up\n" + sql + ";\n")}}); err != nil {
		w.t.Fatal(err)
	}
}

// enrol registers key as a passkey of user through the passkey service (passkey.registered in the audit log).
func (w *world) enrol(user core.UserID, key *webauthntest.Key) {
	w.t.Helper()
	code, _, err := w.authn.NewEnrolCode(w.ctx, user)
	if err != nil {
		w.t.Fatal(err)
	}
	ci := core.ClientInfo{RemoteAddr: "192.0.2.7"}
	opts, err := w.authn.EnrolOptions(w.ctx, core.EnrolRequest{Code: code}, ci)
	if err != nil {
		w.t.Fatal(err)
	}
	resp, err := key.Register(opts.PublicKey)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.authn.EnrolComplete(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "key", Credential: resp}, ci); err != nil {
		w.t.Fatal(err)
	}
}

// call describes one op call of the agent: github.issue.comment.create on the world's connection.
type call struct {
	by      core.Principal
	body    string
	op      string
	effects []string
	session core.SessionID
	taint   core.Taint
	rules   []string
	spec    core.ApproverSpec
	floor   bool
	expires time.Duration
}

func (w *world) comment(body string) call {
	return call{by: w.agent, body: body, op: "github.issue.comment.create", effects: []string{"outward"},
		session: w.agent.Session, taint: core.TaintNone, rules: []string{"writes"}}
}

func (w *world) holdRequest(c call) core.HoldRequest {
	w.t.Helper()
	input, _ := json.Marshal(map[string]any{"owner": "acme", "repo": "api", "number": 412, "body": c.body})
	dh, err := grant.DescriptorHash(string(w.wsp), string(w.con), c.op+"@1", input)
	if err != nil {
		w.t.Fatal(err)
	}
	rh := sha256.Sum256(append([]byte("POST /repos/acme/api/issues/412/comments "), input...))
	req := kit.Request{Method: "POST", PathTemplate: "/repos/{owner}/{repo}/issues/{number}/comments",
		PathParams: map[string]string{"owner": "acme", "repo": "api", "number": "412"},
		Body:       []byte(`{"body":` + mustJSON(c.body) + `}`), ContentType: "application/json"}
	b, err := approvals.BuildBinding([]string{"owner", "repo", "number"}, []kit.Request{req})
	if err != nil {
		w.t.Fatal(err)
	}
	by := c.by
	by.Session = c.session
	d := core.Descriptor{
		Workspace: w.wsp, Tier: core.TierOp, Action: core.ActionCall, Principal: by, Now: w.clock.Now(),
		Connection: core.ConnectionRef{ID: w.con, Label: "github", Connector: "github", Scope: "shared"},
		Op:         &core.OpRef{ID: c.op, Version: 1, Kind: "write", Risk: 3, Effects: c.effects, Wire: "single"},
		Args:       map[string]any{"owner": "acme", "repo": "api", "number": 412, "body": c.body},
		Targets:    map[string][]string{"repo": {"acme/api"}},
		Session:    core.SessionRef{ID: c.session, Taint: c.taint},
	}
	rules := c.rules
	if rules == nil {
		rules = []string{"writes"}
	}
	return core.HoldRequest{Origin: core.CameBy(d.Connection.ID, d.Principal.Consumer()),
		Call: core.CallID(ids.New(ids.PrefixCall)), Descriptor: d, DH: [32]byte(dh), RH: rh[:], Bind: b.Bind, BH: b.BH, N: 1,
		Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: rules, Approvers: c.spec, Floor: c.floor,
			ExpiresIn: c.expires, Taint: c.taint},
		Summary: `Comment on acme/api#412: "` + c.body + `"`,
		Preview: kit.Preview{After: c.body, RiskNotes: []string{"public repository"}},
		Input:   input,
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// hold holds c and returns the approval.
func (w *world) hold(c call) core.Approval {
	w.t.Helper()
	a, err := w.svc.Hold(w.ctx, w.holdRequest(c))
	if err != nil {
		w.t.Fatalf("hold: %v", err)
	}
	return a
}

// sign builds the statement for list as p and signs it with key; it returns the decision input for an approve.
func (w *world) sign(p core.Principal, key *webauthntest.Key, list ...core.ApprovalID) (core.DecisionInput, core.StatementToSign, error) {
	w.t.Helper()
	sts, err := w.svc.Statement(w.ctx, p, list)
	if err != nil {
		return core.DecisionInput{}, sts, err
	}
	return w.evidence(p, key, sts, list, webauthntest.Options{}), sts, nil
}

// evidence signs a built statement with key (opts tamper with the assertion) and names p's user as the decider.
func (w *world) evidence(p core.Principal, key *webauthntest.Key, sts core.StatementToSign, list []core.ApprovalID,
	opts webauthntest.Options) core.DecisionInput {
	w.t.Helper()
	options, _ := json.Marshal(map[string]any{"challenge": base64.RawURLEncoding.EncodeToString(sts.Challenge[:]), "rpId": rpID})
	a, err := key.AssertRaw(options, opts)
	if err != nil {
		w.t.Fatal(err)
	}
	ev, err := evidence.Evidence{ST: sts.Statement, Who: string(p.Root()), Cred: a.CredentialID,
		WA: evidence.Assertion{AD: a.AuthenticatorData, CDJ: a.ClientDataJSON, Sig: a.Signature}}.Encode()
	if err != nil {
		w.t.Fatal(err)
	}
	verdict := approvals.VerdictApprove
	if st, err := evidence.DecodeStatement(sts.Statement); err == nil {
		verdict = st.Dec
	}
	return core.DecisionInput{IDs: list, Verdict: verdict, ChallengeID: sts.ChallengeID, Evidence: ev,
		PreviewSeen: true, PreviewMS: 1200}
}

// approve builds, signs and submits an approve for list as p with key.
func (w *world) approve(p core.Principal, key *webauthntest.Key, list ...core.ApprovalID) (core.Approval, error) {
	w.t.Helper()
	in, _, err := w.sign(p, key, list...)
	if err != nil {
		return core.Approval{}, err
	}
	return w.svc.Decide(w.ctx, p, in)
}

func (w *world) deny(p core.Principal, id core.ApprovalID, comment string) (core.Approval, error) {
	return w.svc.Decide(w.ctx, p, core.DecisionInput{IDs: []core.ApprovalID{id}, Verdict: approvals.VerdictDeny, Comment: comment})
}

// liveSession records an unrevoked web session of user and returns its id.
func (w *world) liveSession(user core.UserID) string {
	w.t.Helper()
	id := ids.New(ids.PrefixWebSession)
	end := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	w.sessions.Set(w.wsp, id, core.WebSessionState{User: user, IdleExpiresAt: end, ExpiresAt: end})
	return id
}

// row reads an approval row as stored (owner connection, bypassing RLS).
type row struct {
	Status      string
	InputEnc    []byte
	InputWdek   []byte
	InputKref   *string
	Summary     string
	ResultCode  *string
	ResultSum   *string
	BrokerID    *string
	DecisionCnt int
	Context     []byte
	Narrowings  int64
}

func (w *world) row(id core.ApprovalID) row {
	w.t.Helper()
	var r row
	err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		rows, err := q.ApprovalGet(w.ctx, string(w.wsp), string(id))
		if err != nil || len(rows) != 1 {
			return fmt.Errorf("get %s: %d rows, %w", id, len(rows), err)
		}
		a := rows[0]
		decs, err := q.ApprovalDecisions(w.ctx, string(w.wsp), string(id))
		r = row{Status: a.Status, InputEnc: a.InputEnc, InputWdek: a.InputWdek, InputKref: a.InputKref, Summary: a.Summary,
			ResultCode: a.ResultCode, ResultSum: a.ResultSummary, BrokerID: a.BrokerID, DecisionCnt: len(decs),
			Context: a.Context, Narrowings: a.ManagedNarrowings}
		return err
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

// decisions reads an approval's decision rows.
func (w *world) decisions(id core.ApprovalID) []store.ApprovalDecision {
	w.t.Helper()
	var out []store.ApprovalDecision
	err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		var err error
		out, err = q.ApprovalDecisions(w.ctx, string(w.wsp), string(id))
		return err
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

// sealedGone asserts the approval keeps no sealed input and no key reference.
func (w *world) sealedGone(id core.ApprovalID) {
	w.t.Helper()
	r := w.row(id)
	if r.InputEnc != nil || r.InputWdek != nil || r.InputKref != nil {
		w.t.Fatalf("%s: sealed input kept after %s", id, r.Status)
	}
}

// events returns the audit events appended for approval id, in order.
// agentAccess is the access behind the world's agent.
const agentAccess = "fam_agent"

// namesAccess checks every approval entry the test wrote: what the agent asked for names the agent's access from the request
// to the end, whoever decided or ended it.
func (w *world) namesAccess() {
	mine := map[any]bool{}
	for _, e := range w.audit.Entries() {
		if chain, _ := e.Fields["chain"].([]string); e.Event == approvals.EventRequested && len(chain) > 0 && chain[len(chain)-1] == string(w.agent.ID) {
			mine[e.Fields["approval"]] = true
		}
		if got := e.Fields["access"]; e.Event != approvals.AuditClientRefused && mine[e.Fields["approval"]] && got != agentAccess {
			w.t.Errorf("%s names the access %v, want %s", e.Event, got, agentAccess)
		}
	}
}

func (w *world) events(id core.ApprovalID) []string {
	var out []string
	for _, e := range w.audit.Entries() {
		if e.Fields["approval"] == string(id) {
			out = append(out, e.Event)
		}
	}
	return out
}

func code(err error) problem.Code {
	if err == nil {
		return ""
	}
	return kelso.CodeOf(err)
}

func wantCode(t *testing.T, err error, want problem.Code) {
	t.Helper()
	if got := code(err); got != want {
		t.Fatalf("error code = %q (%v), want %q", got, err, want)
	}
}
