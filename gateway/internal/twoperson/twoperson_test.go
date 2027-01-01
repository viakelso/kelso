package twoperson_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	teamsvc "viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/twoperson"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/evidence"
)

const (
	origin = "https://kelso.example.org"
	rpID   = "kelso.example.org"
)

// Policy versions: narrow (approve-writes), wide (trusted-writes) and narrower (wide plus a deny).
const (
	srcNarrow = `
version: 1
connections: { github-org: { shortcut: approve-writes } }
rules:
  - { id: reads, match: { op: { kind: read } }, outcome: allow }
`
	srcWide = `
version: 1
connections: { github-org: { shortcut: trusted-writes } }
rules:
  - { id: reads, match: { op: { kind: read } }, outcome: allow }
`
	srcWideNarrowed = srcWide + `  - { id: bots, match: { principal: { kind: [app] } }, outcome: deny }
`
	srcNarrowNarrowed = srcNarrow + `  - { id: bots, match: { principal: { kind: [app] } }, outcome: deny }
`
)

// env is one workspace on real Postgres: the owner A, the real approval service with the approver resolver and the
// two-person ops, the real policy store with the two-person gate.
type env struct {
	t        *testing.T
	ctx      context.Context
	db       *testkit.DB
	st       *store.Store
	clock    *testkit.Clock
	authn    *authn.Service
	audit    *fakes.AuditLog
	sessions *fakes.WebSessions
	appr     *approvals.Service
	apps     *apps.Registry // the app registry: verifies client approvals (35)
	pol      *policy.Store
	tp       *twoperson.Service
	teams    *teamsvc.Service
	wsp      core.WorkspaceID
	// after runs once, after the next transaction of the two-person service ends: another request landing between
	// two of its transactions.
	after func()
	// refused runs after each transaction of the policy store that failed.
	refused func()

	a    core.Principal
	aKey *webauthntest.Key
}

// newEnv is a workspace with one owner, A, where the rule was turned on.
func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	idn, err := store.OpenIdentity(ctx, db.IdentityDSN, db.IdentitySchema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	clock := testkit.NewClock(time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC))
	km := keys.New(st, fakes.NewKeyWrapper(), keys.WithClock(clock.Now))
	res, err := authn.InitInstance(ctx, st, idn, rpID, origin, store.BootstrapParams{WorkspaceName: "Test", Slug: store.DefaultSlug,
		OwnerHandle: "owner", OwnerName: "The Owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, ctx: ctx, db: db, st: st, clock: clock, audit: &fakes.AuditLog{}, sessions: &fakes.WebSessions{}, wsp: res.WorkspaceID}
	e.authn, err = authn.New(authn.Config{Workspace: e.wsp, Store: st, Identity: idn, Audit: e.audit,
		Keys: km, Clock: clock, AllowUnboundSessions: true})
	if err != nil {
		t.Fatal(err)
	}
	e.tp, err = twoperson.New(twoperson.Config{Store: st, Audit: e.audit, Clock: clock,
		Tx: func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
			err := st.WithWorkspace(ctx, wsp, fn)
			if f := e.after; f != nil {
				e.after = nil
				f()
			}
			return err
		}})
	if err != nil {
		t.Fatal(err)
	}
	e.apps, err = apps.New(apps.Config{Tx: st.WithWorkspace, Audit: e.audit, Clock: clock, Issuer: origin})
	if err != nil {
		t.Fatal(err)
	}
	e.appr, err = approvals.New(approvals.Config{Lease: idn.NewLease(), Store: st, Keys: km, Passkeys: e.authn, Policy: &fakes.PolicyEngine{},
		Tokens: &fakes.TokenService{}, Brokers: &fakes.BrokerRouter{}, Audit: e.audit, Clock: clock, Sessions: e.sessions,
		Recording: func(core.WorkspaceID, core.ApprovalID) bool { return false },
		Connection: func(context.Context, core.Principal, string) (core.ConnectionRef, error) {
			return core.ConnectionRef{}, nil
		},
		Approvers: approvals.NewResolver(st), InternalOps: heldOps, RuleOps: heldOps, Clients: e.apps})
	if err != nil {
		t.Fatal(err)
	}
	e.pol = policy.NewStore(policy.StoreConfig{WithWorkspace: func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		err := st.WithWorkspace(ctx, wsp, fn)
		if err != nil && e.refused != nil {
			e.refused()
		}
		return err
	}, Clock: clock, Audit: storedRefusals{e.audit}, Gate: e.tp})
	e.tp.Use(e.appr, e.pol)
	e.teams, err = teamsvc.New(teamsvc.Config{Store: st, Identity: idn, Audit: e.audit, Clock: clock, TwoPerson: e.tp, Reassigner: e.appr})
	if err != nil {
		t.Fatal(err)
	}
	e.tp.UseTeam(e.teams)
	e.aKey = webauthntest.New(origin, rpID, webauthntest.ES256)
	e.enrol(res.OwnerID, e.aKey)
	e.a = e.user(res.OwnerID, "owner")
	e.store(twoperson.On)
	// The connection the versions name.
	fx, group := team.New(t, db), ids.New(ids.PrefixBrokerGroup)
	fx.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $2)`, string(e.wsp), group)
	fx.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
		VALUES ($1, $2, 'github-org', 'github', 1, $3, 'active', 'local')`, string(e.wsp), ids.New(ids.PrefixConnection), group)
	return e
}

// store writes the rule's setting as it is, past the rule itself.
func (e *env) store(value string) {
	e.t.Helper()
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		_, err := q.TeamSettingsSet(e.ctx, value, string(e.wsp))
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

// user is a web-session principal of id with a live session.
func (e *env) user(id core.UserID, roles ...string) core.Principal {
	ws := ids.New(ids.PrefixWebSession)
	end := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	e.sessions.Set(e.wsp, ws, core.WebSessionState{User: id, IdleExpiresAt: end, ExpiresAt: end})
	return core.Principal{Workspace: e.wsp, ID: core.PrincipalID(id), Kind: "user", Level: core.LevelStandard, Roles: roles,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(id)}}, WebSession: ws}
}

func (e *env) enrol(user core.UserID, key *webauthntest.Key) {
	e.t.Helper()
	code, _, err := e.authn.NewEnrolCode(e.ctx, user)
	if err != nil {
		e.t.Fatal(err)
	}
	ci := core.ClientInfo{RemoteAddr: "192.0.2.7"}
	opts, err := e.authn.EnrolOptions(e.ctx, core.EnrolRequest{Code: code}, ci)
	if err != nil {
		e.t.Fatal(err)
	}
	resp, err := key.Register(opts.PublicKey)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.authn.EnrolComplete(e.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "key", Credential: resp}, ci); err != nil {
		e.t.Fatal(err)
	}
}

// admin adds an active admin with a passkey.
func (e *env) admin(name string) (core.Principal, *webauthntest.Key) {
	e.t.Helper()
	fx := team.New(e.t, e.db)
	id := core.UserID(fx.Member(string(e.wsp), fx.Account(name), name, "admin"))
	key := webauthntest.New(origin, rpID, webauthntest.ES256)
	e.enrol(id, key)
	return e.user(id, "admin"), key
}

// version saves src and returns its number.
func (e *env) version(src string) int {
	e.t.Helper()
	v, err := e.pol.Create(e.ctx, e.wsp, e.a.ID, src)
	if err != nil {
		e.t.Fatal(err)
	}
	return v.Version
}

// activate activates version as p, with p in the request context as the API puts it there.
func (e *env) activate(p core.Principal, version int) (core.PolicyVersion, error) {
	return e.pol.Activate(core.WithPrincipal(e.ctx, p), e.wsp, version, p.ID, "", true)
}

func (e *env) active() int {
	e.t.Helper()
	v, err := e.pol.Active(e.ctx, e.wsp)
	if err != nil {
		e.t.Fatal(err)
	}
	return v.Version
}

// held asserts err holds an approval of op and returns it.
func (e *env) held(err error, op string) core.Approval {
	e.t.Helper()
	var h *core.HeldError
	if !errors.As(err, &h) || h.Approval.Op != op {
		e.t.Fatalf("not held as %s: %v", op, err)
	}
	return h.Approval
}

// approve signs and submits an approve of id as p.
func (e *env) approve(p core.Principal, key *webauthntest.Key, id core.ApprovalID) (core.Approval, error) {
	e.t.Helper()
	sts, err := e.appr.Statement(e.ctx, p, []core.ApprovalID{id})
	if err != nil {
		return core.Approval{}, err
	}
	options, _ := json.Marshal(map[string]any{"challenge": base64.RawURLEncoding.EncodeToString(sts.Challenge[:]), "rpId": rpID})
	as, err := key.AssertRaw(options, webauthntest.Options{})
	if err != nil {
		e.t.Fatal(err)
	}
	ev, err := evidence.Evidence{ST: sts.Statement, Who: string(p.Root()), Cred: as.CredentialID,
		WA: evidence.Assertion{AD: as.AuthenticatorData, CDJ: as.ClientDataJSON, Sig: as.Signature}}.Encode()
	if err != nil {
		e.t.Fatal(err)
	}
	return e.appr.Decide(e.ctx, p, core.DecisionInput{IDs: []core.ApprovalID{id}, Verdict: approvals.VerdictApprove,
		ChallengeID: sts.ChallengeID, Evidence: ev, PreviewSeen: true})
}

// admins counts the active owners and admins.
func (e *env) admins() int {
	e.t.Helper()
	s, err := e.tp.Settings(e.ctx, e.wsp)
	if err != nil {
		e.t.Fatal(err)
	}
	return s.Admins
}

// execute runs an approved change as the pipeline does for an internal op: claim, the op in a transaction, finish.
func (e *env) execute(id core.ApprovalID) error {
	e.t.Helper()
	cl, err := e.appr.Claim(e.ctx, e.wsp, id)
	if err != nil {
		return err
	}
	op := e.tp.Ops()[cl.Approval.Op]
	if op == nil || cl.Decision.Outcome != core.OutcomeAllow {
		e.t.Fatalf("claimed %s: %+v", cl.Approval.Op, cl.Decision)
	}
	_, err = core.ExecuteInternal(e.ctx, e.st.WithWorkspace, e.wsp, op, cl.Approval)
	res := core.ExecutionResult{Status: core.ApprovalExecuted}
	if err != nil {
		res = core.ExecutionResult{Status: core.ApprovalFailed, Code: string(kelso.CodeOf(err))}
	}
	if ferr := e.appr.Finish(context.WithoutCancel(e.ctx), e.wsp, id, res); ferr != nil {
		e.t.Fatal(ferr)
	}
	return err
}

// Where nobody chose the rule, a second admin doesn't start it: each may widen alone, and the settings say that the
// question is open. Choosing it, either way, answers the question; turned on, the next widening is held.
func TestRuleHoldsOnlyWhereChosen(t *testing.T) {
	e := newEnv(t)
	e.store("")
	settings := func(want string, undecided bool) {
		t.Helper()
		if s, err := e.tp.Settings(e.ctx, e.wsp); err != nil || s.TwoPerson != want || s.Undecided() != undecided {
			t.Fatalf("settings: %+v, undecided %v, %v; want %s, %v", s, s.Undecided(), err, want, undecided)
		}
	}
	settings(twoperson.Off, false) // alone, there is nothing to ask
	narrow, wide := e.version(srcNarrow), e.version(srcWide)
	if _, err := e.activate(e.a, narrow); err != nil {
		t.Fatal(err)
	}
	e.admin("ben")
	settings(twoperson.Off, true)
	if _, err := e.activate(e.a, wide); err != nil {
		t.Fatalf("a widening where nobody chose the rule: %v", err)
	}
	if _, h, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.Off); err != nil || h != nil {
		t.Fatalf("answering no: %v %v", h, err)
	}
	settings(twoperson.Off, false)
	if _, h, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.On); err != nil || h != nil {
		t.Fatalf("answering yes: %v %v", h, err)
	}
	settings(twoperson.On, false)
	if _, err := e.activate(e.a, narrow); err != nil {
		t.Fatal(err)
	}
	_, err := e.activate(e.a, wide)
	e.held(err, core.OpPolicyActivate)
}

// A sole admin isn't blocked: with one owner, a widening activation goes ahead, also where the rule was turned on.
func TestSoleAdminNotBlocked(t *testing.T) {
	e := newEnv(t)
	if s, err := e.tp.Settings(e.ctx, e.wsp); err != nil || s.TwoPerson != twoperson.On || s.Holding() || s.Admins != 1 {
		t.Fatalf("settings with one owner: %+v %v", s, err)
	}
	v := e.version(srcWide)
	if _, err := e.activate(e.a, v); err != nil {
		t.Fatalf("a sole owner's widening activation: %v", err)
	}
}

// A widening by admin A stays held until admin B approves; A can't approve it, from the web or from their CLI; a
// narrowing activation goes ahead; a rollback to a wider version is held the same way.
func TestWideningHeldForSecondAdmin(t *testing.T) {
	e := newEnv(t)
	narrow, wide, narrower := e.version(srcNarrow), e.version(srcWide), e.version(srcWideNarrowed)
	if _, err := e.activate(e.a, narrow); err != nil {
		t.Fatal(err)
	}
	b, bKey := e.admin("ben")
	if s, err := e.tp.Settings(e.ctx, e.wsp); err != nil || !s.Holding() {
		t.Fatalf("the rule with two admins: %+v %v", s, err)
	}
	_, err := e.activate(e.a, wide)
	h := e.held(err, core.OpPolicyActivate)
	if e.active() != narrow {
		t.Fatal("a held activation changed the active version")
	}
	if h.PendingReason != core.PendingSecondPersonRequired || h.Connection != "" {
		t.Fatalf("held approval: %+v", h)
	}
	if _, err := e.approve(e.a, e.aKey, h.ID); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("A approved their own activation: %v", err)
	}
	dev := core.PrincipalID(ids.New(ids.PrefixDevice))
	aDev := core.Principal{Workspace: e.wsp, ID: dev, Kind: "device", Level: core.LevelStandard, Roles: []string{"owner"},
		Scopes: []string{core.ScopeApprovalsDecide}, Chain: core.Chain{IDs: []core.PrincipalID{e.a.ID, dev}},
		Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	if _, err := e.approve(aDev, e.aKey, h.ID); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("A approved their own activation from the CLI: %v", err)
	}
	if v, err := e.appr.View(e.ctx, b, h.ID); err != nil || !v.CanDecide {
		t.Fatalf("B's view: %+v %v", v.CanDecide, err)
	}
	if got, err := e.approve(b, bKey, h.ID); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("B approves: %+v %v", got.Status, err)
	}
	if err := e.execute(h.ID); err != nil {
		t.Fatal(err)
	}
	if e.active() != wide {
		t.Fatalf("active %d after B's approval, want %d", e.active(), wide)
	}

	// Narrowing goes ahead; going back to the wider version is a widening, held again.
	if _, err := e.activate(e.a, narrower); err != nil {
		t.Fatalf("narrowing: %v", err)
	}
	_, err = e.activate(e.a, wide)
	r := e.held(err, core.OpPolicyActivate)
	if _, err := e.approve(e.a, e.aKey, r.ID); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("A approved their own rollback: %v", err)
	}
	if _, err := e.approve(b, bKey, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(r.ID); err != nil || e.active() != wide {
		t.Fatalf("rollback after B: active %d, %v", e.active(), err)
	}
}

// A change held from the web admin is the person's own request from their CLI too: the CLI's device finds it in
// show and list and cancels it, though its chain is [user, device] and the hold's is [user].
func TestOwnHoldFromTheCLI(t *testing.T) {
	e := newEnv(t)
	narrow, wide := e.version(srcNarrow), e.version(srcWide)
	if _, err := e.activate(e.a, narrow); err != nil {
		t.Fatal(err)
	}
	e.admin("ben")
	_, err := e.activate(e.a, wide)
	h := e.held(err, core.OpPolicyActivate)
	if h.Connection != "" || h.Target() != string(e.wsp) {
		t.Fatalf("workspace-level hold: connection %q, target %q", h.Connection, h.Target())
	}
	dev := core.PrincipalID(ids.New(ids.PrefixDevice))
	aDev := core.Principal{Workspace: e.wsp, ID: dev, Kind: "device", Level: core.LevelStandard, Roles: []string{"owner"},
		Scopes: []string{core.ScopeApprovalsDecide}, Chain: core.Chain{IDs: []core.PrincipalID{e.a.ID, dev}},
		Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	if v, err := e.appr.View(e.ctx, aDev, h.ID); err != nil || v.CanDecide {
		t.Fatalf("the CLI's view of its user's hold: can_decide %v, %v", v.CanDecide, err)
	}
	list, _, err := e.appr.List(e.ctx, aDev, core.ApprovalFilter{Status: []core.ApprovalStatus{core.ApprovalPending}})
	if err != nil || len(list) != 1 || list[0].Approval.ID != h.ID {
		t.Fatalf("the CLI's list: %d, %v", len(list), err)
	}
	if got, err := e.appr.Cancel(e.ctx, aDev, h.ID, "changed my mind"); err != nil || got.Status != core.ApprovalCancelled {
		t.Fatalf("the CLI cancels its user's hold: %+v %v", got.Status, err)
	}
	// Another person's CLI device does not see it as its own.
	other, _ := e.admin("cara")
	oDev := core.PrincipalID(ids.New(ids.PrefixDevice))
	cDev := core.Principal{Workspace: e.wsp, ID: oDev, Kind: "device", Level: core.LevelStandard, Roles: []string{"admin"},
		Chain: core.Chain{IDs: []core.PrincipalID{other.ID, oDev}}, Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	if _, err := e.appr.Cancel(e.ctx, cDev, h.ID, ""); err == nil {
		t.Fatal("another person's CLI cancelled the hold")
	}
}

// Whoever asked takes their held change back in the web session they asked in, which can't decide it.
func TestRequesterTakesBack(t *testing.T) {
	e := newEnv(t)
	narrow, wide := e.version(srcNarrow), e.version(srcWide)
	if _, err := e.activate(e.a, narrow); err != nil {
		t.Fatal(err)
	}
	b, bKey := e.admin("ben")
	_, err := e.activate(e.a, wide)
	h := e.held(err, core.OpPolicyActivate)
	if v, err := e.appr.View(e.ctx, e.a, h.ID); err != nil || v.CanDecide {
		t.Fatalf("the requester's view: can_decide %v, %v", v.CanDecide, err)
	}
	if got, err := e.appr.Cancel(e.ctx, e.a, h.ID, ""); err != nil || got.Status != core.ApprovalCancelled {
		t.Fatalf("taking it back: %v %v", got.Status, err)
	}
	if _, err := e.approve(b, bKey, h.ID); err == nil {
		t.Fatal("a change that was taken back was approved")
	}
	if e.active() != narrow {
		t.Fatalf("active version %d after taking back, want %d", e.active(), narrow)
	}
}

// A held activation runs only against the version it replaced: if the active version changed meanwhile, it fails
// (conflict) and the active version stays.
func TestHeldActivationRunsAgainstItsBase(t *testing.T) {
	e := newEnv(t)
	narrow, wide, narrower := e.version(srcNarrow), e.version(srcWide), e.version(srcNarrowNarrowed)
	if _, err := e.activate(e.a, narrow); err != nil {
		t.Fatal(err)
	}
	b, bKey := e.admin("ben")
	_, err := e.activate(e.a, wide)
	h := e.held(err, core.OpPolicyActivate)
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pol.Activate(core.WithPrincipal(e.ctx, b), e.wsp, narrower, b.ID, "", true); err != nil {
		t.Fatalf("narrowing meanwhile: %v", err)
	}
	if err := e.execute(h.ID); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("stale base: %v", err)
	}
	if e.active() != narrower {
		t.Fatalf("active %d", e.active())
	}
}

// Turning the two-person rule off is held the same way; turning it on goes ahead. Once off, a widening activation
// goes ahead.
func TestTurningRuleOffIsHeld(t *testing.T) {
	e := newEnv(t)
	b, bKey := e.admin("ben")
	if s, h, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.On); err != nil || h != nil || s.Stored != twoperson.On {
		t.Fatalf("turn on: %+v %v %v", s, h, err)
	}
	_, h, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.Off)
	if err != nil || h == nil || h.Op != core.OpSettingsTeam {
		t.Fatalf("turn off: %v %v", h, err)
	}
	if s, _ := e.tp.Settings(e.ctx, e.wsp); s.TwoPerson != twoperson.On {
		t.Fatalf("held change applied: %+v", s)
	}
	if _, err := e.approve(e.a, e.aKey, h.ID); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("A approved their own change: %v", err)
	}
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(h.ID); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.tp.Settings(e.ctx, e.wsp); s.TwoPerson != twoperson.Off || s.Stored != twoperson.Off {
		t.Fatalf("after B: %+v", s)
	}
	var changed int
	for _, x := range e.audit.Entries() {
		if x.Event == audit.EventSettingsTeamChanged {
			changed++
		}
	}
	if changed != 2 {
		t.Fatalf("%d settings.team_changed entries", changed)
	}
	if _, err := e.activate(e.a, e.version(srcWide)); err != nil {
		t.Fatalf("widening with the rule off: %v", err)
	}
}

// The invite lifetime (29 Invitations): how long a new invite may stay open. In effect it is the workspace's setting or
// the default; shortening it is written at once, and lengthening it is a widening, held for a second owner or admin
// while the rule holds. The held change runs as its approval binds.
func TestInviteLifetime(t *testing.T) {
	e := newEnv(t)
	if s, err := e.tp.Settings(e.ctx, e.wsp); err != nil || s.InviteTTL != teamsvc.DefaultInviteTTL || s.InviteTTLStored != 0 {
		t.Fatalf("the default: %+v %v", s, err)
	}
	if _, _, err := e.tp.SetInviteTTL(e.ctx, e.a, 59*time.Second, true); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("under a minute: %v", err)
	}
	// One admin: nothing is held, either way.
	if s, h, err := e.tp.SetInviteTTL(e.ctx, e.a, 24*time.Hour, true); err != nil || h != nil || s.InviteTTL != 24*time.Hour {
		t.Fatalf("shorten: %+v %v %v", s, h, err)
	}
	b, bKey := e.admin("ben")
	if _, _, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.On); err != nil {
		t.Fatal(err)
	}
	// Shortening while the rule holds: at once.
	if s, h, err := e.tp.SetInviteTTL(e.ctx, e.a, time.Hour, true); err != nil || h != nil || s.InviteTTL != time.Hour {
		t.Fatalf("shorten while held: %+v %v %v", s, h, err)
	}
	// Lengthening: held, binding the new lifetime, and not applied until another admin approves.
	_, h, err := e.tp.SetInviteTTL(e.ctx, e.a, 3*24*time.Hour, true)
	if err != nil || h == nil || h.Op != core.OpSettingsTeam || h.Bind["invite_ttl"] != "259200" {
		t.Fatalf("lengthen: %+v %v", h, err)
	}
	// The approver reads the lifetime in words, not as a Go duration ("72h0m0s").
	if h.Summary != "Let invites stay open for 3 days" {
		t.Fatalf("the held change's words: %q", h.Summary)
	}
	if s, _ := e.tp.Settings(e.ctx, e.wsp); s.InviteTTL != time.Hour {
		t.Fatalf("held change applied: %+v", s)
	}
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(h.ID); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.tp.Settings(e.ctx, e.wsp); s.InviteTTL != 3*24*time.Hour || s.InviteTTLStored != 3*24*time.Hour || s.TwoPerson != twoperson.On {
		t.Fatalf("after B: %+v", s)
	}
	var last core.AuditEntry
	for _, x := range e.audit.Entries() {
		if x.Event == audit.EventSettingsTeamChanged {
			last = x
		}
	}
	if last.Fields["invite_ttl"] != int64(259200) || last.Fields["previous_invite_ttl"] != int64(3600) || last.Fields["approval"] != string(h.ID) {
		t.Fatalf("the entry: %+v", last.Fields)
	}
}

// Whether a new invite lifetime is longer is decided against the lifetime it replaces, in the transaction that
// writes it: another admin's shortening landing after the request read the setting can't turn the request into an
// unheld lengthening (30 days, shortened to 1 hour meanwhile, set to 30 days again without a second person).
func TestInviteLifetimeWideningDecidedWhenWritten(t *testing.T) {
	e := newEnv(t)
	e.admin("ben")
	if _, _, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.On); err != nil {
		t.Fatal(err)
	}
	set := func(secs int32) {
		t.Helper()
		if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
			_, err := q.TeamInviteTTLSet(e.ctx, secs, string(e.wsp))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	month := 30 * 24 * time.Hour
	set(30 * 24 * 3600)
	e.after = func() { set(3600) } // another admin shortens the lifetime while this request is under way
	_, h, err := e.tp.SetInviteTTL(e.ctx, e.a, month, true)
	if err != nil {
		t.Fatal(err)
	}
	s, err := e.tp.Settings(e.ctx, e.wsp)
	if err != nil {
		t.Fatal(err)
	}
	if h == nil && s.InviteTTL == month {
		for _, x := range e.audit.Entries() {
			if x.Event == audit.EventSettingsTeamChanged && x.Fields["previous_invite_ttl"] == int64(3600) {
				t.Fatalf("the lengthening from 1 hour to 30 days was written without a second person: %+v", x.Fields)
			}
		}
	}

	// Without the rule, the same interleaving can't write a lengthening without its step-up.
	if _, _, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.Off); err != nil {
		t.Fatal(err)
	}
	set(30 * 24 * 3600)
	e.after = func() { set(3600) }
	if _, _, err := e.tp.SetInviteTTL(e.ctx, e.a, month, false); err != nil {
		t.Fatal(err)
	}
	for _, x := range e.audit.Entries() {
		if x.Event == audit.EventSettingsTeamChanged && x.Fields["invite_ttl"] == int64(2592000) && x.Fields["previous_invite_ttl"] == int64(3600) {
			t.Fatalf("the lengthening from 1 hour to 30 days was written without step-up: %+v", x.Fields)
		}
	}
	// And a lengthening seen as one asks for it.
	if _, _, err := e.tp.SetInviteTTL(e.ctx, e.a, month, false); kelso.CodeOf(err) != problem.StepUpRequired {
		t.Fatalf("lengthening without step-up: %v", err)
	}
	if s, _ := e.tp.Settings(e.ctx, e.wsp); s.InviteTTL != time.Hour {
		t.Fatalf("refused change applied: %+v", s)
	}
}

// Whether turning the rule off is held is decided against the rule it replaces, in the transaction that writes it:
// another admin turning the rule on after the request read the setting can't let the request turn it off without a
// second person.
func TestRuleOffDecidedWhenWritten(t *testing.T) {
	e := newEnv(t)
	e.admin("ben")
	e.store(twoperson.Off)
	e.after = func() { e.store(twoperson.On) } // another admin turns the rule on while this request is under way
	_, h, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.Off)
	if err != nil {
		t.Fatal(err)
	}
	if h == nil {
		for _, x := range e.audit.Entries() {
			if x.Event == audit.EventSettingsTeamChanged && x.Fields["two_person"] == twoperson.Off && x.Fields["previous"] == twoperson.On {
				t.Fatalf("the rule was turned off without a second person: %+v", x.Fields)
			}
		}
	}
	// Seen as on, turning it off is held.
	if _, h, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.Off); err != nil || h == nil {
		t.Fatalf("off while the rule holds: %+v %v", h, err)
	}
}

// A held team settings change runs only while the setting it replaces is still in place: approving an old
// lengthening after another admin shortened the lifetime doesn't lengthen it again, and an old "off" doesn't run
// over a rule changed since (conflict; the requester asks again).
func TestHeldTeamSettingRunsOnlyOverItsBase(t *testing.T) {
	e := newEnv(t)
	b, bKey := e.admin("ben")
	if _, _, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.On); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.tp.SetInviteTTL(e.ctx, e.a, time.Hour, true); err != nil {
		t.Fatal(err)
	}
	_, h, err := e.tp.SetInviteTTL(e.ctx, e.a, 3*24*time.Hour, true)
	if err != nil || h == nil {
		t.Fatalf("lengthen: %+v %v", h, err)
	}
	if h.Bind["base"] != "3600" {
		t.Fatalf("the held lengthening's base: %+v", h.Bind)
	}
	// Another admin shortens the lifetime while the lengthening waits.
	if _, held, err := e.tp.SetInviteTTL(e.ctx, e.a, 10*time.Minute, true); err != nil || held != nil {
		t.Fatalf("shorten: %+v %v", held, err)
	}
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(h.ID); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("an approved lengthening over a changed lifetime: %v", err)
	}
	if s, _ := e.tp.Settings(e.ctx, e.wsp); s.InviteTTL != 10*time.Minute {
		t.Fatalf("the lifetime: %+v", s)
	}

	// The rule: held off over "on"; the rule is set off (and its base is gone) before the approval runs.
	_, off, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.Off)
	if err != nil || off == nil || off.Bind["base"] != twoperson.On {
		t.Fatalf("off: %+v %v", off, err)
	}
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		_, err := q.TeamSettingsSet(e.ctx, twoperson.Off, string(e.wsp))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.approve(b, bKey, off.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(off.ID); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("an approved off over a changed rule: %v", err)
	}
}

// A workspace-wide change that widens a member's personal connection is refused (personal_connection), whoever
// activates and whatever the rule says.
func TestPersonalWideningRefused(t *testing.T) {
	e := newEnv(t)
	ch := core.PolicyChangeClass{Widening: true, Version: 1, PersonalWidening: []core.ConnectionID{"con_x"}}
	if _, err := e.tp.Check(e.ctx, nil, e.a, e.wsp, ch); kelso.CodeOf(err) != problem.PersonalConnection {
		t.Fatalf("sole admin: %v", err)
	}
	if _, _, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.Off); err != nil {
		t.Fatal(err)
	}
	if _, err := e.tp.Check(e.ctx, nil, e.a, e.wsp, ch); kelso.CodeOf(err) != problem.PersonalConnection {
		t.Fatalf("rule off: %v", err)
	}
}

// A widening permission settings change is an activation the rule holds (PutPermissions stored and activated its
// version without the gate). Its version is stored inactive; once B approves, it activates, and policy.activated names
// the approval.
func TestPermissionsWideningHeld(t *testing.T) {
	e := newEnv(t)
	narrow := e.version(srcNarrow)
	if _, err := e.activate(e.a, narrow); err != nil {
		t.Fatal(err)
	}
	b, bKey := e.admin("ben")
	view, err := e.pol.Permissions(e.ctx, e.wsp, nil, "en")
	if err != nil {
		t.Fatal(err)
	}
	full := json.RawMessage(`{"read":"allow","write":"allow","outward":"allow","high_risk":"allow"}`)
	_, err = e.pol.PutPermissions(core.WithPrincipal(e.ctx, e.a), e.wsp, e.a.ID, full, nil, view.ETag, true, "en")
	h := e.held(err, core.OpPolicyActivate)
	if e.active() != narrow {
		t.Fatalf("a held permissions change is active: %d", e.active())
	}
	if h.Bind["active"] != view.ETag {
		t.Fatalf("held against %q, active %q", h.Bind["active"], view.ETag)
	}
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(h.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.active(); got == narrow || strconv.Itoa(got) != h.Bind["version"] {
		t.Fatalf("active %d after approval of version %s", got, h.Bind["version"])
	}
	var activated map[string]any
	for _, x := range e.audit.Entries() {
		if x.Event == "policy.activated" {
			activated = x.Fields
		}
	}
	if activated["approval"] != string(h.ID) || activated["actor"] != string(e.a.ID) {
		t.Fatalf("policy.activated: %+v", activated)
	}
}

// A held change doesn't run once its requester is no owner or admin any more, whoever approved it: the claim fails and
// the active version stays.
func TestDemotedRequesterChangeDoesNotRun(t *testing.T) {
	e := newEnv(t)
	narrow, wide := e.version(srcNarrow), e.version(srcWide)
	if _, err := e.activate(e.a, narrow); err != nil {
		t.Fatal(err)
	}
	b, bKey := e.admin("ben")
	e.admin("cat") // a third admin, so the rule still holds after A is demoted
	_, err := e.activate(e.a, wide)
	h := e.held(err, core.OpPolicyActivate)
	team.New(t, e.db).Exec(`DELETE FROM role_bindings WHERE workspace_id = $1 AND user_id = $2`, string(e.wsp), string(e.a.ID))
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.appr.Claim(e.ctx, e.wsp, h.ID); kelso.CodeOf(err) != problem.LevelRequired {
		t.Fatalf("claim of a demoted requester's change: %v", err)
	}
	if e.active() != narrow {
		t.Fatalf("active %d", e.active())
	}
}

// A held first activation (no version active) runs only while there is still none: it binds NoActiveVersion.
func TestHeldFirstActivationNeedsNoActive(t *testing.T) {
	e := newEnv(t)
	b, bKey := e.admin("ben")
	wide, narrow := e.version(srcWide), e.version(srcNarrow)
	_, err := e.activate(e.a, wide)
	h := e.held(err, core.OpPolicyActivate)
	if h.Bind["active"] != core.NoActiveVersion {
		t.Fatalf("first activation binds %q", h.Bind["active"])
	}
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	// Another version becomes active meanwhile (any first activation widens, so it goes in without the gate).
	plain := policy.NewStore(policy.StoreConfig{WithWorkspace: e.st.WithWorkspace, Clock: e.clock, Audit: e.audit})
	if _, err := plain.Activate(e.ctx, e.wsp, narrow, b.ID, "", true); err != nil {
		t.Fatalf("narrow meanwhile: %v", err)
	}
	if err := e.execute(h.ID); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("first activation after another became active: %v", err)
	}
	if e.active() != narrow {
		t.Fatalf("active %d", e.active())
	}
}

// While the rule holds, one admin can't change who else is an owner or admin alone (A could demote, disable or remove
// another admin, then widen or turn the rule off with nobody to ask). Each such change is held for a second owner or
// admin and made once approved. Taking away your own standing isn't held, and with one admin left the rule holds
// nothing.
func TestMemberChangesHeld(t *testing.T) {
	e := newEnv(t)
	b, bKey := e.admin("ben")
	c, _ := e.admin("cat")
	d, _ := e.admin("dee")
	fx := team.New(t, e.db)
	dan := core.UserID(fx.Member(string(e.wsp), fx.Account("dan"), "dan", "member"))
	eve := core.UserID(fx.Member(string(e.wsp), fx.Account("eve"), "eve", "member"))
	disabled := core.UserDisabled

	cases := []struct {
		name   string
		do     func() error
		admins int // after the approved change
	}{
		{"revoke", func() error { _, err := e.teams.RevokeRole(e.ctx, e.a, core.UserID(c.ID), "admin"); return err }, 3},
		{"disable", func() error { _, err := e.teams.Update(e.ctx, e.a, core.UserID(d.ID), nil, &disabled); return err }, 2},
		{"grant", func() error { _, err := e.teams.GrantRole(e.ctx, e.a, dan, "admin"); return err }, 3},
		{"remove", func() error { _, err := e.teams.RemoveUser(e.ctx, e.a, dan); return err }, 2},
	}
	for _, tc := range cases {
		before := e.admins()
		h := e.held(tc.do(), core.OpTeamMember)
		if e.admins() != before {
			t.Fatalf("%s: a held change was made", tc.name)
		}
		if _, err := e.approve(e.a, e.aKey, h.ID); kelso.CodeOf(err) != problem.NotFound {
			t.Fatalf("%s: A approved their own change: %v", tc.name, err)
		}
		if _, err := e.approve(b, bKey, h.ID); err != nil {
			t.Fatalf("%s: B approves: %v", tc.name, err)
		}
		if err := e.execute(h.ID); err != nil {
			t.Fatalf("%s: execute: %v", tc.name, err)
		}
		if e.admins() != tc.admins {
			t.Fatalf("%s: %d admins after approval, want %d", tc.name, e.admins(), tc.admins)
		}
	}
	var approved int
	for _, x := range e.audit.Entries() {
		if x.Fields["approval"] != nil && (x.Event == audit.EventUserRoleChanged || x.Event == audit.EventUserDisabled || x.Event == audit.EventUserLeft) {
			approved++
		}
	}
	if approved != len(cases) {
		t.Fatalf("%d member changes name their approval, want %d", approved, len(cases))
	}
	// B's own demotion isn't held; then A is the only admin and the rule holds nothing.
	if _, err := e.teams.RevokeRole(e.ctx, b, core.UserID(b.ID), "admin"); err != nil {
		t.Fatalf("own demotion: %v", err)
	}
	if _, err := e.teams.GrantRole(e.ctx, e.a, eve, "admin"); err != nil {
		t.Fatalf("the sole admin grants admin: %v", err)
	}
}

// While the rule holds, a new user, invited or managed, starts as a member only: more is given afterwards, which the rule
// holds. With the rule holding nothing, both go ahead.
func TestNewUserStartsAsMemberWhileRuleHolds(t *testing.T) {
	e := newEnv(t)
	above := []string{"admin", "approver", "auditor"}
	for _, role := range above {
		if _, err := e.teams.Invite(e.ctx, e.a, role, 0); err != nil {
			t.Fatalf("sole admin invites as %s: %v", role, err)
		}
	}
	e.admin("ben")
	for _, role := range above {
		if _, err := e.teams.Invite(e.ctx, e.a, role, 0); kelso.CodeOf(err) != problem.Conflict {
			t.Fatalf("invite as %s under the rule: %v", role, err)
		}
		if _, err := e.teams.CreateManaged(e.ctx, e.a, "Bot", []string{"member", role}); kelso.CodeOf(err) != problem.Conflict {
			t.Fatalf("managed %s under the rule: %v", role, err)
		}
	}
	if _, err := e.teams.Invite(e.ctx, e.a, "member", 0); err != nil {
		t.Fatalf("member invite under the rule: %v", err)
	}
}

// While the rule holds, no admin alone becomes, or makes a second account of their own, somebody who decides approvals or
// reads the audit log: not by a role for themselves, for a member they invited, or for an account that was disabled.
func TestRolesAboveMemberHeld(t *testing.T) {
	e := newEnv(t)
	ada, adaKey := e.admin("ada")
	b, bKey := e.admin("ben")
	a, owner := core.UserID(ada.ID), core.UserID(e.a.ID)
	fx := team.New(t, e.db)
	second := core.UserID(fx.Member(string(e.wsp), fx.Account("second"), "second", "member"))
	old := core.UserID(fx.Member(string(e.wsp), fx.Account("old"), "old", "approver"))
	disabled, active := core.UserDisabled, core.UserActive
	if _, err := e.teams.Update(e.ctx, ada, old, nil, &disabled); err != nil {
		t.Fatalf("disabling an approver, which takes away: %v", err)
	}
	has := func(id core.UserID, role string) bool {
		return fx.Count(`SELECT count(*) FROM role_bindings b JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
			JOIN users u ON u.workspace_id = b.workspace_id AND u.id = b.user_id
			WHERE b.workspace_id = $1 AND b.user_id = $2 AND r.name = $3 AND u.status = 'active'`, string(e.wsp), string(id), role) == 1
	}
	grant := func(id core.UserID, role string) func() error {
		return func() error { _, err := e.teams.GrantRole(e.ctx, ada, id, role); return err }
	}
	for _, tc := range []struct {
		name    string
		by      core.Principal
		key     *webauthntest.Key
		do      func() error
		user    core.UserID
		role    string
		summary string
	}{
		{"approver for oneself", ada, adaKey, grant(a, "approver"), a, "approver", "Give themselves (" + string(a) + ") the role approver"},
		{"auditor for oneself", ada, adaKey, grant(a, "auditor"), a, "auditor", "Give themselves (" + string(a) + ") the role auditor"},
		{"member for oneself", ada, adaKey, grant(a, "member"), a, "member", "Give themselves (" + string(a) + ") the role member"},
		{"approver for another", ada, adaKey, grant(second, "approver"), second, "approver", "Give " + string(second) + " the role approver"},
		{"auditor for another", ada, adaKey, grant(second, "auditor"), second, "auditor", "Give " + string(second) + " the role auditor"},
		{"a disabled approver", ada, adaKey, func() error { _, err := e.teams.Update(e.ctx, ada, old, nil, &active); return err }, old, "approver", "Re-enable " + string(old)},
		{"approver for an owner's own user", e.a, e.aKey, func() error {
			_, err := e.teams.GrantRole(core.WithStepUp(e.ctx), e.a, owner, "approver")
			return err
		}, owner, "approver", "Give themselves (" + string(owner) + ") the role approver"},
	} {
		h := e.held(tc.do(), core.OpTeamMember)
		if has(tc.user, tc.role) {
			t.Fatalf("%s: a held change was made", tc.name)
		}
		if h.Summary != tc.summary {
			t.Errorf("%s: summary %q", tc.name, h.Summary)
		}
		if _, err := e.approve(tc.by, tc.key, h.ID); kelso.CodeOf(err) != problem.NotFound {
			t.Fatalf("%s: the requester approved their own change: %v", tc.name, err)
		}
		if _, err := e.approve(b, bKey, h.ID); err != nil {
			t.Fatalf("%s: B approves: %v", tc.name, err)
		}
		if err := e.execute(h.ID); err != nil || !has(tc.user, tc.role) {
			t.Fatalf("%s: the approved change: %v", tc.name, err)
		}
	}
	if _, err := e.teams.RevokeRole(e.ctx, ada, a, "approver"); err != nil {
		t.Fatalf("giving up a role of one's own: %v", err)
	}
	if _, err := e.teams.RevokeRole(e.ctx, ada, second, "member"); err != nil {
		t.Fatal(err)
	}
	if err := grant(second, "member")(); err != nil {
		t.Fatalf("member for another: %v", err)
	}
	e.store(twoperson.Off)
	if err := grant(a, "approver")(); err != nil || !has(a, "approver") {
		t.Fatalf("with the rule off: %v", err)
	}
}

// Any change to an owner's role needs a fresh step-up on every path: without one the team service refuses it and holds
// nothing; with one, a change the rule holds runs once a second owner or admin approves it, their touch over the exact
// change being the step-up when it runs.
func TestOwnerChangeNeedsStepUp(t *testing.T) {
	e := newEnv(t)
	b, bKey := e.admin("ben")
	fx := team.New(t, e.db)
	olga := core.UserID(fx.Member(string(e.wsp), fx.Account("olga"), "olga", "owner"))
	disabled := core.UserDisabled
	for name, do := range map[string]func(ctx context.Context) error{
		"demote":  func(ctx context.Context) error { _, err := e.teams.RevokeRole(ctx, e.a, olga, "owner"); return err },
		"disable": func(ctx context.Context) error { _, err := e.teams.Update(ctx, e.a, olga, nil, &disabled); return err },
		"remove":  func(ctx context.Context) error { _, err := e.teams.RemoveUser(ctx, e.a, olga); return err },
		"offer": func(ctx context.Context) error {
			_, err := e.teams.GrantRole(ctx, e.a, core.UserID(b.ID), "owner")
			return err
		},
		"other": func(ctx context.Context) error { _, err := e.teams.GrantRole(ctx, e.a, olga, "approver"); return err },
	} {
		if err := do(e.ctx); kelso.CodeOf(err) != problem.StepUpRequired {
			t.Fatalf("%s without a step-up: %v", name, err)
		}
	}
	if n := fx.Count(`SELECT count(*) FROM approvals WHERE workspace_id = $1`, string(e.wsp)); n != 0 {
		t.Fatalf("%d approvals held without a step-up", n)
	}
	h := e.held(func() error {
		_, err := e.teams.RevokeRole(core.WithStepUp(e.ctx), e.a, olga, "owner")
		return err
	}(), core.OpTeamMember)
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(h.ID); err != nil {
		t.Fatalf("the approved demotion: %v", err)
	}
	if fx.Count(`SELECT count(*) FROM role_bindings rb JOIN roles r ON r.id = rb.role_id WHERE rb.user_id = $1 AND r.name = 'owner'`, string(olga)) != 0 {
		t.Fatal("olga is still an owner")
	}
}

// Re-enabling a disabled owner or admin gives the rule one more person to ask, like giving admin: while the rule holds
// it is held as kelso.team.member@1 (A re-enabled an admin account they control and it then approved A's widenings).
func TestReenablingManagerHeld(t *testing.T) {
	e := newEnv(t)
	b, bKey := e.admin("ben")
	d, _ := e.admin("dee")
	disabled, active := core.UserDisabled, core.UserActive
	h := e.held(func() error { _, err := e.teams.Update(e.ctx, e.a, core.UserID(d.ID), nil, &disabled); return err }(), core.OpTeamMember)
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(h.ID); err != nil || e.admins() != 2 {
		t.Fatalf("disable: %v, %d admins", err, e.admins())
	}
	_, err := e.teams.Update(e.ctx, e.a, core.UserID(d.ID), nil, &active)
	h = e.held(err, core.OpTeamMember)
	if e.admins() != 2 {
		t.Fatal("a held re-enable was made")
	}
	if h.Bind["change"] != teamsvc.MemberEnable {
		t.Fatalf("bind %v", h.Bind)
	}
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(h.ID); err != nil || e.admins() != 3 {
		t.Fatalf("the approved re-enable: %v, %d admins", err, e.admins())
	}
}

// An admin invite made while the rule held nothing is checked again when it is accepted: once the rule holds, the new
// user can't join as admin.
func TestAdminInviteCheckedAtAccept(t *testing.T) {
	e := newEnv(t)
	inv, err := e.teams.Invite(e.ctx, e.a, "admin", 0)
	if err != nil {
		t.Fatalf("the sole admin invites an admin: %v", err)
	}
	e.admin("ben")
	if _, err := e.teams.JoinAsNewAccount(e.ctx, e.wsp, inv.Token, core.AccountID(ids.New(ids.PrefixAccount)), "Ivy"); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("accepting an admin invite under the rule: %v", err)
	}
	if e.admins() != 2 {
		t.Fatalf("%d admins", e.admins())
	}
}

// A confirmations change is held under the rule: it is a rule op, so its requester's own user never decides it, and
// holding it fails closed until the op is registered.
func TestRuleOpsNameConfirmations(t *testing.T) {
	if !slices.Contains(twoperson.RuleOps(), core.OpSettingsConfirmations) {
		t.Fatal("kelso.settings.confirmations@1 is not a rule op")
	}
	for _, op := range twoperson.OpNames() {
		if !slices.Contains(twoperson.RuleOps(), op) {
			t.Fatalf("%s is not a rule op", op)
		}
	}
}

// heldOps are this package's ops and those that others hold through HoldFor.
var heldOps = append(twoperson.OpNames(), core.OpSettingsConfirmations, core.OpSettingsIdP, core.OpSettingsLimits, core.OpSettingsAccess)

// The approvals table names the ops that need no connection: a held op that is missing there can't be asked for at all.
func TestTheDatabaseTakesEveryHeldOp(t *testing.T) {
	e := newEnv(t)
	e.admin("bea")
	for _, op := range heldOps {
		if a, err := e.tp.HoldFor(e.ctx, e.a, op, map[string]string{"base": "x"}, "A change", []string{"a reason"}); err != nil || a.Op != op {
			t.Errorf("%s: %+v %v", op, a.Op, err)
		}
	}
}

// Holds answers, in the caller's transaction, whether the rule holds a widening now (the workspace settings' raise
// of an approval limit): not with one owner, yes once there is a second, not once the rule is off.
func TestHoldsInTheCallersTransaction(t *testing.T) {
	e := newEnv(t)
	holds := func() bool {
		t.Helper()
		var h bool
		if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) (err error) {
			h, err = e.tp.Holds(e.ctx, q, e.wsp)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return h
	}
	if holds() {
		t.Fatal("held with one owner")
	}
	b, bKey := e.admin("ben")
	if !holds() {
		t.Fatal("not held with two admins")
	}
	_, h, err := e.tp.SetTwoPerson(e.ctx, e.a, twoperson.Off)
	if err != nil || h == nil {
		t.Fatalf("turn off: %v %v", h, err)
	}
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(h.ID); err != nil {
		t.Fatal(err)
	}
	if holds() {
		t.Fatal("held with the rule off")
	}
	if _, err := e.tp.Holds(e.ctx, nil, e.wsp); kelso.CodeOf(err) != problem.Internal {
		t.Fatalf("without a transaction: %v", err)
	}
}

// An owner pins a vendor MCP tool on their own personal connection through the permission settings (kelso mcp pin):
// the activation widens only their connection, with their step-up, so it isn't refused; under the rule it is held
// like any widening, and the run of the approved activation (the owner's request) activates it, naming the
// connection in policy.activated. Another admin can't pin on it.
func TestOwnerPinsOwnPersonalConnection(t *testing.T) {
	e := newEnv(t)
	fx := team.New(t, e.db)
	group := ids.New(ids.PrefixBrokerGroup)
	fx.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $3)`, string(e.wsp), group, group)
	mine := ids.New(ids.PrefixConnection)
	fx.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
		VALUES ($1, $2, 'my-slack', 'slack', 1, $3, 'active', 'local', 'personal', $4)`, string(e.wsp), mine, group, string(e.a.ID))
	base := e.version(strings.Replace(srcNarrow, "github-org: { shortcut: approve-writes } }", "github-org: { shortcut: approve-writes }, my-slack: {} }", 1))
	if _, err := e.activate(e.a, base); err != nil {
		t.Fatal(err)
	}
	b, bKey := e.admin("ben")
	pin := func(p core.Principal) error {
		t.Helper()
		view, err := e.pol.Permissions(e.ctx, e.wsp, nil, "en")
		if err != nil {
			t.Fatal(err)
		}
		var st map[string]any
		if err := json.Unmarshal(view.Settings, &st); err != nil {
			t.Fatal(err)
		}
		st["services"] = map[string]any{mine: map[string]any{"tools": map[string]string{"draft_message": "sha256:" + strings.Repeat("ab", 32)}}}
		raw, _ := json.Marshal(st)
		_, err = e.pol.PutPermissions(core.WithStepUp(core.WithPrincipal(e.ctx, p)), e.wsp, p.ID, raw, nil, view.ETag, true, "en")
		return err
	}
	if err := pin(b); kelso.CodeOf(err) != problem.PersonalConnection {
		t.Fatalf("another admin pins on the owner's personal connection: %v", err)
	}
	h := e.held(pin(e.a), core.OpPolicyActivate)
	if e.active() != base {
		t.Fatal("the held pin is active")
	}
	if h.Bind["owner_widening"] != mine {
		t.Fatalf("the hold binds the connections the owner confirmed: %+v", h.Bind)
	}
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(h.ID); err != nil {
		t.Fatalf("the approved pin: %v", err)
	}
	p, err := e.pol.ActivePolicy(e.ctx, e.wsp)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Pins(core.ConnectionRef{ID: core.ConnectionID(mine)})["draft_message"]) != 32 {
		t.Fatalf("the pin: %v", p.Pins(core.ConnectionRef{ID: core.ConnectionID(mine)}))
	}
	if !slices.ContainsFunc(e.audit.Entries(), func(x core.AuditEntry) bool {
		w, _ := x.Fields["owner_widened"].([]string)
		return x.Event == "policy.activated" && x.Fields["approval"] == string(h.ID) && slices.Equal(w, []string{mine})
	}) {
		t.Fatalf("policy.activated: %+v", e.audit.Entries())
	}
}

// The run of a held activation widens only the personal connections its owner confirmed when it was held (the
// approval binds them): a personal connection of the owner's that the version reaches only since then (created
// while the active version stayed the same) keeps its settings, though the requester is its owner.
func TestHeldOwnerWideningCoversOnlyWhatWasConfirmed(t *testing.T) {
	e := newEnv(t)
	fx := team.New(t, e.db)
	group := ids.New(ids.PrefixBrokerGroup)
	fx.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $3)`, string(e.wsp), group, group)
	addPersonal := func(label string) string {
		id := ids.New(ids.PrefixConnection)
		fx.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
			VALUES ($1, $2, $3, 'slack', 1, $4, 'active', 'local', 'personal', $5)`, string(e.wsp), id, label, group, string(e.a.ID))
		return id
	}
	mine := addPersonal("my-slack")
	narrow := e.version(srcNarrow)
	if _, err := e.activate(e.a, narrow); err != nil {
		t.Fatal(err)
	}
	b, bKey := e.admin("ben")
	view, err := e.pol.Permissions(e.ctx, e.wsp, nil, "en")
	if err != nil {
		t.Fatal(err)
	}
	// A workspace-wide loosening reaches every personal connection that follows the workspace's settings.
	full := json.RawMessage(`{"read":"allow","write":"allow","outward":"allow","high_risk":"allow"}`)
	_, err = e.pol.PutPermissions(core.WithStepUp(core.WithPrincipal(e.ctx, e.a)), e.wsp, e.a.ID, full, nil, view.ETag, true, "en")
	h := e.held(err, core.OpPolicyActivate)
	if h.Bind["owner_widening"] != mine {
		t.Fatalf("bind: %+v", h.Bind)
	}
	later := addPersonal("my-mail")
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.execute(h.ID); err != nil {
		t.Fatal(err)
	}
	keeps := func(con string) any {
		return fx.Scalar(`SELECT count(*) FROM connection_policies WHERE workspace_id = $1 AND connection_id = $2 AND notice IS NOT NULL`, string(e.wsp), con)
	}
	if e.active() == narrow || keeps(mine) != int64(0) || keeps(later) != int64(1) {
		t.Fatalf("active %d; notices of mine %v, of the later one %v", e.active(), keeps(mine), keeps(later))
	}
}

// An approved activation that is refused as it runs changes nothing, and its refusal stays in the log although the
// transaction rolled back and the caller is gone.
func TestRefusedRunIsLogged(t *testing.T) {
	e := newEnv(t)
	fx := team.New(t, e.db)
	narrow := e.version(srcNarrow)
	if _, err := e.activate(e.a, narrow); err != nil {
		t.Fatal(err)
	}
	b, bKey := e.admin("ben")
	_, err := e.activate(e.a, e.version(strings.Replace(srcNarrow, "github-org: { shortcut: approve-writes }",
		"github-org: { shortcut: approve-writes, top_direct: [github.repo.delete] }", 1)))
	h := e.held(err, core.OpPolicyActivate)
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatal(err)
	}
	// The workspace confirms upstream since then, where nothing adds top_direct.
	fx.Exec(`UPDATE workspaces SET settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{confirmations}', '{"method": "upstream"}') WHERE workspace_id = $1`, string(e.wsp))
	was := e.ctx
	ctx, leave := context.WithCancel(was)
	defer leave()
	e.ctx, e.refused = ctx, leave
	err = e.execute(h.ID)
	e.ctx, e.refused = was, nil
	if ctx.Err() == nil {
		t.Fatal("the activation was not refused in its transaction")
	}
	if kelso.CodeOf(err) != problem.ConfirmationMethodMismatch {
		t.Fatalf("the run adds top_direct in the upstream method: %v", err)
	}
	if e.active() != narrow {
		t.Fatalf("active %d", e.active())
	}
	// The change rolled back; the entry of its refusal did not.
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		ws, err := q.GetWorkspace(e.ctx, string(e.wsp))
		if err == nil && (ws.InviteTtlS == nil || *ws.InviteTtlS != refusalMark) {
			t.Error("the refusal's audit entry was rolled back with the change")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// storedRefusals leaves a mark in the transaction that records a refused activation: the log in memory keeps an entry
// whatever becomes of its transaction.
type storedRefusals struct{ *fakes.AuditLog }

const refusalMark = 7200

func (l storedRefusals) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	if e.Event == "policy.activation_refused" {
		if _, err := q.TeamInviteTTLSet(ctx, refusalMark, string(e.Workspace)); err != nil {
			return err
		}
	}
	return l.AuditLog.Append(ctx, q, e)
}
