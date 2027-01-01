package tokens_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

const issuer = "https://kelso.test"

// t0 is where the test clock starts: far ahead of the database's own, which also checks an actor token's expiry.
var t0 = time.Date(2126, 12, 1, 12, 0, 0, 0, time.UTC)

type env struct {
	t       *testing.T
	ctx     context.Context
	st      *store.Store
	idn     *store.Identity
	db      *testkit.DB
	kw      *fakes.KeyWrapper
	clock   *testkit.Clock
	keys    *keys.Manager
	svc     *tokens.Service
	audit   *fakes.AuditLog
	stepUp  *fakes.Authenticator
	wsp     ids.WorkspaceID
	owner   ids.UserID
	issued  []string                   // every secret handed out, for the leak checks
	keyOf   map[string]*tokenstest.Key // the DPoP key each access token is bound to
	devices map[string]bool            // user+jkt signed in as a device (signedIn)
	restart func()                     // replaces svc with a new process's service on the same database
}

func setup(t *testing.T, mod ...func(*tokens.Config)) *env {
	t.Helper()
	return setupDeps(t, nil, mod...)
}

// setupDeps is setup with the optional collaborators set by dm.
func setupDeps(t *testing.T, dm func(*tokens.Deps), mod ...func(*tokens.Config)) *env {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	ctx := context.Background()
	st, err := store.Open(ctx, db.AppDSN, store.Options{MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	e := &env{t: t, ctx: ctx, st: st, db: db, kw: fakes.NewKeyWrapper(), clock: testkit.NewClock(t0), audit: &fakes.AuditLog{}, stepUp: &fakes.Authenticator{},
		keyOf: map[string]*tokenstest.Key{}}
	e.keys = keys.New(st, e.kw, keys.WithClock(e.clock.Now))
	res, err := st.Bootstrap(ctx, store.BootstrapParams{
		WorkspaceName: "Home", OwnerHandle: "alice", Provision: e.keys.Provision,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.wsp, e.owner = res.WorkspaceID, res.OwnerID
	cfg := tokens.Config{Issuer: issuer, DisableDPoPNonces: true}
	for _, m := range mod {
		m(&cfg)
	}
	// The real identity side, so that every grant of these tests writes its locators as in production: a build with -race
	// panics on one written while the grant's transaction is open.
	if e.idn, err = store.OpenIdentity(ctx, db.IdentityDSN, db.IdentitySchema, store.Options{MaxConns: 4}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.idn.Close)
	deps := tokens.Deps{Policies: policy.NewStore(policy.StoreConfig{WithWorkspace: st.WithWorkspace, Clock: e.clock}), Store: st, Keys: e.keys, Clock: e.clock, Audit: e.audit, StepUp: e.stepUp, Locators: e.idn}
	if dm != nil {
		dm(&deps)
	}
	e.restart = func() {
		t.Helper()
		if e.svc, err = tokens.New(cfg, deps); err != nil {
			t.Fatal(err)
		}
	}
	e.restart()
	return e
}

// addUser creates another active user of the workspace (as kelso_app, through the store), bound workspace-wide to
// roles (member when none are named).
func (e *env) addUser(handle string, roles ...string) ids.UserID {
	e.t.Helper()
	if len(roles) == 0 {
		roles = []string{store.RoleMember}
	}
	id := ids.UserID(ids.New(ids.PrefixUser))
	err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		if _, err := q.CreateUser(e.ctx, store.CreateUserParams{WorkspaceID: string(e.wsp), ID: string(id), Handle: handle}); err != nil {
			return err
		}
		for _, name := range roles {
			r, err := q.GetRoleByName(e.ctx, string(e.wsp), name)
			if err != nil {
				return err
			}
			if _, err := q.CreateRoleBinding(e.ctx, store.CreateRoleBindingParams{WorkspaceID: string(e.wsp),
				ID: ids.New(ids.PrefixRoleBinding), UserID: string(id), RoleID: r.ID, Scope: "workspace"}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// web is a user's web-session principal, as ID's Authenticator returns it.
func (e *env) web(user ids.UserID) core.Principal {
	return core.Principal{
		Workspace: e.wsp, ID: core.PrincipalID(user), Kind: ids.KindUser, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}}, WebSession: "wss_test", AuthTime: e.clock.Now(),
	}
}

func (e *env) proof(k *tokenstest.Key, method, url string, o tokenstest.ProofOpts) string {
	if o.IAT.IsZero() {
		o.IAT = e.clock.Now()
	}
	return k.Proof(method, url, o)
}

func (e *env) tokenReq(k *tokenstest.Key, r core.TokenRequest) core.TokenRequest {
	r.Method, r.URL = "POST", issuer+"/oauth2/token"
	if k != nil {
		r.DPoP = e.proof(k, r.Method, r.URL, tokenstest.ProofOpts{})
	}
	return r
}

func (e *env) keep(r core.TokenResult) core.TokenResult {
	e.issued = append(e.issued, r.AccessToken)
	if r.RefreshToken != "" {
		e.issued = append(e.issued, r.RefreshToken)
	}
	return r
}

// startDevice runs the start of the device flow with key k.
func (e *env) startDevice(k *tokenstest.Key, scope string) core.DeviceAuthorizationGrant {
	e.t.Helper()
	url := issuer + "/oauth2/device_authorization"
	g, err := e.svc.DeviceAuthorization(e.ctx, e.wsp, core.DeviceAuthorizationRequest{
		ClientID: "kelso-cli", Scope: scope, DPoP: e.proof(k, "POST", url, tokenstest.ProofOpts{}), Method: "POST", URL: url,
		ClientAddr: "192.0.2.10",
	})
	if err != nil {
		e.t.Fatal(err)
	}
	e.issued = append(e.issued, g.DeviceCode)
	return g
}

func (e *env) approve(user ids.UserID, userCode string) error {
	_, err := e.svc.DecideDeviceAuthorization(e.ctx, e.web(user), userCode, core.DeviceDecision{
		Verdict: "approve", DeviceName: "laptop", StepUp: &core.StepUpAssertion{ChallengeID: "cch_test"},
	})
	return err
}

func (e *env) poll(k *tokenstest.Key, deviceCode string) (core.TokenResult, error) {
	r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantDeviceCode, ClientID: "kelso-cli", DeviceCode: deviceCode}))
	if err == nil {
		e.keep(r)
		e.keyOf[r.AccessToken] = k
	}
	return r, err
}

// login runs the whole device flow for user and returns the device's tokens.
func (e *env) login(user ids.UserID, k *tokenstest.Key, scope string) core.TokenResult {
	e.t.Helper()
	g := e.startDevice(k, scope)
	if err := e.approve(user, g.UserCode); err != nil {
		e.t.Fatal(err)
	}
	r, err := e.poll(k, g.DeviceCode)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// verify checks an access token at resource the way the pipeline does.
func (e *env) verify(tok string, k *tokenstest.Key, resource string) (core.Principal, error) {
	url := issuer + resource + "/catalog"
	req := core.AccessRequest{Token: tok, Scheme: "Bearer", Method: "GET", URL: url, Resource: resource}
	if k != nil {
		req.Scheme = "DPoP"
		req.DPoP = e.proof(k, "GET", url, tokenstest.ProofOpts{AccessToken: tok})
	}
	return e.svc.VerifyAccess(e.ctx, req)
}

func (e *env) mustVerify(tok string, k *tokenstest.Key) core.Principal {
	e.t.Helper()
	p, err := e.verify(tok, k, "/v1")
	if err != nil {
		e.t.Fatalf("verify: %v", err)
	}
	return p
}

// agent registers an agent under p with a fresh key.
func (e *env) agent(p core.Principal, name string) (core.AgentRecord, *tokenstest.Key) {
	e.t.Helper()
	k := tokenstest.NewES256()
	a, err := e.svc.CreateAgent(e.ctx, p, name, k.JKT())
	if err != nil {
		e.t.Fatal(err)
	}
	return a, k
}

type exch struct {
	scope, constraints, session, taint string
	taintFrom                          string
	proofKey                           *tokenstest.Key // default: the subject token's key (the agent key for a bearer subject)
	actorKey                           *tokenstest.Key // default: the agent key
	clientID, assertion                string          // a registered app's client and its client assertion
}

// exchange runs token exchange as kelso's CLI does: the DPoP proof by the subject token's key with ath over the
// subject token, the actor token by the agent's key.
func (e *env) exchange(subject string, a core.AgentRecord, k *tokenstest.Key, x exch) (core.TokenResult, error) {
	pk, ak, ath := k, k, ""
	if sk := e.keyOf[subject]; sk != nil {
		pk, ath = sk, subject
	}
	if x.proofKey != nil {
		pk = x.proofKey
	}
	if x.actorKey != nil {
		ak = x.actorKey
	}
	req := e.tokenReq(nil, core.TokenRequest{
		GrantType: tokens.GrantTokenExchange, SubjectToken: subject, SubjectTokenType: tokens.TokenTypeAccess,
		ActorToken:     ak.ActorToken(string(a.ID), issuer+"/oauth2/token", e.clock.Now(), 30*time.Second),
		ActorTokenType: tokens.TokenTypeJWT, Resource: issuer + "/v1", Scope: x.scope,
		KelsoConstraints: x.constraints, KelsoSession: x.session, KelsoSessionTaint: x.taint,
		KelsoTaintFrom: x.taintFrom, ClientID: x.clientID,
	})
	if x.assertion != "" {
		req.ClientAssertionType, req.ClientAssertion = assertionType, x.assertion
	}
	req.DPoP = e.proof(pk, req.Method, req.URL, tokenstest.ProofOpts{AccessToken: ath})
	r, err := e.svc.Token(e.ctx, e.wsp, req)
	if err == nil {
		e.keep(r)
		e.keyOf[r.AccessToken] = ak
	}
	return r, err
}

func (e *env) mustExchange(subject string, a core.AgentRecord, k *tokenstest.Key, x exch) core.TokenResult {
	e.t.Helper()
	r, err := e.exchange(subject, a, k, x)
	if err != nil {
		e.t.Fatalf("exchange: %v", err)
	}
	return r
}

func oauthCode(err error) string {
	var oe *core.OAuthError
	if errors.As(err, &oe) {
		return oe.Code
	}
	if err == nil {
		return ""
	}
	return "not-oauth: " + err.Error()
}

func oauthDesc(err error) string {
	var oe *core.OAuthError
	if errors.As(err, &oe) {
		return oe.Description
	}
	return ""
}

func code(err error) problem.Code {
	if err == nil {
		return ""
	}
	return kelso.CodeOf(err)
}

// noLeaks asserts that no secret handed out appears in an audit entry or in err.
func (e *env) noLeaks(errs ...error) {
	e.t.Helper()
	b, _ := json.Marshal(e.audit.Entries())
	all := string(b)
	for _, err := range errs {
		if err != nil {
			all += err.Error()
		}
	}
	for _, s := range e.issued {
		if s != "" && strings.Contains(all, s) {
			e.t.Fatalf("a secret leaked into the audit log or an error")
		}
		// Also the secret part of opaque tokens.
		if i := strings.LastIndexByte(s, '_'); strings.HasPrefix(s, "kelso_") && i > 0 && strings.Contains(all, s[i+1:]) {
			e.t.Fatalf("a refresh secret leaked")
		}
	}
}

func b64dec(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// pass lets d go by, for the gateway's clock and for the database's, which says when a family ends.
func (e *env) pass(d time.Duration) {
	e.t.Helper()
	e.clock.Advance(d)
	storetest.PassTime(e.t, e.db, d)
}
