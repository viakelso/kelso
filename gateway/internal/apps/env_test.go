package apps_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

const (
	issuer   = "https://kelso.test"
	redirect = "https://board.test/cb"
)

// t0 is where the test clock starts: far ahead of the database's own, which also checks an actor token's expiry.
var t0 = time.Date(2126, 12, 1, 12, 0, 0, 0, time.UTC)

// env is a workspace with the real token service, the registry, child sessions over fake taints, and fake watches and
// subscriptions that record what revocation did.
type env struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	db     *testkit.DB
	clock  *testkit.Clock
	audit  *fakes.AuditLog
	taints *fakes.Taints
	watch  *fakes.Watches
	subs   *fakes.Subscriptions
	reg    *apps.Registry
	svc    *tokens.Service
	wsp    ids.WorkspaceID
	owner  ids.UserID
	conA   core.ConnectionID
	conB   core.ConnectionID
	jwks   *jwksServer
	keyOf  map[string]*tokenstest.Key
	// between, when set, runs once between the two rounds of a grant (tokens.withRefreshIDs).
	between func()
}

// betweenRounds is a locator table that only calls env.between: a grant writes the locator between its two rounds.
type betweenRounds struct{ e *env }

func (b betweenRounds) AddLocator(context.Context, store.LocatorKind, string, ids.WorkspaceID, *time.Time) error {
	if f := b.e.between; f != nil {
		b.e.between = nil
		f()
	}
	return nil
}

func (betweenRounds) ExpireLocator(context.Context, store.LocatorKind, string, ids.WorkspaceID, time.Time) error {
	return nil
}

func (betweenRounds) KeepLocator(context.Context, store.LocatorKind, string, ids.WorkspaceID) error {
	return nil
}

func (betweenRounds) DropLocator(context.Context, store.LocatorKind, string, ids.WorkspaceID) error {
	return nil
}

func (b betweenRounds) Locate(context.Context, store.LocatorKind, string) (ids.WorkspaceID, error) {
	return b.e.wsp, nil
}

func setup(t *testing.T, opts ...func(*tokens.Config)) *env {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	ctx := context.Background()
	st, err := store.Open(ctx, db.AppDSN, store.Options{MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	e := &env{t: t, ctx: ctx, st: st, db: db, clock: testkit.NewClock(t0), audit: &fakes.AuditLog{}, keyOf: map[string]*tokenstest.Key{}}
	e.taints = &fakes.Taints{Clock: e.clock}
	e.watch = &fakes.Watches{Clock: e.clock}
	e.subs = &fakes.Subscriptions{Clock: e.clock}
	km := keys.New(st, fakes.NewKeyWrapper(), keys.WithClock(e.clock.Now))
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Home", OwnerHandle: "alice", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	e.wsp, e.owner = res.WorkspaceID, res.OwnerID
	e.jwks = newJWKSServer(t)
	e.reg, err = apps.New(apps.Config{Tx: st.WithWorkspace, Audit: e.audit, Clock: e.clock, Issuer: issuer,
		Watches: e.watch, Subscriptions: e.subs, Events: e.subs, JWKSClient: e.jwks.srv.Client(),
		Connector: func(id string) bool { return id == "github" || id == "slack" }})
	if err != nil {
		t.Fatal(err)
	}
	children := tokens.NewChildSessions(tokens.ChildConfig{Taints: e.taints, Audit: e.audit, Clock: e.clock})
	cfg := tokens.Config{Issuer: issuer, DisableDPoPNonces: true}
	for _, o := range opts {
		o(&cfg)
	}
	e.svc, err = tokens.New(cfg, tokens.Deps{Store: st, Keys: km,
		Clock: e.clock, Audit: e.audit, StepUp: &fakes.Authenticator{}, Apps: e.reg, Children: children, Locators: betweenRounds{e}})
	if err != nil {
		t.Fatal(err)
	}
	e.conA, e.conB = e.connection("work", "shared", ""), e.connection("chat", "shared", "")
	return e
}

// connection stores an active github connection.
func (e *env) connection(label, scope string, owner ids.UserID) core.ConnectionID {
	e.t.Helper()
	return e.connectionOf("github", label, scope, owner)
}

func (e *env) connectionOf(connector, label, scope string, owner ids.UserID) core.ConnectionID {
	e.t.Helper()
	id := ids.New(ids.PrefixConnection)
	e.q(func(q *store.Queries) error {
		g, err := q.BrokerGroupInsert(e.ctx, store.BrokerGroupInsertParams{WorkspaceID: string(e.wsp),
			ID: ids.New(ids.PrefixBrokerGroup), Name: "g-" + label, Labels: json.RawMessage(`{}`), RequiredAssurance: "none",
			Now: e.clock.Now()})
		if err != nil {
			return err
		}
		var own *string
		if owner != "" {
			s := string(owner)
			own = &s
		}
		_, err = q.ConnectionInsert(e.ctx, store.ConnectionInsertParams{WorkspaceID: string(e.wsp), ID: id, Label: label,
			Connector: connector, ConnectorMajor: 1, Scope: scope, OwnerUserID: own, BrokerGroupID: &g.ID,
			Config: json.RawMessage(`{}`), Status: "active", Health: "ok", Origin: "tunnel", Now: e.clock.Now()})
		return err
	})
	return core.ConnectionID(id)
}

func (e *env) q(fn func(q *store.Queries) error) {
	e.t.Helper()
	if err := e.st.WithWorkspace(e.ctx, e.wsp, fn); err != nil {
		e.t.Fatal(err)
	}
}

// web is a user's web session principal with an admin's scopes.
func (e *env) web(user ids.UserID) core.Principal {
	return core.Principal{Workspace: e.wsp, ID: core.PrincipalID(user), Kind: ids.KindUser, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}}, WebSession: "wss_test", AuthTime: e.clock.Now(),
		Scopes: []string{core.ScopeAdminApps, core.ScopeEventsRead}}
}

func (e *env) stepUp() *core.StepUp {
	return &core.StepUp{Assertion: core.StepUpAssertion{ChallengeID: "chl_test", CredentialID: []byte{1, 2, 3}}}
}

// addUser creates a member.
func (e *env) addUser(handle string) ids.UserID {
	e.t.Helper()
	id := ids.UserID(ids.New(ids.PrefixUser))
	e.q(func(q *store.Queries) error {
		if _, err := q.CreateUser(e.ctx, store.CreateUserParams{WorkspaceID: string(e.wsp), ID: string(id), Handle: handle}); err != nil {
			return err
		}
		r, err := q.GetRoleByName(e.ctx, string(e.wsp), store.RoleMember)
		if err != nil {
			return err
		}
		_, err = q.CreateRoleBinding(e.ctx, store.CreateRoleBindingParams{WorkspaceID: string(e.wsp),
			ID: ids.New(ids.PrefixRoleBinding), UserID: string(id), RoleID: r.ID, Scope: "workspace"})
		return err
	})
	return id
}

// client is a registered app's side: its signing key and its DPoP key.
type client struct {
	e    *env
	app  core.App
	sign *tokenstest.Key
	kid  string
	dpop *tokenstest.Key
	aud  string // assertion audience; default issuer
	// mintTaint is the kelso_session_taint mintAgent sends.
	mintTaint     string
	exchangeTaint string // kelso_session_taint of other
}

func jwksOf(keys map[string]*tokenstest.Key) json.RawMessage {
	var set []map[string]string
	for kid, k := range keys {
		m := maps.Clone(k.JWK())
		m["kid"] = kid
		set = append(set, m)
	}
	b, _ := json.Marshal(map[string]any{"keys": set})
	return b
}

// registration is a valid registration with an inline JWKS of sign under "k1".
func registration(sign *tokenstest.Key, scopes ...string) core.AppRegistration {
	if len(scopes) == 0 {
		scopes = []string{core.ScopeOpsRead, core.ScopeEventsRead}
	}
	return core.AppRegistration{Name: "Board", RedirectURIs: []string{redirect},
		JWKS:   jwksOf(map[string]*tokenstest.Key{"k1": sign}),
		Grants: []string{tokens.GrantAuthorizationCode, tokens.GrantRefreshToken, tokens.GrantTokenExchange},
		Scopes: scopes, Automation: core.AutomationInteractive, MintTaintFloor: core.TaintBase}
}

// register registers an app with reg (or the default registration) and returns its client.
func (e *env) register(reg *core.AppRegistration) *client {
	e.t.Helper()
	c := &client{e: e, sign: tokenstest.NewES256(), kid: "k1", dpop: tokenstest.NewES256(), aud: issuer}
	r := registration(c.sign)
	if reg != nil {
		r = *reg
		if r.JWKSURL == "" {
			r.JWKS = jwksOf(map[string]*tokenstest.Key{"k1": c.sign})
		}
	}
	a, err := e.reg.Register(e.ctx, e.web(e.owner), r, e.stepUp())
	if err != nil {
		e.t.Fatalf("register: %v", err)
	}
	c.app = a
	return c
}

// assertion is a client assertion; mod changes its claims.
func (c *client) assertion(mod func(map[string]any)) string {
	now := c.e.clock.Now()
	cl := map[string]any{"iss": c.app.ClientID, "sub": c.app.ClientID, "aud": c.aud, "jti": tokenstest.Random(),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
	if mod != nil {
		mod(cl)
	}
	return c.sign.Sign(map[string]any{"typ": "JWT", "kid": c.kid}, cl)
}

// authenticate sends an assertion to the token endpoint with a grant the service doesn't know: a valid assertion
// reaches the grant switch (unsupported_grant_type), an invalid one stops at invalid_client.
func (e *env) authenticate(assertion string) string {
	_, err := e.svc.Token(e.ctx, e.wsp, core.TokenRequest{GrantType: "urn:x:none", Method: "POST", URL: issuer + "/oauth2/token",
		ClientAssertionType: tokens.ClientAssertionType, ClientAssertion: assertion})
	return oauthCode(err)
}

// authorize runs the consent decision for user and returns the code and its verifier.
func (c *client) authorize(user ids.UserID, scope string, conns []core.ConnectionID, mod func(*core.AuthorizeRequest)) (string, string, error) {
	v, ch := tokenstest.PKCE()
	req := core.AuthorizeRequest{ResponseType: "code", ClientID: c.app.ClientID, RedirectURI: redirect, CodeChallenge: ch,
		CodeChallengeMethod: "S256", Resource: issuer + "/v1", Scope: scope, State: "s"}
	if mod != nil {
		mod(&req)
	}
	p := c.e.web(user)
	r, err := c.e.svc.DecideAuthorization(c.e.ctx, p, req, core.AuthorizationDecision{Allow: true,
		PasskeyAt: c.e.clock.Now(), Connections: conns})
	if err != nil {
		return "", "", err
	}
	u, err := url.Parse(r.RedirectURI)
	if err != nil {
		return "", "", err
	}
	if e := u.Query().Get("error"); e != "" {
		return "", "", &core.OAuthError{Code: e}
	}
	return u.Query().Get("code"), v, nil
}

func (c *client) tokenReq(r core.TokenRequest, dpop bool) core.TokenRequest {
	r.Method, r.URL = "POST", issuer+"/oauth2/token"
	if dpop {
		r.DPoP = c.dpop.Proof(r.Method, r.URL, tokenstest.ProofOpts{IAT: c.e.clock.Now()})
	}
	r.ClientAssertionType, r.ClientAssertion = tokens.ClientAssertionType, c.assertion(nil)
	return r
}

// redeem redeems a code with a client assertion and a DPoP proof.
func (c *client) redeem(code, verifier string, dpop bool) (core.TokenResult, error) {
	r, err := c.e.svc.Token(c.e.ctx, c.e.wsp, c.tokenReq(core.TokenRequest{GrantType: tokens.GrantAuthorizationCode,
		ClientID: c.app.ClientID, Code: code, CodeVerifier: verifier, RedirectURI: redirect}, dpop))
	if err == nil {
		c.e.keyOf[r.AccessToken] = c.dpop
	}
	return r, err
}

// connect runs the code flow for user and returns the app's tokens. nil conns ticks every connection the consent
// page offers, as a user who leaves them all ticked.
func (c *client) connect(user ids.UserID, scope string, conns []core.ConnectionID) core.TokenResult {
	c.e.t.Helper()
	if conns == nil {
		c.e.q(func(q *store.Queries) error {
			offered, err := tokens.ConsentConnections(c.e.ctx, q, c.e.wsp, core.UserID(user))
			for _, o := range offered {
				conns = append(conns, o.ID)
			}
			return err
		})
	}
	code, v, err := c.authorize(user, scope, conns, nil)
	if err != nil {
		c.e.t.Fatalf("authorize: %v", err)
	}
	r, err := c.redeem(code, v, true)
	if err != nil {
		c.e.t.Fatalf("redeem: %v", err)
	}
	return r
}

func (c *client) refresh(rt string) (core.TokenResult, error) {
	r, err := c.e.svc.Token(c.e.ctx, c.e.wsp, c.tokenReq(core.TokenRequest{GrantType: tokens.GrantRefreshToken,
		RefreshToken: rt}, true))
	if err == nil {
		c.e.keyOf[r.AccessToken] = c.dpop
	}
	return r, err
}

// verify checks an access token at /v1 as the pipeline does.
func (e *env) verify(tok string) (core.Principal, error) {
	return e.verifyAt(tok, "/v1", "/v1/catalog")
}

func (e *env) verifyAt(tok, resource, path string) (core.Principal, error) {
	u := issuer + path
	k := e.keyOf[tok]
	req := core.AccessRequest{Token: tok, Scheme: "DPoP", Method: "GET", URL: u, Resource: resource}
	if k != nil {
		req.DPoP = k.Proof("GET", u, tokenstest.ProofOpts{AccessToken: tok, IAT: e.clock.Now()})
	}
	return e.svc.VerifyAccess(e.ctx, req)
}

func (e *env) mustVerify(tok string) core.Principal {
	e.t.Helper()
	p, err := e.verify(tok)
	if err != nil {
		e.t.Fatalf("verify: %v", err)
	}
	return p
}

// mintAgent registers an agent under p and exchanges subject for its token, as the app does (with its client
// assertion), with the given session and taint references.
func (c *client) mintAgent(p core.Principal, subject, session, taintFrom string) (core.TokenResult, *tokenstest.Key, error) {
	ak := tokenstest.NewES256()
	a, err := c.e.svc.CreateAgent(c.e.ctx, p, "helper-"+tokenstest.Random()[:6], ak.JKT())
	if err != nil {
		return core.TokenResult{}, nil, err
	}
	req := core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: subject,
		SubjectTokenType: tokens.TokenTypeAccess, ClientID: c.app.ClientID,
		ActorToken:     ak.ActorToken(string(a.ID), issuer+"/oauth2/token", c.e.clock.Now(), 30*time.Second),
		ActorTokenType: tokens.TokenTypeJWT, Resource: issuer + "/v1", KelsoSession: session, KelsoTaintFrom: taintFrom,
		KelsoSessionTaint: c.mintTaint}
	req.Method, req.URL = "POST", issuer+"/oauth2/token"
	req.ClientAssertionType, req.ClientAssertion = tokens.ClientAssertionType, c.assertion(nil)
	req.DPoP = c.dpop.Proof(req.Method, req.URL, tokenstest.ProofOpts{AccessToken: subject, IAT: c.e.clock.Now()})
	r, err := c.e.svc.Token(c.e.ctx, c.e.wsp, req)
	if err == nil {
		c.e.keyOf[r.AccessToken] = ak
	}
	return r, ak, err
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

func code(err error) problem.Code {
	if err == nil {
		return ""
	}
	return kelso.CodeOf(err)
}

func (e *env) events(name string) []core.AuditEntry {
	var out []core.AuditEntry
	for _, a := range e.audit.Entries() {
		if a.Event == name {
			out = append(out, a)
		}
	}
	return out
}

// jwksServer serves a key set over TLS on loopback and counts fetches.
type jwksServer struct {
	srv     *httptest.Server
	mu      sync.Mutex
	body    json.RawMessage
	hold    chan struct{} // when set, a fetch waits until it is closed
	fetches atomic.Int32
}

func newJWKSServer(t *testing.T) *jwksServer {
	j := &jwksServer{}
	j.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		j.fetches.Add(1)
		j.mu.Lock()
		b, hold := j.body, j.hold
		j.mu.Unlock()
		if hold != nil {
			<-hold
		}
		if b == nil {
			http.NotFound(w, nil)
			return
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_, _ = w.Write(b)
	}))
	t.Cleanup(j.srv.Close)
	return j
}

func (j *jwksServer) set(b json.RawMessage) {
	j.mu.Lock()
	j.body = b
	j.mu.Unlock()
}

// url is the server's JWKS URL in netguard's normalised form.
func (j *jwksServer) url() string { return j.srv.URL + "/jwks" }

type storeQueries = store.Queries

// clearAutomation writes an app record as it would be from before the attestation existed: automation NULL.
func clearAutomation(e *env, q *store.Queries, app core.AppID) error {
	g, err := q.AppGet(e.ctx, string(e.wsp), string(app))
	if err != nil {
		return err
	}
	c := g.OauthClient
	return q.AppUpdateClient(e.ctx, store.AppUpdateClientParams{WorkspaceID: c.WorkspaceID, AppID: c.AppID, Jwks: c.Jwks,
		JwksUrl: c.JwksUrl, Grants: c.Grants, Scopes: c.Scopes, MaxLevel: c.MaxLevel, Automation: nil,
		MintTaintFloor: c.MintTaintFloor, ChangedBy: c.ChangedBy, UpdatedAt: e.clock.Now()})
}

// pass lets d go by, for the gateway's clock and for the database's, which says when a family ends.
func (e *env) pass(d time.Duration) {
	e.t.Helper()
	e.clock.Advance(d)
	storetest.PassTime(e.t, e.db, d)
}

// used is a use of the access now.
func (e *env) used(access core.FamilyID) {
	e.t.Helper()
	storetest.SetLastUse(e.t, e.db, string(access), 0, 86400)
}
