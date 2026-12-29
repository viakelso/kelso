package authn_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	stdhttptest "net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

const (
	origin = "https://kelso.example.org"
	rpID   = "kelso.example.org"
	host   = "kelso.example.org"
)

// world is one bootstrapped workspace with an authn.Service on real Postgres, a settable clock, the in-memory audit
// log and a soft passkey (the virtual authenticator).
type world struct {
	t      *testing.T
	ctx    context.Context
	store  *store.Store
	idn    *store.Identity
	db     *testkit.DB
	svc    *authn.Service
	clock  *testkit.Clock
	audit  *fakes.AuditLog
	tokens *fakes.TokenService
	dpop   *fakeProofs
	keys   *keys.Manager
	wsp    core.WorkspaceID
	owner  core.UserID
	acct   core.AccountID // the owner's account
	key    *webauthntest.Key
	client core.ClientInfo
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
	// As kelso-gateway init does: the instance record, the workspace, the owner's account and both membership sides.
	res, err := authn.InitInstance(ctx, st, idn, rpID, origin, store.BootstrapParams{WorkspaceName: "Test", Slug: store.DefaultSlug,
		OwnerHandle: "owner", OwnerName: "The Owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	w := &world{
		t: t, ctx: ctx, store: st, idn: idn, db: db, acct: res.Account, clock: clock, keys: km,
		audit: &fakes.AuditLog{}, tokens: &fakes.TokenService{}, dpop: &fakeProofs{}, wsp: res.WorkspaceID, owner: res.OwnerID,
		key: webauthntest.New(origin, rpID, webauthntest.ES256), client: core.ClientInfo{RemoteAddr: "192.0.2.7"},
	}
	testWorkspace = string(res.WorkspaceID)
	w.svc, err = authn.New(w.config(true))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// config is the world's service configuration; unbound allows web sessions without a DPoP key (most tests).
func (w *world) config(unbound bool) authn.Config {
	return authn.Config{Workspace: w.wsp, Store: w.store, Identity: w.idn, Audit: w.audit, DPoP: w.dpop, Keys: w.keys,
		Clock: w.clock, AllowUnboundSessions: unbound}
}

// member makes a new account an active member of the workspace on both sides (the team fixtures), and returns
// the membership's user and the account.
func (w *world) member(handle string, roles ...string) (core.UserID, core.AccountID) {
	w.t.Helper()
	f := team.New(w.t, w.db)
	acc := f.Account(handle)
	return core.UserID(f.Member(string(w.wsp), acc, handle, roles...)), core.AccountID(acc)
}

func (w *world) code() string {
	w.t.Helper()
	c, _, err := w.svc.NewEnrolCode(w.ctx, w.owner)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

// enrol runs the first-run enrolment with key and returns the signed-in session.
func (w *world) enrol(key *webauthntest.Key, o ...webauthntest.Options) (core.SignedIn, error) {
	w.t.Helper()
	opts, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: w.code()}, w.client)
	if err != nil {
		w.t.Fatal(err)
	}
	resp, err := key.Register(opts.PublicKey, o...)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.svc.EnrolComplete(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "mac", Credential: resp}, w.client)
}

func (w *world) mustEnrol() core.SignedIn {
	w.t.Helper()
	s, err := w.enrol(w.key)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func (w *world) signIn(key *webauthntest.Key, o ...webauthntest.Options) (core.SignedIn, error) {
	w.t.Helper()
	opts, err := w.svc.SignInOptions(w.ctx, w.client)
	if err != nil {
		w.t.Fatal(err)
	}
	resp, err := key.Assert(opts.PublicKey, o...)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.svc.SignIn(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, w.client)
}

// request builds a browser request with the session cookie.
func request(method, path, cookie string) *http.Request {
	r := stdhttptest.NewRequest(method, origin+path, nil)
	r.Host = host
	if method != http.MethodGet {
		r.Header.Set("Origin", origin)
	}
	if cookie != "" {
		r.Header.Add("Cookie", core.WebSessionCookie+"="+cookie)
	}
	return r
}

func (w *world) auth(cookie string) (core.Principal, error) {
	return w.svc.Authenticate(w.ctx, request(http.MethodGet, "/v1/me", cookie))
}

// stepUp asks for a step-up bound to the request hashOf made hash for, as p, and answers it with key.
func (w *world) stepUp(p core.Principal, hash [32]byte, key *webauthntest.Key, o ...webauthntest.Options) core.StepUpAssertion {
	w.t.Helper()
	req, ok := requests.Load(hash)
	if !ok {
		w.t.Fatal("stepUp: hash not made by hashOf")
	}
	opts, err := w.svc.StepUpOptions(w.ctx, p, req.(core.StepUpRequest), hash)
	if err != nil {
		w.t.Fatal(err)
	}
	a, err := key.AssertRaw(opts.PublicKey, o...)
	if err != nil {
		w.t.Fatal(err)
	}
	return core.StepUpAssertion{ChallengeID: opts.ChallengeID, CredentialID: a.CredentialID,
		AuthenticatorData: a.AuthenticatorData, ClientDataJSON: a.ClientDataJSON, Signature: a.Signature}
}

func (w *world) events(event string) []core.AuditEntry {
	var out []core.AuditEntry
	for _, e := range w.audit.Entries() {
		if e.Event == event {
			out = append(out, e)
		}
	}
	return out
}

func code(t *testing.T, err error, want problem.Code) {
	t.Helper()
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != want {
		t.Fatalf("err = %v, want %s", err, want)
	}
}

// requests maps the hashes hashOf made to their requests, for stepUp.
var requests sync.Map

// testWorkspace is the workspace of the newest world: the step-up requests of these tests are for it (the hash binds
// the workspace). The tests of this package don't run in parallel.
var testWorkspace string

// adopt is a request that takes a step-up: adopting a connection with label.
func adopt(label string) core.StepUpRequest {
	body, _ := json.Marshal(map[string]string{"label": label, "scope": "shared", "shortcut": "approve-writes"})
	return core.StepUpRequest{Workspace: testWorkspace, Method: http.MethodPost, Route: "/v1/admin/connections/{connection}/adopt",
		Params: map[string]string{"connection": "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, Body: body}
}

// hashOf is the request hash of adopt(label).
func hashOf(label string) [32]byte { return hashReq(adopt(label)) }

// hashReq is the request hash of req, remembered for stepUp.
func hashReq(req core.StepUpRequest) [32]byte {
	h, err := authn.StepUpRequestHash(req)
	if err != nil {
		panic(err)
	}
	requests.Store(h, req)
	return h
}

func dump(v any) string { b, _ := json.Marshal(v); return string(b) }

// fakeProofs stands in for the token service's DPoP verifier: a proof "<jkt>|<nonce>|<method>|<url>" is valid once, and
// only with the server nonce when one is set.
type fakeProofs struct {
	mu    sync.Mutex
	seen  map[string]bool
	nonce string
}

func proof(jkt, nonce, method, url string) string {
	return jkt + "|" + nonce + "|" + method + "|" + url
}

func (f *fakeProofs) VerifyProof(_ context.Context, p, method, url string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := strings.SplitN(p, "|", 4)
	if len(parts) != 4 || parts[2] != method || parts[3] != url || f.seen[p] {
		return "", errors.New("bad proof")
	}
	if f.nonce != "" && parts[1] != f.nonce {
		return "", errors.New("use_dpop_nonce")
	}
	if f.seen == nil {
		f.seen = map[string]bool{}
	}
	f.seen[p] = true
	return parts[0], nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
