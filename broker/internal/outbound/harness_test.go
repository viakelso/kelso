package outbound_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/store/storetest"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

const (
	workspace = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	group     = "bgr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	usrA      = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	agent     = "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	// managingApp manages the workspace of newWorldHost.
	managingApp = "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	// redirectURI is the gateway callback the test apps use.
	redirectURI = "https://kelso.example.org/oauth/callback"
)

// world is a broker without a tunnel: the real store, state, outbound, OAuth manager, leak scan and executor, with
// the services played by conformance/fakes.
type world struct {
	t            *testing.T
	ctx          context.Context
	env          *fakes.Env
	st           *store.Store
	state        *state.State
	out          *outbound.Outbound
	oauth        *oauth.Manager
	exec         *verify.Executor
	gk           cose.Ed25519Signer
	brokerID     string
	brokerPK     ed25519.PublicKey
	brokerSigner cose.Ed25519Signer
	storeOptions store.Options
	limits       *store.Limits
}

// manifests are the fakes' test manifests; the google one asks for the authorize parameters the real one does.
func manifests(t *testing.T) *state.Manifests {
	t.Helper()
	var src []state.ManifestSource
	for _, id := range fakes.ManifestIDs {
		m, err := fakes.Manifest(id)
		if err != nil {
			t.Fatal(err)
		}
		if id == fakes.ServiceGoogle {
			m.Auth.Variants[0].OAuth.AuthorizeParams = map[string]string{"access_type": "offline", "prompt": "consent",
				"redirect_uri": "https://evil.example/cb", "include_granted_scopes": "true"}
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, state.ManifestSource{JSON: b})
	}
	ms, err := state.NewManifests(src)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// dialer resolves every fake host to loopback (allowed for those hosts only) and connects to the fakes' listener.
func dialer(env *fakes.Env, resolve netguard.StaticResolver) *netguard.Dialer {
	if resolve == nil {
		resolve = netguard.StaticResolver{}
		for _, h := range fakes.Hosts {
			resolve[h] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
	}
	return &netguard.Dialer{Resolver: resolve, AllowPrivate: fakes.Hosts,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, env.Addr)
		}}
}

type option func(*outbound.Config)

func newWorld(t *testing.T, opts ...option) *world {
	t.Helper()
	return newWorldManifests(t, manifests(t), opts...)
}

// newWorldManifests is newWorld with the broker's manifests ms (state.EmbeddedManifests: the first-party ones).
func newWorldManifests(t *testing.T, ms *state.Manifests, opts ...option) *world {
	t.Helper()
	return newWorldClock(t, ms, nil, opts...)
}

// newWorldClock is newWorldManifests with the OAuth manager's clock now (nil: the real one).
func newWorldClock(t *testing.T, ms *state.Manifests, now func() time.Time, opts ...option) *world {
	t.Helper()
	return newWorldStore(t, ms, now, false, opts...)
}

// newWorldStore is newWorldClock with the store of a broker pool, if managed.
func newWorldStore(t *testing.T, ms *state.Manifests, now func() time.Time, managed bool, opts ...option) *world {
	t.Helper()
	return newWorldHost(t, ms, now, managed, nil, opts...)
}

// newWorldHost is newWorldStore for a workspace that the app managingApp manages, whose host keeps the OAuth apps that host makes
// with the keys of the pool.
func newWorldHost(t *testing.T, ms *state.Manifests, now func() time.Time, managed bool, host func(keywrap.KeyWrapper) oauth.HostApps, opts ...option) *world {
	return newWorldHostSealing(t, ms, now, managed, host, nil, opts...)
}

func newWorldHostSealing(t *testing.T, ms *state.Manifests, now func() time.Time, managed bool, host func(keywrap.KeyWrapper) oauth.HostApps, sealing hpke.Opener, opts ...option) *world {
	return newWorldHostSealingConfig(t, ms, now, managed, host, sealing, nil, opts...)
}

func newWorldHostSealingConfig(t *testing.T, ms *state.Manifests, now func() time.Time, managed bool, host func(keywrap.KeyWrapper) oauth.HostApps, sealing hpke.Opener, setup func(*state.Config) verify.Mail, opts ...option) *world {
	t.Helper()
	ctx := context.Background()
	env := fakes.Start(t)
	dir := t.TempDir()
	kp := filepath.Join(dir, "keyring")
	if err := localfile.Create(kp); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	so := store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr, Workspace: workspace, BrokerGroup: group, Managed: managed, Now: now}
	var apps oauth.HostApps
	if host != nil {
		apps = host(kr)
		so.Create, so.Enrolment = true, &store.Enrolment{ID: "enr_1", Pool: "brk_pool", Broker: "brk_store", App: managingApp, KeySpace: store.NewKeySpace()}
	}
	st, err := store.Open(ctx, so)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if host != nil {
		if err := st.CatchUp(ctx, store.Standing{}, false); err != nil {
			t.Fatal(err)
		}
	}
	cfg := outbound.Config{Dialer: dialer(env, nil), RootCAs: env.CA.Pool, UserAgent: "kelso-broker/test", Now: now, Apps: apps}
	for _, o := range opts {
		o(&cfg)
	}
	out, err := outbound.New(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(out.CloseIdle)
	idPub, idPriv, _ := ed25519.GenerateKey(rand.Reader)
	brk := grant.BrokerID(idPub)
	idSigner := cose.Ed25519Signer{Kid: brk, Priv: idPriv}
	limits := storetest.Limits(t, st, kr)
	stateConfig := state.Config{Store: st, Manifests: ms, Workspace: workspace, BrokerID: brk,
		Now: now, Prober: out, Sealing: sealing, Signer: idSigner, Limits: limits}
	var mail verify.Mail
	if setup != nil {
		mail = setup(&stateConfig)
	}
	s, err := state.New(ctx, stateConfig)
	if err != nil {
		t.Fatal(err)
	}
	om, err := oauth.New(oauth.Config{State: s, BrokerID: brk, RedirectURI: redirectURI, HTTP: outbound.Client(cfg),
		UserAgent: cfg.UserAgent, Now: now, Apps: apps})
	if err != nil {
		t.Fatal(err)
	}
	out.SetRefresher(om)
	out.SetPermits(s)
	s.SetRenewer(om.Prepare)
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	gk := cose.Ed25519Signer{Kid: "gk_1", Priv: gpriv}
	ks := grant.Keyset{V: 1, Wsp: workspace, Seq: 1, Iat: uint64(time.Now().Add(-time.Hour).Unix()),
		Keys: []grant.KeysetKey{{Kid: gk.Kid, Alg: grant.AlgEd25519, Pub: gpub}}}
	rl, err := receipts.New(st, idSigner, receipts.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ex, err := verify.New(verify.Config{BrokerID: brk, Workspace: workspace, Boot: time.Now().Add(-time.Minute),
		Keys: verify.StaticKeys(ks), State: s, Limiter: ceiling.NewLimiter(time.Now, 32), Outbound: out,
		Scanner: leakscan.Scanner{}, Credentials: om, Receipts: rl, Mail: mail})
	if err != nil {
		t.Fatal(err)
	}
	return &world{t: t, ctx: ctx, env: env, st: st, state: s, out: out, oauth: om, exec: ex, gk: gk, brokerID: brk,
		brokerPK: idPub, brokerSigner: idSigner, storeOptions: so, limits: limits}
}

var wide = brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"*"}, Raw: brokerlocal.TierAllow,
	MCP: brokerlocal.TierDeny, Rate: brokerlocal.Rate{RPS: 1000, Burst: 1000, Concurrency: 100}}

// connection adds a connection locally with a wide ceiling.
func (w *world) connection(connector string, shared bool) string {
	w.t.Helper()
	c := wide
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: connector, Major: 1, Ceiling: &c,
		AllowSharedAccount: shared})
	if err != nil {
		w.t.Fatal(err)
	}
	return rec.ID
}

// token stores a pasted token locally (identity probe included).
func (w *world) token(con, secret string, scopes ...string) (state.Committed, error) {
	return w.state.LocalSetCredential(w.ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotDefault,
		Kind: store.KindToken, Secret: []byte(secret), Scopes: scopes})
}

// app stores the OAuth app of a fake client in the connection's app slot.
func (w *world) app(con string, c fakes.Client) {
	w.t.Helper()
	if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotApp,
		Kind: store.KindApp, Secret: []byte(c.Secret), ClientID: c.ID}); err != nil {
		w.t.Fatal(err)
	}
}

// consent plays the browser: it follows the authorization URL at the fake server and returns the code and state the
// redirect carries.
func (w *world) consent(authorizeURL string) (code, st string) {
	w.t.Helper()
	req, _ := http.NewRequestWithContext(w.ctx, http.MethodGet, authorizeURL, nil)
	resp, err := w.env.Client().Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		w.t.Fatalf("authorize answered %d without a redirect", resp.StatusCode)
	}
	if e := loc.Query().Get("error"); e != "" {
		w.t.Fatalf("authorize refused: %s %s", e, loc.Query().Get("error_description"))
	}
	return loc.Query().Get("code"), loc.Query().Get("state")
}

// connectOAuth runs begin, consent and complete for a GitHub connection.
func (w *world) connectOAuth(con string) state.Committed {
	w.t.Helper()
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		w.t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	c, err := w.oauth.Complete(w.ctx, con, "", st, code, "")
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

type httpReq struct {
	method, url string
	header      http.Header
	body        []byte
}

func (w *world) grantFor(con, op string, r httpReq, kind string, eff ...grant.Effect) []byte {
	w.t.Helper()
	rh, err := grant.RequestHash(r.method, r.url, r.header, r.body)
	if err != nil {
		w.t.Fatal(err)
	}
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	ch, _ := grant.ChainHash(usrA, agent)
	now := uint64(time.Now().Unix())
	if eff == nil {
		eff = []grant.Effect{}
	}
	g := grant.Grant{V: 1, Kid: w.gk.Kid, Iss: "https://kelso.example.org", Aud: w.brokerID, Wsp: workspace, Gid: gid,
		Iat: now, Exp: now + 60, Call: "call_1", Con: con,
		Act:   grant.Action{K: grant.ActionHTTP, Op: op, Slot: brokerlocal.SlotDefault, RH: rh},
		Cls:   grant.Class{Kind: kind, Eff: eff, Crit: slices.ContainsFunc(eff, func(e grant.Effect) bool { return slices.Contains(manifest.CriticalEffects, string(e)) })},
		Chain: grant.Chain{Root: usrA, Leaf: agent, H: ch},
		Dec:   grant.Decision{Out: "allow", PV: bytes.Repeat([]byte{7}, 32), Rules: []string{}}}
	b, err := grant.Sign(w.ctx, w.gk, g)
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

func (w *world) call(con, op string, r httpReq, kind string, eff ...grant.Effect) verify.Result {
	w.t.Helper()
	hr := &brokerv1.HttpRequest{Method: r.method, Url: r.url, BodySize: uint64(len(r.body))}
	for k, vs := range r.header {
		for _, v := range vs {
			hr.Headers = append(hr.Headers, &brokerv1.Header{Name: k, Value: v})
		}
	}
	return w.exec.Exec(w.ctx, &brokerv1.ExecRequest{ExecId: "x", Grant: w.grantFor(con, op, r, kind, eff...),
		Action: &brokerv1.ExecRequest_Http{Http: hr}}, r.body)
}

func issueGet() httpReq {
	return httpReq{method: http.MethodGet, url: "https://api.github.com/repos/kelso-test/widgets/issues/1",
		header: http.Header{"Accept": {"application/json"}, "X-Not-Allowed": {"dropped"}}}
}

func commentCreate() httpReq {
	return httpReq{method: http.MethodPost, url: "https://api.github.com/repos/kelso-test/widgets/issues/1/comments",
		header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`{"body":"hello"}`)}
}

func (w *world) get(con string) verify.Result {
	return w.call(con, "github.issue.get@1", issueGet(), "read")
}

func (w *world) comment(con string) verify.Result {
	return w.call(con, "github.issue.comment.create@1", commentCreate(), "write", grant.EffectOutward)
}

func expect(t *testing.T, r verify.Result, st brokerv1.ExecResult_Status, code string) {
	t.Helper()
	if r.Frame.GetStatus() != st || r.Frame.GetRefusal() != code {
		t.Fatalf("result %s/%q, want %s/%q", r.Frame.GetStatus(), r.Frame.GetRefusal(), st, code)
	}
}

// receipt decodes the result's receipt.
func (w *world) receipt(r verify.Result) grant.Receipt {
	w.t.Helper()
	rc, err := grant.VerifyReceipt(r.Frame.GetReceipt(), w.brokerPK)
	if err != nil {
		w.t.Fatalf("receipt: %v", err)
	}
	return rc
}

// anybody lets everybody use every credential, for a test that has a store but no state.
type anybody struct{}

func (anybody) Permit(store.Credential, []string, appuse.Use) error { return nil }

func (anybody) PermitSlot(context.Context, string, string, []string, appuse.Use) error { return nil }
