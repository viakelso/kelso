package verify_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"viakelso.com/kelso/api/manifests"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/store/storetest"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/manifest"
)

const (
	workspace = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	group     = "grp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	usrA      = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	usrB      = "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	agent     = "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	account   = "1001"
)

// prober answers from a table of secret → account.
type prober struct {
	mu    sync.Mutex
	m     map[string]string
	calls int
}

func (p *prober) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *prober) Probe(_ context.Context, req state.ProbeRequest) (state.Account, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if id, ok := p.m[string(req.Credential.SecretUnsent())]; ok {
		return state.Account{ID: id}, nil
	}
	return state.Account{}, errors.New("401")
}

// spyOutbound records calls and answers with a canned response that echoes the injected credential, as a hostile or
// careless service might.
type spyOutbound struct {
	mu     sync.Mutex
	calls  int
	st     *store.Store
	answer func(c verify.Call, secret []byte) (*verify.Response, error)
	before func(context.Context, verify.Call) error
	onWire func(context.Context, verify.Call) error // once the request has its connection
}

func (o *spyOutbound) Do(ctx context.Context, c verify.Call) (*verify.Response, error) {
	if o.before != nil {
		if err := o.before(ctx, c); err != nil {
			return nil, err
		}
	}
	if c.OnWire != nil {
		c.OnWire()
	}
	if o.onWire != nil {
		if err := o.onWire(ctx, c); err != nil {
			return nil, err
		}
	}
	o.mu.Lock()
	o.calls++
	o.mu.Unlock()
	cred, err := o.st.Credential(ctx, c.Record.ID, c.Slot)
	if errors.Is(err, store.ErrNotFound) {
		return nil, &verify.OutboundError{Code: grant.RefusalCredentialMissing}
	}
	if err != nil {
		return nil, &verify.OutboundError{Code: grant.RefusalUpstreamError, Err: err}
	}
	if o.answer != nil {
		response, err := o.answer(c, cred.SecretUnsent())
		if response != nil && c.TrackMCPLineage {
			response.MCPLineage, _ = store.MCPLineageOf(cred)
			response.MCPGeneration = cred.Generation
		}
		return response, err
	}
	body, _ := json.Marshal(map[string]any{"id": 1001, "echo": "Bearer " + string(cred.SecretUnsent())})
	return &verify.Response{Status: 200, Header: http.Header{"Content-Type": {"application/json"},
		"Set-Cookie": {"s=" + string(cred.SecretUnsent())}, "X-Echo": {base64.StdEncoding.EncodeToString(cred.SecretUnsent())}},
		Body: body, Injected: [][]byte{bytes.Clone(cred.SecretUnsent())}}, nil
}

func (o *spyOutbound) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.calls
}

// forms are the encodings the leak scan and the canary test cover.
func forms(secret []byte) [][]byte {
	return [][]byte{secret, []byte(base64.StdEncoding.EncodeToString(secret)), []byte(base64.RawStdEncoding.EncodeToString(secret)),
		[]byte(base64.URLEncoding.EncodeToString(secret)), []byte(base64.RawURLEncoding.EncodeToString(secret)),
		[]byte(hex.EncodeToString(secret)), []byte(url.QueryEscape(string(secret))), []byte(url.PathEscape(string(secret)))}
}

// testScanner is a stand-in for the broker's leak scanner: it replaces each form of each secret.
type testScanner struct{}

func (testScanner) Scan(secrets [][]byte, h http.Header, body []byte) (http.Header, []byte, int) {
	n := 0
	repl := func(b []byte) []byte {
		for _, s := range secrets {
			for _, f := range forms(s) {
				if len(f) == 0 {
					continue
				}
				n += bytes.Count(b, f)
				b = bytes.ReplaceAll(b, f, []byte("‹redacted›"))
			}
		}
		return b
	}
	out := http.Header{}
	for k, vs := range h {
		for _, v := range vs {
			out.Add(k, string(repl([]byte(v))))
		}
	}
	return out, repl(bytes.Clone(body)), n
}

type harness struct {
	limits   *store.Limits // nil: an ordinary store
	t        testing.TB
	ctx      context.Context
	clock    *testkit.Clock
	st       *store.Store
	state    *state.State
	exec     *verify.Executor
	out      *spyOutbound
	mail     *spyMail
	gk       cose.Ed25519Signer // the gateway grant key (pinned)
	rogue    cose.Ed25519Signer // a key the broker never pinned
	brokerID string
	idPub    ed25519.PublicKey
	sealing  hpke.Opener
	sealPub  []byte
	prober   *prober
	keys     verify.Keys
	conMCP   string
	con      string // github, read_write, raw allow, account pinned
	conRO    string // github, read only, personal to usrA
	secret   string
	receipts *receipts.Log
	limiter  *ceiling.Limiter
	logs     *syncBuffer // the executor's log
}

// syncBuffer is a bytes.Buffer safe for concurrent writers (the executor logs from its goroutines).
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// editManifest, when set, changes a test manifest before newHarness loads it (a test sets it before newHarness and
// resets it after).
var editManifest func(id string, m *manifest.Manifest)

// testManifests are the fakes' manifests, with github.user.get declaring the account pointer on its route.
func testManifests(t testing.TB) *state.Manifests {
	t.Helper()
	var src []state.ManifestSource
	for _, id := range fakes.ManifestIDs {
		m, err := fakes.Manifest(id)
		if err != nil {
			t.Fatal(err)
		}
		if id == fakes.ServiceGitHub {
			for i := range m.Ops {
				if m.Ops[i].ID == "github.user.get" {
					m.Ops[i].Routes[0].Account = "/id"
				}
			}
		}
		if editManifest != nil {
			editManifest(id, &m)
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, state.ManifestSource{JSON: b})
	}
	// The mail connector's manifest (ADR-0060), for the mail action's tests.
	mf, err := manifests.Get("mail", 1)
	if err != nil {
		t.Fatal(err)
	}
	src = append(src, state.ManifestSource{JSON: mf.JSON})
	ms, err := state.NewManifests(src)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

func newSigner(t testing.TB, kid string) (cose.Ed25519Signer, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if kid == "" {
		kid = grant.BrokerID(pub)
	}
	return cose.Ed25519Signer{Kid: kid, Priv: priv}, pub
}

func newHarness(t testing.TB) *harness {
	t.Helper()
	return newHarnessWith(t, nil)
}

// newHarnessWith lets a test change how the store is opened.
func newHarnessWith(t testing.TB, edit func(*store.Options)) *harness {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	kp := filepath.Join(dir, "keyring")
	if err := localfile.Create(kp); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	clock := testkit.NewClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	so := store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr, Workspace: workspace,
		BrokerGroup: group, Now: clock.Now}
	if edit != nil {
		edit(&so)
	}
	st, err := store.Open(ctx, so)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if so.Enrolment != nil {
		if err := st.CatchUp(ctx, store.Standing{}, false); err != nil {
			t.Fatal(err)
		}
	}
	idSigner, idPub := newSigner(t, "")
	sk, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, ctx: ctx, clock: clock, st: st, brokerID: idSigner.Kid, idPub: idPub, sealing: sk,
		sealPub: sk.PublicKey().Bytes(), prober: &prober{m: map[string]string{}}, secret: canary.GitHubPAT("verify")}
	h.prober.m[h.secret] = account
	h.limits = storetest.Limits(t, st, so.KeyWrapper)
	h.state, err = state.New(ctx, state.Config{Store: st, Manifests: testManifests(t), Workspace: workspace,
		BrokerID: h.brokerID, Sealing: sk, Prober: h.prober, Signer: idSigner, Now: clock.Now,
		Limits: h.limits})
	if err != nil {
		t.Fatal(err)
	}
	var gpub ed25519.PublicKey
	h.gk, gpub = newSigner(t, "gk_2026_12")
	h.rogue, _ = newSigner(t, "gk_rogue")
	keyset := grant.Keyset{V: 1, Wsp: workspace, Seq: 1, Iat: uint64(clock.Now().Add(-time.Hour).Unix()),
		Keys: []grant.KeysetKey{{Kid: h.gk.Kid, Alg: grant.AlgEd25519, Pub: gpub, Nbf: 0}}}
	if err := grant.ValidateKeyset(keyset); err != nil {
		t.Fatal(err)
	}
	h.receipts, err = receipts.New(st, idSigner, receipts.Options{Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	h.out = &spyOutbound{st: st}
	h.mail = &spyMail{st: st}
	h.limiter = ceiling.NewLimiter(clock.Now, 32)
	h.keys = verify.StaticKeys(keyset)
	h.logs = &syncBuffer{}
	h.exec, err = verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: clock.Now().Add(-time.Minute),
		Now: clock.Now, Keys: h.keys, State: h.state, Limiter: h.limiter, Outbound: h.out, Mail: h.mail,
		Scanner: testScanner{}, Credentials: h.state, Receipts: h.receipts,
		Log: slog.New(slog.NewTextHandler(h.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	wide := brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"github.*"}, Raw: brokerlocal.TierAllow,
		MCP: brokerlocal.TierDeny, Rate: brokerlocal.Rate{RPS: 1000, Burst: 1000, Concurrency: 100}}
	rec, err := h.state.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &wide})
	if err != nil {
		t.Fatal(err)
	}
	h.con = rec.ID
	if _, err := h.state.LocalSetCredential(ctx, state.Commit{Connection: h.con, Slot: "default", Kind: store.KindToken,
		Secret: []byte(h.secret)}); err != nil {
		t.Fatal(err)
	}
	ro := brokerlocal.DefaultCreationCap()
	ro.RootPrincipals = []string{usrA}
	ro.Rate = wide.Rate
	rec, err = h.state.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &ro, AllowSharedAccount: true})
	if err != nil {
		t.Fatal(err)
	}
	h.conRO = rec.ID
	if _, err := h.state.LocalSetCredential(ctx, state.Commit{Connection: h.conRO, Slot: "default", Kind: store.KindToken,
		Secret: []byte(h.secret)}); err != nil {
		t.Fatal(err)
	}
	return h
}

// httpReq is a request and the grant authorising it.
type httpReq struct {
	method string
	url    string
	header http.Header
	body   []byte
	slot   string
}

func (r httpReq) proto() *brokerv1.HttpRequest {
	hr := &brokerv1.HttpRequest{Method: r.method, Url: r.url, BodySize: uint64(len(r.body)), CredentialSlot: r.slot}
	for k, vs := range r.header {
		for _, v := range vs {
			hr.Headers = append(hr.Headers, &brokerv1.Header{Name: k, Value: v})
		}
	}
	return hr
}

func (h *harness) baseGrant(con, op string, r httpReq) grant.Grant {
	h.t.Helper()
	rh, err := grant.RequestHash(r.method, r.url, r.header, r.body)
	if err != nil {
		h.t.Fatal(err)
	}
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	ch, err := grant.ChainHash(usrA, agent)
	if err != nil {
		h.t.Fatal(err)
	}
	now := uint64(h.clock.Now().Unix())
	kind := "read"
	if r.method != http.MethodGet {
		kind = "write"
	}
	return grant.Grant{V: 1, Kid: h.gk.Kid, Iss: "https://kelso.example.org", Aud: h.brokerID, Wsp: workspace, Gid: gid,
		Iat: now, Exp: now + 60, Call: "call_1", Con: con,
		Act:   grant.Action{K: grant.ActionHTTP, Op: op, Slot: "default", RH: rh},
		Cls:   grant.Class{Kind: kind, Eff: []grant.Effect{}},
		Chain: grant.Chain{Root: usrA, Leaf: agent, H: ch},
		Dec:   grant.Decision{Out: "allow", PV: bytes.Repeat([]byte{7}, 32), Rules: []string{}}}
}

func (h *harness) sign(s cose.Ed25519Signer, g grant.Grant) []byte {
	h.t.Helper()
	g.Kid = s.Kid
	b, err := grant.Sign(h.ctx, s, g)
	if err != nil {
		h.t.Fatal(err)
	}
	return b
}

func (h *harness) execHTTP(signed []byte, r httpReq) verify.Result {
	return h.exec.Exec(h.ctx, &brokerv1.ExecRequest{ExecId: "x1", Grant: signed,
		Action: &brokerv1.ExecRequest_Http{Http: r.proto()}}, r.body)
}

func issueGet() httpReq {
	return httpReq{method: http.MethodGet, url: "https://api.github.com/repos/acme/app/issues/1", header: http.Header{"Accept": {"application/json"}}}
}

func commentCreate() httpReq {
	return httpReq{method: http.MethodPost, url: "https://api.github.com/repos/acme/app/issues/1/comments",
		header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`{"body":"hi"}`)}
}

func expectStatus(t *testing.T, r verify.Result, st brokerv1.ExecResult_Status, code string) {
	t.Helper()
	if r.Frame.GetStatus() != st || r.Frame.GetRefusal() != code {
		t.Fatalf("result %s/%q, want %s/%q", r.Frame.GetStatus(), r.Frame.GetRefusal(), st, code)
	}
}

// seal seals a credential for the harness's connection as a client does, with a number of the broker.
func (h *harness) seal(slot, secret string) (sealed, number []byte, err error) {
	h.t.Helper()
	rec, _, err := h.state.Record(h.con)
	if err != nil {
		return nil, nil, err
	}
	if number, err = h.state.EntryNumber(h.con, slot); err != nil {
		return nil, nil, err
	}
	sealed, err = hpke.SealEntry(h.sealPub, number, workspace, h.brokerID, h.con, slot, h.state.Destination(rec), []byte(secret))
	return sealed, number, err
}
