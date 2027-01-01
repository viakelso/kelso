package tunnelhub_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/routes"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/sas"
)

type world struct {
	t     *testing.T
	ctx   context.Context
	db    *testkit.DB
	kw    *fakes.KeyWrapper
	st    *store.Store
	idn   *store.Identity
	wsp   core.WorkspaceID
	owner core.PrincipalID
	hub   *tunnelhub.Hub
	srv   *httptest.Server
	group string
	gid   []byte
	km    *keys.Manager

	bodies *reqbody.Guard
	link   bool // serve kelso.browserhost.v1.Link too, as far as the hub's part goes (hosts_test.go)
}

// testOAuthCallback is the gateway's OAuth callback every Welcome names: the public origin, with its port.
const testOAuthCallback = "https://kelso.example.org:8443/oauth/callback"

func newWorld(t *testing.T, opts ...func(*tunnelhub.Config)) *world {
	t.Helper()
	return newWorldBodies(t, reqbody.Limits{}, opts...)
}

// newWorldBodies is newWorld with the request limits its server is under.
func newWorldBodies(t *testing.T, limits reqbody.Limits, opts ...func(*tunnelhub.Config)) *world {
	t.Helper()
	bodies, err := reqbody.New(limits, nil)
	if err != nil {
		t.Fatal(err)
	}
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
	kw := fakes.NewKeyWrapper()
	km := keys.New(st, kw)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner", Provision: km.Provision})
	if err != nil {
		t.Fatal(err)
	}
	gid := sha256.Sum256([]byte("gateway identity"))
	w := &world{t: t, ctx: ctx, db: db, st: st, wsp: res.WorkspaceID, owner: core.PrincipalID(res.OwnerID), gid: gid[:], km: km, kw: kw, idn: idn}
	w.bodies = bodies
	w.start(opts...)
	w.addGroup()
	return w
}

// start serves a new hub on the world's database, as a gateway that starts does. Called again, it is an update of the
// gateway: the old server is gone.
func (w *world) start(opts ...func(*tunnelhub.Config)) {
	w.t.Helper()
	if w.srv != nil {
		w.srv.CloseClientConnections()
		w.srv.Close()
	}
	cfg := tunnelhub.Config{Tx: w.st.WithWorkspace, Locators: w.idn, Data: w.km, Grant: w.km, GID: w.gid,
		OAuthCallback: testOAuthCallback}
	for _, o := range opts {
		o(&cfg)
	}
	var err error
	if w.hub, err = tunnelhub.New(cfg); err != nil {
		w.t.Fatal(err)
	}
	if err := w.hub.Prepare(w.ctx, w.wsp); err != nil {
		w.t.Fatal(err)
	}
	set := routes.New()
	w.hub.Mount(set)
	if w.link {
		path, h := browserhostv1connect.NewLinkHandler(testLink{w})
		w.hub.MountLink(set, path, h)
	}
	mux, err := set.Handler()
	if err != nil {
		w.t.Fatal(err)
	}
	w.srv = httptest.NewUnstartedServer(w.bodies.Handler(mux))
	w.srv.EnableHTTP2 = true
	pool := x509.NewCertPool()
	pool.AddCert(w.ca())
	// httptest adds its certificate to a copy of the config, which VerifyClients would miss.
	own := httptest.NewTLSServer(nil)
	own.Close()
	w.srv.TLS = &tls.Config{ClientCAs: pool, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"},
		Certificates: own.TLS.Certificates}
	w.hub.VerifyClients(w.srv.TLS)
	w.srv.StartTLS()
	// The first Clone writes to the client's TLS config, which tests read from several goroutines.
	_ = w.srv.Client().Transport.(*http.Transport).Clone()
	w.t.Cleanup(w.srv.Close)
	w.t.Cleanup(w.srv.CloseClientConnections) // runs first: open tunnel streams don't hold Close
}

// addGroup gives the workspace its default broker group.
func (w *world) addGroup() {
	w.t.Helper()
	w.group = ids.New(ids.PrefixBrokerGroup)
	w.q(func(q *store.Queries) error {
		_, err := q.BrokerGroupInsert(w.ctx, store.BrokerGroupInsertParams{WorkspaceID: string(w.wsp), ID: w.group, Name: "default",
			Labels: json.RawMessage(`{}`), RequiredAssurance: "none", Now: time.Now()})
		return err
	})
}

// second is another workspace on the same hub and server, whose broker CA doesn't exist yet.
func (w *world) second() *world {
	w.t.Helper()
	ws := storetest.NewWorkspace(w.t, w.db, w.st, "second", w.km.Provision)
	o := *w
	o.wsp, o.owner = ws.ID, core.PrincipalID(ws.Owner)
	o.addGroup()
	return &o
}

// q runs fn in the workspace's scope; the fixtures go through the store's queries like the code under test.
func (w *world) q(fn func(q *store.Queries) error) {
	w.t.Helper()
	if err := w.st.WithWorkspace(w.ctx, w.wsp, fn); err != nil {
		w.t.Fatal(err)
	}
}

// fakeBroker is the broker side: its keys, and a client for the tunnel.
type fakeBroker struct {
	id      core.BrokerID
	idKey   ed25519.PrivateKey
	sealing *ecdh.PrivateKey
	cert    []byte
	run     string // Hello.run
}

func newBroker(t *testing.T) *fakeBroker {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeBroker{id: core.BrokerID(grant.BrokerID(pub)), idKey: priv, sealing: sk, run: "start"}
}

func (b *fakeBroker) csr(t *testing.T) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: string(b.id)}}, b.idKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (b *fakeBroker) registerRequest(t *testing.T, token string) *brokerv1.RegisterRequest {
	sp := b.sealing.PublicKey().Bytes()
	return &brokerv1.RegisterRequest{JoinToken: token, IdentityPub: b.idKey.Public().(ed25519.PublicKey), SealingPub: sp,
		Csr: b.csr(t), Version: "1.0.0", SealingPubSig: ed25519.Sign(b.idKey, sas.SealingKeyMessage(sp))}
}

// present makes the client send its certificate as a broker does: whatever CAs the server names.
func present(cfg *tls.Config, cert *tls.Certificate) {
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
}

func (w *world) client(cert *tls.Certificate) brokerv1connect.TunnelClient {
	tr := w.srv.Client().Transport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = true
	if cert != nil {
		present(tr.TLSClientConfig, cert)
	}
	return brokerv1connect.NewTunnelClient(&http.Client{Transport: tr}, w.srv.URL, connect.WithGRPC())
}

func (b *fakeBroker) tlsCert() *tls.Certificate {
	leaf, _ := x509.ParseCertificate(b.cert)
	return &tls.Certificate{Certificate: [][]byte{b.cert}, PrivateKey: b.idKey, Leaf: leaf}
}

// join registers b with a new token, approving it when the group doesn't auto-approve.
func (w *world) join(b *fakeBroker) {
	w.t.Helper()
	jt, err := w.hub.NewJoinToken(w.ctx, w.wsp, "default", w.owner, time.Hour, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	c := w.client(nil)
	r, err := c.Register(w.ctx, connect.NewRequest(b.registerRequest(w.t, jt.Token)))
	if err != nil {
		w.t.Fatal(err)
	}
	if r.Msg.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING {
		w.t.Fatalf("status %v", r.Msg.GetStatus())
	}
	w.q(func(q *store.Queries) error {
		return q.BrokerApprove(w.ctx, "usr_test", time.Now(), string(w.wsp), string(b.id))
	})
	r, err = c.Register(w.ctx, connect.NewRequest(b.registerRequest(w.t, jt.Token)))
	if err != nil || r.Msg.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		w.t.Fatalf("approved register: %v %v", r, err)
	}
	b.cert = r.Msg.GetCertificate()
}

func TestRegisterBindsTheTokenAndIssuesACertificate(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	jt, err := w.hub.NewJoinToken(w.ctx, w.wsp, "default", w.owner, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := w.client(nil)
	r, err := c.Register(w.ctx, connect.NewRequest(b.registerRequest(t, jt.Token)))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := sas.Derive(b.idKey.Public().(ed25519.PublicKey), b.sealing.PublicKey().Bytes(), w.gid, jt.ID)
	if r.Msg.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING || r.Msg.GetSas() != want ||
		r.Msg.GetBrokerId() != string(b.id) || len(r.Msg.GetCertificate()) != 0 {
		t.Fatalf("pending result %v", r.Msg)
	}
	// The address it registered from is kept for the admin who approves it.
	w.q(func(q *store.Queries) error {
		bs, err := q.BrokerGet(w.ctx, string(w.wsp), string(b.id))
		if err != nil || len(bs) != 1 || bs[0].RegisteredFrom != "127.0.0.1" {
			t.Errorf("registered from: %v %+v", err, bs)
		}
		return nil
	})
	// A second registrant can't use the bound token.
	other := newBroker(t)
	if _, err := c.Register(w.ctx, connect.NewRequest(other.registerRequest(t, jt.Token))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("second registrant: %v", err)
	}
	// A wrong secret is refused the same way.
	if _, err := c.Register(w.ctx, connect.NewRequest(b.registerRequest(t, jt.Token+"0"))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("wrong secret: %v", err)
	}
	w.q(func(q *store.Queries) error {
		return q.BrokerApprove(w.ctx, "usr_test", time.Now(), string(w.wsp), string(b.id))
	})
	r, err = c.Register(w.ctx, connect.NewRequest(b.registerRequest(t, jt.Token)))
	if err != nil || r.Msg.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		t.Fatalf("active: %v %v", r, err)
	}
	if !bytes.Equal(grant.TrustBundleHash(r.Msg.GetTrustBundle()), jt.TrustBundleHash) {
		t.Fatal("trust bundle does not match the token")
	}
	leaf, err := x509.ParseCertificate(r.Msg.GetCertificate())
	if err != nil || leaf.Subject.CommonName != string(b.id) {
		t.Fatalf("certificate %v", err)
	}
	ca, _ := w.hub.CA(w.ctx, w.wsp)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	// The token is spent.
	if _, err := c.Register(w.ctx, connect.NewRequest(b.registerRequest(t, jt.Token))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("reuse: %v", err)
	}
}

// A pending identity stays bound to its first token; once revoked, the gateway says so (to a caller that holds a
// valid join token and the identity key), so a broker that never joined can start again with a new identity.
func TestRegisterTellsARevokedIdentity(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	c := w.client(nil)
	first, err := w.hub.NewJoinToken(w.ctx, w.wsp, "default", w.owner, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Register(w.ctx, connect.NewRequest(b.registerRequest(t, first.Token))); err != nil {
		t.Fatal(err)
	}
	second, err := w.hub.NewJoinToken(w.ctx, w.wsp, "default", w.owner, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Register(w.ctx, connect.NewRequest(b.registerRequest(t, second.Token)))
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodePermissionDenied || ce.Message() == tunnelhub.RevokedMessage {
		t.Fatalf("a pending identity with another token: %v", err)
	}
	w.q(func(q *store.Queries) error { return q.BrokerRevoke(w.ctx, string(w.wsp), string(b.id)) })
	for _, tok := range []string{first.Token, second.Token} {
		_, err = c.Register(w.ctx, connect.NewRequest(b.registerRequest(t, tok)))
		if !errors.As(err, &ce) || ce.Code() != connect.CodePermissionDenied || ce.Message() != tunnelhub.RevokedMessage {
			t.Fatalf("revoked identity: %v", err)
		}
	}
	// Without the identity key (a CSR signed by another key), the refusal says nothing about the identity.
	req := b.registerRequest(t, second.Token)
	req.Csr = newBroker(t).csr(t)
	if _, err = c.Register(w.ctx, connect.NewRequest(req)); !errors.As(err, &ce) || ce.Message() == tunnelhub.RevokedMessage {
		t.Fatalf("revoked identity without its key: %v", err)
	}
	// A new identity joins with the unused token.
	nb := newBroker(t)
	r, err := c.Register(w.ctx, connect.NewRequest(nb.registerRequest(t, second.Token)))
	if err != nil || r.Msg.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING {
		t.Fatalf("new identity: %v %v", r, err)
	}
}

// session opens a Connect stream as b and completes the Hello/Welcome exchange.
func (w *world) session(b *fakeBroker) *connect.BidiStreamForClient[brokerv1.BrokerFrame, brokerv1.GatewayFrame] {
	w.t.Helper()
	return w.sessionWith(b, 0)
}

// sessionWith is session with the Hello's watch_protocol set.
func (w *world) sessionWith(b *fakeBroker, watchProtocol uint32) *connect.BidiStreamForClient[brokerv1.BrokerFrame, brokerv1.GatewayFrame] {
	w.t.Helper()
	before := w.hub.SessionOf(w.wsp, b.id)
	s := w.client(b.tlsCert()).Connect(w.ctx)
	w.t.Cleanup(func() { _ = s.CloseRequest(); _ = s.CloseResponse() })
	sayHello(w.t, s, &brokerv1.Hello{
		BrokerId: string(b.id), Version: "1.0.0", ProtocolVersions: []uint32{1}, MaxInflight: 8,
		WatchProtocol: watchProtocol, Run: b.run, Manifests: []*brokerv1.ManifestRef{{Id: "github", Version: "1.4.0"}}})
	f, err := receive(w.t, s, "the Welcome")
	if err != nil || f.GetWelcome().GetSelected() != 1 || len(f.GetWelcome().GetKeysetHash()) != 32 ||
		f.GetWelcome().GetFileProtocol() != grant.FileProtocol || // this gateway decodes records with file fields
		f.GetWelcome().GetOauthCallback() != testOAuthCallback || // the redirect URI the broker's sign-ins name
		!f.GetWelcome().GetMcpResultBody() || // large MCP answers may follow in ExecBody frames
		f.GetWelcome().GetReceiptVersion() != grant.ReceiptV4 || // receipts may come without open hashes, with their opening
		f.GetWelcome().GetMaxResponseBody() != w.hub.MaxResponse() { // the one response size, told to the broker
		w.t.Fatalf("welcome %v %v", f, err)
	}
	// The Welcome comes before the hub takes the session over. A call in between goes to the broker's session before this
	// one, and ends with it.
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if now := w.hub.SessionOf(w.wsp, b.id); now != nil && now != before {
			return s
		}
		if time.Now().After(end) {
			w.t.Fatal("waited 10s for the hub to take over the broker's new session")
		}
	}
}

func TestExecuteCarriesBodiesBothWays(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	reqBody := bytes.Repeat([]byte("q"), 150<<10)
	respBody := bytes.Repeat([]byte("r"), 100<<10)
	go func() {
		var got []byte
		var id string
		for {
			f, err := s.Receive()
			if err != nil {
				return
			}
			if e := f.GetExec(); e != nil {
				id = e.GetExecId()
				continue
			}
			if bd := f.GetBody(); bd != nil {
				got = append(got, bd.GetData()...)
				if !bd.GetLast() {
					continue
				}
				status := uint32(200)
				if !bytes.Equal(got, reqBody) {
					status = 400
				}
				_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: &brokerv1.ExecResult{ExecId: id,
					Http: &brokerv1.HttpResponse{Status: status, BodySize: uint64(len(respBody))}}}})
				for i, seq := 0, uint32(0); i < len(respBody); i, seq = i+tunnelhub.ChunkSize, seq+1 {
					end := min(i+tunnelhub.ChunkSize, len(respBody))
					_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Body{Body: &brokerv1.ExecBody{ExecId: id,
						Seq: seq, Data: respBody[i:end], Last: end == len(respBody)}}})
				}
			}
		}
	}()
	res, err := w.hub.Execute(w.ctx, core.ExecRequest{Workspace: w.wsp, Broker: b.id,
		Exec: &brokerv1.ExecRequest{ExecId: "call.1", Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{
			Method: "POST", Url: "https://api.github.com/x", BodySize: uint64(len(reqBody))}}}, Body: reqBody})
	if err != nil {
		t.Fatal(err)
	}
	if res.Result.GetHttp().GetStatus() != 200 || !bytes.Equal(res.Body, respBody) {
		t.Fatalf("status %d body %d", res.Result.GetHttp().GetStatus(), len(res.Body))
	}
	// The result names the manifests the broker announced, so a route refusal can tell version skew from drift.
	if res.Manifests["github"] != "1.4.0" || len(res.Manifests) != 1 {
		t.Errorf("manifests %v", res.Manifests)
	}
}

func TestDropAfterSendIsUnknownOutcome(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	go func() {
		if f, err := s.Receive(); err == nil && f.GetExec() != nil {
			_ = s.CloseRequest()
			_ = s.CloseResponse()
		}
	}()
	res, err := w.hub.Execute(w.ctx, core.ExecRequest{Workspace: w.wsp, Broker: b.id,
		Exec: &brokerv1.ExecRequest{ExecId: "call.1", Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: "POST"}}}})
	if err != nil || res.Result.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME {
		t.Fatalf("%v %v", res.Result, err)
	}
}

func TestPickAndUnavailable(t *testing.T) {
	w := newWorld(t)
	con := ids.New(ids.PrefixConnection)
	w.q(func(q *store.Queries) error {
		_, err := q.ConnectionInsert(w.ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: con, Label: "gh",
			Connector: "github", ConnectorMajor: 1, Scope: "shared", BrokerGroupID: &w.group, Config: json.RawMessage(`{}`),
			Status: "active", Health: "ok", Origin: "tunnel", Now: time.Now()})
		return err
	})
	if _, err := w.hub.Pick(w.ctx, w.wsp, core.ConnectionID(con)); kelso.CodeOf(err) != problem.BrokerUnavailable {
		t.Fatalf("no broker: %v", err)
	}
	if _, err := w.hub.Execute(w.ctx, core.ExecRequest{Workspace: w.wsp, Broker: "brk_none",
		Exec: &brokerv1.ExecRequest{ExecId: "x"}}); kelso.CodeOf(err) != problem.BrokerUnavailable {
		t.Fatalf("execute: %v", err)
	}
	b := newBroker(t)
	w.join(b)
	_ = w.session(b)
	got, err := w.hub.Pick(w.ctx, w.wsp, core.ConnectionID(con))
	if err != nil || got != b.id {
		t.Fatalf("pick %v %v", got, err)
	}
	// Once the record lives at another broker, only that broker executes for it.
	other := newBroker(t)
	w.join(other)
	w.q(func(q *store.Queries) error {
		return q.ConnectionReported(w.ctx, store.ConnectionReportedParams{BrokerID: string(other.id), Record: []byte{1},
			RecordDigest: make([]byte, 32), Now: time.Now(), WorkspaceID: string(w.wsp), ID: con})
	})
	if _, err := w.hub.Pick(w.ctx, w.wsp, core.ConnectionID(con)); kelso.CodeOf(err) != problem.BrokerUnavailable {
		t.Fatalf("record elsewhere: %v", err)
	}
}

// browserProfile adds a browser profile, on a host of its own.
func (w *world) browserProfile() string {
	w.t.Helper()
	host, con := storetest.SeedBrowserHost(w.t, w.db, w.wsp, "den"), ids.New(ids.PrefixConnection)
	w.q(func(q *store.Queries) error {
		_, err := q.ConnectionInsert(w.ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: con, Label: "shop",
			Connector: core.ConnectorBrowser, ConnectorMajor: 1, Scope: "shared", BrowserHostID: &host, Config: json.RawMessage(`{}`),
			Status: "active", Health: "unknown", Origin: "tunnel", Now: time.Now()})
		return err
	})
	return con
}

// No broker runs anything for a browser profile, also when it is the only one connected.
func TestNoBrokerForABrowserProfile(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	_ = w.session(b)
	if got, err := w.hub.Pick(w.ctx, w.wsp, core.ConnectionID(w.browserProfile())); got != "" || kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("picked %q, %v", got, err)
	}
}

func TestProposeWaitsForTheOutcome(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	go func() {
		f, err := s.Receive()
		if err != nil || f.GetChange() == nil {
			return
		}
		_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
			Changes: []*brokerv1.ChangeOutcome{{ChangeId: f.GetChange().GetChangeId(), Status: "refused", Code: "connection_exists"}}}}})
	}()
	out, err := w.hub.Propose(w.ctx, w.wsp, b.id, &brokerv1.ChangeProposal{Kind: brokerv1.ChangeProposal_CREATE})
	if err != nil || out.GetStatus() != "refused" || out.GetCode() != "connection_exists" {
		t.Fatalf("%v %v", out, err)
	}
}

// Whoever asks for a number gets the broker's answer to that request, or hears at once that there is no broker. Two people
// with a page open would otherwise seal with each other's.
func TestEntryNumber(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	if _, _, err := w.hub.EntryNumber(w.ctx, w.wsp, b.id, "con_a", "default"); kelso.CodeOf(err) != problem.BrokerUnavailable {
		t.Errorf("no session: %v", err)
	}
	s := w.session(b)
	number := func(con string) []byte { return []byte((con + "0123456789abcdef")[:16]) }
	go func() {
		var asked []*brokerv1.EntryNumberRequest
		for len(asked) < 4 {
			f, err := s.Receive()
			if err != nil {
				return
			}
			if r := f.GetEntryNumberRequest(); r != nil {
				asked = append(asked, r)
			}
		}
		slices.Reverse(asked)
		for _, r := range asked {
			a := &brokerv1.EntryNumber{RequestId: r.GetRequestId(), Number: number(r.GetConnectionId())}
			switch r.GetConnectionId() {
			case "con_c":
				a.Number, a.Code = nil, "ceiling_locked"
			case "con_d":
				a.Number = nil
			}
			_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_EntryNumber{EntryNumber: a}})
		}
	}()
	var wg sync.WaitGroup
	for _, con := range []string{"con_a", "con_b", "con_c", "con_d"} {
		wg.Go(func() {
			got, code, err := w.hub.EntryNumber(w.ctx, w.wsp, b.id, con, "default")
			switch con {
			case "con_c":
				if code != "ceiling_locked" || got != nil || err != nil {
					t.Errorf("refused: %x %q %v", got, code, err)
				}
			case "con_d":
				if kelso.CodeOf(err) != problem.BrokerUnavailable {
					t.Errorf("an answer without a number: %x %v", got, err)
				}
			default:
				if !bytes.Equal(got, number(con)) || code != "" || err != nil {
					t.Errorf("%s: %q %q %v", con, got, code, err)
				}
			}
		})
	}
	wg.Wait()
}

// stateSink runs f for each state report.
type stateSink func()

func (f stateSink) BrokerState(context.Context, core.WorkspaceID, core.BrokerID, int64, *brokerv1.StateReport) (core.RecordFollowUp, error) {
	f()
	return core.RecordFollowUp{}, nil
}

func (stateSink) BrokerRecord(context.Context, core.WorkspaceID, core.BrokerID, string, []byte, core.RecordPlace) (core.RecordFollowUp, error) {
	return core.RecordFollowUp{}, nil
}

func (stateSink) Disabling(context.Context, core.WorkspaceID, core.BrokerID, string) (*brokerv1.ChangeProposal, int64, bool, error) {
	return nil, 0, false, nil
}

func (stateSink) BrokerDisabled(context.Context, core.WorkspaceID, core.BrokerID, string, core.Disabled) error {
	return nil
}

// What a report says of the broker's records is stored before a caller learns the outcome the report carries: it
// compares its record with them.
func TestAReportIsStoredBeforeItsOutcomeIsKnown(t *testing.T) {
	var stored atomic.Bool
	w := newWorld(t, func(c *tunnelhub.Config) {
		c.State = stateSink(func() {
			time.Sleep(200 * time.Millisecond)
			stored.Store(true)
		})
	})
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	go func() {
		if f, err := s.Receive(); err == nil && f.GetChange() != nil {
			_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
				Changes: []*brokerv1.ChangeOutcome{{ChangeId: f.GetChange().GetChangeId(), Status: "applied"}}}}})
		}
	}()
	if _, err := w.hub.Propose(w.ctx, w.wsp, b.id, &brokerv1.ChangeProposal{Kind: brokerv1.ChangeProposal_NARROW}); err != nil {
		t.Fatal(err)
	}
	if !stored.Load() {
		t.Fatal("the caller got the outcome before the report was stored")
	}
}

// A caller that stops waiting for a change it sent doesn't know whether the broker made it.
func TestProposeAbandonedIsUnknownOutcome(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	ctx, leave := context.WithCancel(w.ctx)
	defer leave()
	go func() {
		if f, err := s.Receive(); err == nil && f.GetChange() != nil {
			leave()
		}
	}()
	if _, err := w.hub.Propose(ctx, w.wsp, b.id, &brokerv1.ChangeProposal{Kind: brokerv1.ChangeProposal_REFRESH}); kelso.CodeOf(err) != problem.UnknownOutcome {
		t.Fatalf("%v", err)
	}
}

// A session outlives the time a request body may take: that limit ends once the broker is known. A caller without a
// certificate stays under it.
func TestSessionOutlivesTheBodyTimeout(t *testing.T) {
	const timeout = 2 * time.Second
	w := newWorldBodies(t, reqbody.Limits{Timeout: timeout, Pending: 1})
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	ended := make(chan error, 1)
	go func() {
		for {
			if _, err := s.Receive(); err != nil {
				ended <- err
				return
			}
		}
	}()
	time.Sleep(timeout + timeout/2)
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Health{Health: &brokerv1.Health{}}}); err != nil {
		t.Fatalf("send after the timeout: %v", err)
	}
	select {
	case err := <-ended:
		t.Fatalf("the session ended: %v", err)
	case <-time.After(timeout / 4):
	}
	if !slices.Contains(w.hub.Connected(w.wsp), b.id) {
		t.Fatal("the broker isn't connected")
	}
}

func TestConnectNeedsACertificateOfTheCA(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	// A self-signed certificate for the right broker id.
	der, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: bigOne(), Subject: pkix.Name{CommonName: string(b.id)},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, &x509.Certificate{SerialNumber: bigOne(),
		Subject: pkix.Name{CommonName: string(b.id)}}, b.idKey.Public(), b.idKey)
	b.cert = der
	s := w.client(b.tlsCert()).Connect(w.ctx)
	_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{BrokerId: string(b.id),
		ProtocolVersions: []uint32{1}, Run: "start"}}})
	if _, err := s.Receive(); err == nil {
		t.Fatal("connected with a certificate the CA didn't issue")
	}
}

func TestParseJoinToken(t *testing.T) {
	raw, err := os.ReadFile("../../../api/testvectors/jointoken.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name        string `json:"name"`
			Token       string `json:"token"`
			JoinTokenID string `json:"join_token_id"`
			Error       string `json:"error"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.Vectors {
		got, ok := tunnelhub.ParseJoinToken(v.Token)
		if ok != (v.Error == "") || (ok && got.ID != v.JoinTokenID) {
			t.Errorf("%s: %+v %v", v.Name, got, ok)
		}
	}
}

func FuzzParseJoinToken(f *testing.F) {
	f.Add("kelso_join_abc_def")
	f.Add("kelso_join_abc_d_e")
	f.Fuzz(func(t *testing.T, s string) {
		if tok, ok := tunnelhub.ParseJoinToken(s); ok && fmt.Sprintf("kelso_join_%s_%s", tok.ID[len("join_"):], tok.Secret) != s {
			t.Fatalf("round trip %q", s)
		}
	})
}

func bigOne() *big.Int { return big.NewInt(1) }
