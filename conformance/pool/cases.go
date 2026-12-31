package pool

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/poolwire"
	"viakelso.com/kelso/pkg/sas"
)

// Target is a gateway under test, with what its admin does.
type Target struct {
	URL     string
	RootCAs *x509.CertPool
	// Token makes a join token for a pool or for an ordinary broker.
	Token func(t testing.TB, pool bool) string
	// Approve lets in who registered with the token under this broker id.
	Approve func(t testing.TB, token, brokerID string)
	// Want makes a workspace whose store the pool shall hold: a managed one, or an ordinary one without an app.
	Want func(t testing.TB, managed bool) (workspace, app string)
	// Order destroys a slot's sign-ins up to a number. In an ordinary workspace it makes the number known and orders nothing.
	// It is an error when no more can be kept for the workspace: then whoever asks must be told, and nothing is recorded.
	Order func(t testing.TB, workspace, connection, slot string, upTo uint64) error
	// Remove orders a managed workspace's store removed. It is an error for an ordinary one.
	Remove func(t testing.TB, workspace string) error
	// Again asks for another store for the workspace. It is an error while something may be left of the one it has.
	Again func(t testing.TB, workspace string) error
	// Restart stops the gateway, as a crash would, and starts it again on what it had stored.
	Restart func(t testing.TB) Target
}

const (
	conA = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	conB = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	slot = "default"
	wait = 20 * time.Second
)

// RunGateway runs the cases that test the gateway, each against one of its own. The suite plays the pool, also a pool that
// is an old copy, is confused or lies. RunPool tests the other side.
func RunGateway(t *testing.T, start func(*testing.T) Target) {
	for name, run := range map[string]func(*testing.T, Target){
		"a join token is for a pool or for a broker":       tokenKinds,
		"a pool joins again with its keys":                 joinAgain,
		"a certificate is good for one service":            certificates,
		"a hello names its own pool and protocol":          hellos,
		"an offer is kept and answered alike":              offerAgain,
		"an offer proves its keys for this connection":     offerProof,
		"an offer can't change what is kept":               offerConflicts,
		"a store nobody enrolled stays closed":             unknownStore,
		"a store hears every order before its permit":      word,
		"an ordinary workspace gets no order":              ordinaryStore,
		"a store that didn't catch up gets no permit":      noPermit,
		"a tunnel needs the permit of this connection":     permits,
		"a frame of another epoch changes nothing":         oldEpoch,
		"a newer connection ends the older":                newerConnection,
		"a removed store never comes back":                 removal,
		"a removal the gateway has forgotten still counts": forgottenRemoval,
		"a long list travels in parts":                     longLists,
		"an order during the catch-up is heard first":      orderMeanwhile,
		"an ordinary store can't be removed":               ordinaryRemoval,
		"a new store is enrolled once the old one is gone": nextStore,
		"what was stored outlives a restart":               gatewayRestarts,
		"a frame that is too large isn't read":             largeFrames,
		"what is kept for a store has a limit":             fullStore,
		"a pool that doesn't read misses no order":         slowPool,
	} {
		t.Run("gateway: "+name, func(t *testing.T) { run(t, start(t)) })
	}
}

// Keys are a broker's or a store's.
type Keys struct {
	Identity   ed25519.PrivateKey
	Sealing    []byte
	SealingSig []byte
	CSR        []byte
	ID         string
}

// NewKeys makes throwaway keys.
func NewKeys(t testing.TB) Keys {
	t.Helper()
	k, err := makeKeys()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func makeKeys() (Keys, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Keys{}, err
	}
	k := Keys{Identity: key, Sealing: make([]byte, 32), ID: grant.BrokerID(pub)}
	_, _ = rand.Read(k.Sealing)
	k.SealingSig = ed25519.Sign(key, sas.SealingKeyMessage(k.Sealing))
	k.CSR, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: k.ID}}, key)
	return k, err
}

func (k Keys) public() []byte { return k.Identity.Public().(ed25519.PublicKey) } //nolint:forcetypeassert // Ed25519

// client speaks HTTP/2 to the gateway with a certificate, or with none.
func (tg Target) client(t testing.TB, k Keys, cert []byte) *http.Client {
	t.Helper()
	c := tg.httpClient(k, cert)
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func (tg Target) httpClient(k Keys, cert []byte) *http.Client {
	conf := &tls.Config{RootCAs: tg.RootCAs, MinVersion: tls.VersionTLS13}
	if cert != nil {
		// As a broker does it: whatever CAs the server names.
		conf.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: k.Identity}, nil
		}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: conf, ForceAttemptHTTP2: true}}
}

func (tg Target) register(t testing.TB, k Keys, token string, pool bool) (*brokerv1.RegisterResult, error) {
	t.Helper()
	ctx, done := context.WithTimeout(context.Background(), wait)
	defer done()
	res, err := brokerv1connect.NewTunnelClient(tg.client(t, k, nil), tg.URL).Register(ctx, connect.NewRequest(&brokerv1.RegisterRequest{
		JoinToken: token, IdentityPub: k.public(), SealingPub: k.Sealing, SealingPubSig: k.SealingSig, Csr: k.CSR,
		Version: "0.0.0-test", Pool: pool}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// join registers and is approved. It returns the certificate.
func (tg Target) join(t testing.TB, pool bool) (Keys, []byte) {
	t.Helper()
	k, token := NewKeys(t), tg.Token(t, pool)
	if _, err := tg.register(t, k, token, pool); err != nil {
		t.Fatalf("register: %v", err)
	}
	tg.Approve(t, token, k.ID)
	res, err := tg.register(t, k, token, pool)
	if err != nil || res.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE || len(res.GetCertificate()) == 0 {
		t.Fatalf("after the approval: %v %v", res.GetStatus(), err)
	}
	return k, res.GetCertificate()
}

// poolConn is a pool's connection, which a case drives frame by frame.
type poolConn struct {
	t      testing.TB
	keys   Keys
	stream *connect.BidiStreamForClient[brokerv1.PoolFrame, brokerv1.PoolGatewayFrame]
	frames chan *brokerv1.PoolGatewayFrame // closed when the connection ended
	end    context.CancelFunc
	epoch  uint64
	nonce  []byte
	stall  sync.Mutex // while a case holds it, nothing is read
}

func (tg Target) dial(t testing.TB, k Keys, cert []byte, hello *brokerv1.PoolHello, opts ...connect.ClientOption) *poolConn {
	t.Helper()
	ctx, end := context.WithCancel(context.Background())
	c := &poolConn{t: t, keys: k, end: end, frames: make(chan *brokerv1.PoolGatewayFrame, 4096),
		stream: brokerv1connect.NewPoolClient(tg.client(t, k, cert), tg.URL, opts...).Connect(ctx)}
	t.Cleanup(end)
	_ = c.stream.Send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Hello{Hello: hello}}) // a refusal shows when it reads
	go func() {
		defer close(c.frames)
		for {
			c.stall.Lock()
			c.stall.Unlock() //nolint:staticcheck // SA2001: it only waits
			fr, err := c.stream.Receive()
			if err != nil {
				return
			}
			c.frames <- fr
		}
	}()
	return c
}

func hello(k Keys) *brokerv1.PoolHello {
	return &brokerv1.PoolHello{PoolId: k.ID, Version: "0.0.0-test", Protocol: poolwire.Protocol, Run: rand.Text()}
}

func (tg Target) connect(t testing.TB, k Keys, cert []byte, opts ...connect.ClientOption) *poolConn {
	t.Helper()
	c := tg.dial(t, k, cert, hello(k), opts...)
	w := next(c, (*brokerv1.PoolGatewayFrame).GetWelcome)
	if len(c.nonce) != 0 || len(w.GetNonce()) != poolwire.NonceSize || c.epoch == 0 {
		t.Fatalf("welcome with a nonce of %d bytes, epoch %d", len(w.GetNonce()), c.epoch)
	}
	c.nonce = w.GetNonce()
	return c
}

func (c *poolConn) send(fr *brokerv1.PoolFrame) {
	c.t.Helper()
	if fr.Epoch == 0 {
		fr.Epoch = c.epoch
	}
	if err := c.stream.Send(fr); err != nil {
		c.t.Fatalf("send: %v", err)
	}
}

// next waits for a frame of one kind and skips others.
func next[T any](c *poolConn, get func(*brokerv1.PoolGatewayFrame) *T) *T {
	c.t.Helper()
	limit := time.After(wait)
	for {
		select {
		case fr, ok := <-c.frames:
			if !ok {
				c.t.Fatal("the gateway ended the connection")
			}
			if m := get(fr); m != nil {
				c.epoch = fr.GetEpoch()
				return m
			}
		case <-limit:
			c.t.Fatalf("no %T from the gateway", *new(T))
		}
	}
}

// ended waits until the gateway has ended the connection.
func (c *poolConn) ended() {
	c.t.Helper()
	limit := time.After(wait)
	for {
		select {
		case _, ok := <-c.frames:
			if !ok {
				return
			}
		case <-limit:
			c.t.Fatal("the gateway keeps the connection")
		}
	}
}

func (c *poolConn) refused(want brokerv1.StoreRefusal_Code) {
	c.t.Helper()
	if r := next(c, (*brokerv1.PoolGatewayFrame).GetRefusal); r.GetCode() != want {
		c.t.Fatalf("refused with %v, want %v", r.GetCode(), want)
	}
}

// store is a store as its pool keeps it.
type store struct {
	keys Keys
	ref  *brokerv1.StoreRef
	app  string
	cert []byte
}

func newStore(t testing.TB, workspace, app string) store {
	t.Helper()
	k := NewKeys(t)
	return store{keys: k, app: app, ref: &brokerv1.StoreRef{EnrolmentId: newID("enr_"), Workspace: workspace, BrokerId: k.ID}}
}

// offer signs an offer for the connection. change may alter it before it is signed.
func (c *poolConn) offer(s store, change func(*brokerv1.StoreOffer)) *brokerv1.StoreOffer {
	o := &brokerv1.StoreOffer{Store: s.ref, App: s.app, IdentityPub: s.keys.public(), SealingPub: s.keys.Sealing,
		SealingPubSig: s.keys.SealingSig, Csr: s.keys.CSR}
	if change != nil {
		change(o)
	}
	o.Signature = ed25519.Sign(s.keys.Identity, poolwire.OfferMessage(poolwire.Offer{Pool: c.keys.ID, Epoch: c.epoch, Nonce: c.nonce,
		Enrolment: o.GetStore().GetEnrolmentId(), Workspace: o.GetStore().GetWorkspace(), Broker: o.GetStore().GetBrokerId(),
		App: o.GetApp(), Identity: o.GetIdentityPub(), Sealing: o.GetSealingPub(), SealingSig: o.GetSealingPubSig(), CSR: o.GetCsr()}))
	return o
}

func (c *poolConn) sendOffer(o *brokerv1.StoreOffer) {
	c.t.Helper()
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Offer{Offer: o}})
}

// enrol makes a workspace and its store, up to the binding.
func (tg Target) enrol(c *poolConn, managed bool) store {
	c.t.Helper()
	workspace, app := tg.Want(c.t, managed)
	for {
		e := next(c, (*brokerv1.PoolGatewayFrame).GetEnrol)
		if e.GetWorkspace() == workspace {
			if e.GetApp() != app {
				c.t.Fatalf("asked for app %q, want %q", e.GetApp(), app)
			}
			break
		}
	}
	s := newStore(c.t, workspace, app)
	c.sendOffer(c.offer(s, nil))
	s.cert = c.bound(s)
	return s
}

func (c *poolConn) bound(s store) []byte {
	c.t.Helper()
	b := next(c, (*brokerv1.PoolGatewayFrame).GetBinding)
	if !same(b.GetStore(), s.ref) || len(b.GetCertificate()) == 0 {
		c.t.Fatalf("the binding is for %v, want %v", b.GetStore(), s.ref)
	}
	return b.GetCertificate()
}

func (c *poolConn) sendStanding(s store, l poolwire.List) {
	c.t.Helper()
	parts := l.Parts()
	for i, p := range parts {
		c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: s.ref, Highest: l.Highest,
			Retired: toWire(p), Part: uint32(i), Parts: uint32(len(parts))}}}) //nolint:gosec // G115: few parts
	}
}

// hear returns the whole word, and checks its digest.
func (c *poolConn) hear(s store) (poolwire.List, []byte) {
	c.t.Helper()
	var col poolwire.Collector
	for {
		w := next(c, (*brokerv1.PoolGatewayFrame).GetWord)
		if !same(w.GetStore(), s.ref) {
			c.t.Fatalf("a word for %v, want %v", w.GetStore(), s.ref)
		}
		l, err := col.Add(w.GetStore().GetEnrolmentId(), w.GetHighest(), fromWire(w.GetOrders()), w.GetPart(), w.GetParts())
		if err != nil {
			c.t.Fatalf("part %d of %d: %v", w.GetPart(), w.GetParts(), err)
		}
		if l != nil {
			if !bytes.Equal(l.Digest(), w.GetDigest()) {
				c.t.Fatal("the digest isn't the word's")
			}
			return *l, w.GetDigest()
		}
	}
}

func (c *poolConn) sendCaughtUp(s store, digest []byte) {
	c.t.Helper()
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_CaughtUp{CaughtUp: &brokerv1.StoreCaughtUp{Store: s.ref, Digest: digest}}})
}

func (c *poolConn) permit(s store) []byte {
	c.t.Helper()
	p := next(c, (*brokerv1.PoolGatewayFrame).GetPermit)
	if !same(p.GetStore(), s.ref) || len(p.GetPermit()) != poolwire.NonceSize {
		c.t.Fatalf("a permit of %d bytes for %v", len(p.GetPermit()), p.GetStore())
	}
	return p.GetPermit()
}

// catchUp brings a store all the way to its permit.
func (c *poolConn) catchUp(s store, l poolwire.List) []byte {
	c.t.Helper()
	c.sendStanding(s, l)
	_, digest := c.hear(s)
	c.sendCaughtUp(s, digest)
	return c.permit(s)
}

// tunnel tries to open a tunnel. end closes it.
func (tg Target) tunnel(t testing.TB, k Keys, cert, permit []byte) (end func(), err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	t.Cleanup(cancel)
	st := brokerv1connect.NewTunnelClient(tg.client(t, k, cert), tg.URL).Connect(ctx)
	_ = st.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{BrokerId: k.ID, Version: "0.0.0-test",
		ProtocolVersions: []uint32{1}, StoreMode: "local", Run: rand.Text(), PoolPermit: permit}}})
	fr, err := st.Receive()
	if err != nil {
		cancel()
		return nil, err
	}
	if fr.GetWelcome() == nil {
		t.Fatalf("the tunnel begins with %T", fr.GetFrame())
	}
	return cancel, nil
}

func (tg Target) admits(t testing.TB, what string, want bool, k Keys, cert, permit []byte) {
	t.Helper()
	end, err := tg.tunnel(t, k, cert, permit)
	if err == nil {
		end()
	} else if want || connect.CodeOf(err) == connect.CodeDeadlineExceeded {
		t.Errorf("%s: %v", what, err)
		return
	}
	if want != (err == nil) {
		t.Errorf("%s: the tunnel is admitted", what)
	}
}

func (tg Target) pool(t testing.TB) (*poolConn, Keys, []byte) {
	t.Helper()
	k, cert := tg.join(t, true)
	return tg.connect(t, k, cert), k, cert
}

func (tg Target) order(t testing.TB, workspace, con, slot string, upTo uint64) {
	t.Helper()
	if err := tg.Order(t, workspace, con, slot, upTo); err != nil {
		t.Fatalf("order: %v", err)
	}
}

func retired(con string, n uint64) poolwire.Retirement {
	return poolwire.Retirement{Connection: con, Slot: slot, UpTo: n}
}

func tokenKinds(t *testing.T, tg Target) {
	for _, pool := range []bool{true, false} {
		token := tg.Token(t, pool)
		if _, err := tg.register(t, NewKeys(t), token, !pool); err == nil {
			t.Errorf("a token for a pool %t registered a pool %t", pool, !pool)
		}
		if _, err := tg.register(t, NewKeys(t), token, pool); err != nil {
			t.Errorf("the refused registration used the token up: %v", err)
		}
	}
}

// joinAgain: a token is good for one join. A new one lets the pool in again with the keys that were approved, and with no others.
func joinAgain(t *testing.T, tg Target) {
	k, cert := tg.join(t, true)
	tg.connect(t, k, cert)
	token := tg.Token(t, true)
	other := k
	other.Sealing = NewKeys(t).Sealing
	other.SealingSig = ed25519.Sign(k.Identity, sas.SealingKeyMessage(other.Sealing))
	unproved := k
	unproved.CSR = NewKeys(t).CSR
	for name, k := range map[string]Keys{"another sealing key": other, "no proof of its identity key": unproved} {
		if _, err := tg.register(t, k, token, true); err == nil {
			t.Errorf("a pool joins again with %s", name)
		}
	}
	res, err := tg.register(t, k, token, true)
	if err != nil || res.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		t.Fatalf("again: %v %v", res.GetStatus(), err)
	}
	tg.connect(t, k, res.GetCertificate())
	if _, err := tg.register(t, k, token, true); err == nil {
		t.Error("the token counts twice")
	}
	waits, first := NewKeys(t), tg.Token(t, true)
	if _, err := tg.register(t, waits, first, true); err != nil {
		t.Fatal(err)
	}
	if _, err := tg.register(t, waits, tg.Token(t, true), true); err == nil {
		t.Error("a pool that waits for its approval joins with a second token")
	}
}

func certificates(t *testing.T, tg Target) {
	c, poolKeys, poolCert := tg.pool(t)
	s := tg.enrol(c, true)
	permit := c.catchUp(s, poolwire.List{})
	broker, brokerCert := tg.join(t, false)
	tg.admits(t, "a pool as a broker", false, poolKeys, poolCert, nil)
	tg.admits(t, "a pool with a store's permit", false, poolKeys, poolCert, permit)
	tg.admits(t, "an ordinary broker", true, broker, brokerCert, nil)
	tg.admits(t, "an ordinary broker with a permit", false, broker, brokerCert, permit)
	for name, p := range map[string]struct {
		keys Keys
		cert []byte
	}{"a store": {s.keys, s.cert}, "an ordinary broker": {broker, brokerCert}, "nobody": {NewKeys(t), nil}} {
		tg.dial(t, p.keys, p.cert, hello(p.keys)).refusedAtOnce(name)
		tg.dial(t, p.keys, p.cert, hello(poolKeys)).refusedAtOnce(name + " in the pool's name")
		if _, err := brokerv1connect.NewPoolClient(tg.client(t, p.keys, p.cert), tg.URL).RenewCertificate(context.Background(),
			connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: p.keys.CSR})); err == nil {
			t.Errorf("%s renewed a pool's certificate", name)
		}
	}
	ctx := context.Background()
	req := connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: poolKeys.CSR})
	if _, err := brokerv1connect.NewTunnelClient(tg.client(t, poolKeys, poolCert), tg.URL).RenewCertificate(ctx, req); err == nil {
		t.Error("a pool renewed its certificate as a broker")
	}
	if _, err := brokerv1connect.NewPoolClient(tg.client(t, poolKeys, poolCert), tg.URL).RenewCertificate(ctx, req); err != nil {
		t.Errorf("a pool can't renew its certificate: %v", err)
	}
	c.catchUp(s, poolwire.List{}) // the pool's connection outlived all that
}

// refusedAtOnce: nothing but an error comes, no welcome either.
func (c *poolConn) refusedAtOnce(what string) {
	c.t.Helper()
	select {
	case fr, ok := <-c.frames:
		if ok {
			c.t.Errorf("%s got %T", what, fr.GetFrame())
		}
	case <-time.After(wait):
		c.t.Errorf("%s got no answer", what)
	}
}

func hellos(t *testing.T, tg Target) {
	k, cert := tg.join(t, true)
	other := hello(k)
	other.PoolId = NewKeys(t).ID
	tg.dial(t, k, cert, other).refusedAtOnce("another pool's id")
	for _, v := range []uint32{0, 99} {
		h := hello(k)
		h.Protocol = v
		tg.dial(t, k, cert, h).refusedAtOnce("an unknown protocol")
	}
	for name, change := range map[string]func(*brokerv1.PoolHello){
		"a version that is too long": func(h *brokerv1.PoolHello) { h.Version = strings.Repeat("1", poolwire.MaxVersion+1) },
		"a run that is too long":     func(h *brokerv1.PoolHello) { h.Run = strings.Repeat("1", poolwire.MaxVersion+1) },
		"no run":                     func(h *brokerv1.PoolHello) { h.Run = "" },
	} {
		h := hello(k)
		change(h)
		tg.dial(t, k, cert, h).refusedAtOnce(name)
	}
}

func offerAgain(t *testing.T, tg Target) {
	c, k, cert := tg.pool(t)
	s := tg.enrol(c, true)
	// The binding was lost on its way, once in this connection and once with it.
	for range 2 {
		c.sendOffer(c.offer(s, nil))
		c.bound(s)
	}
	c.end()
	c = tg.connect(t, k, cert)
	c.sendOffer(c.offer(s, nil))
	s.cert = c.bound(s)
	tg.admits(t, "the store", true, s.keys, s.cert, c.catchUp(s, poolwire.List{}))
}

func offerProof(t *testing.T, tg Target) {
	old, k, cert := tg.pool(t)
	workspace, app := tg.Want(t, true)
	s := newStore(t, workspace, app)
	replayed := old.offer(s, nil)
	old.end()
	c := tg.connect(t, k, cert)
	unsigned := c.offer(s, nil)
	unsigned.Signature = nil
	foreign := c.offer(s, nil)
	foreign.Signature = ed25519.Sign(NewKeys(t).Identity, []byte("something else"))
	unsealed := c.offer(s, func(o *brokerv1.StoreOffer) { o.SealingPubSig = NewKeys(t).SealingSig })
	for _, o := range []*brokerv1.StoreOffer{replayed, unsigned, foreign, unsealed} {
		c.sendOffer(o)
		c.refused(brokerv1.StoreRefusal_CODE_BAD_SIGNATURE)
	}
	c.sendOffer(c.offer(s, nil))
	c.bound(s) // none of the bad ones was kept
}

func offerConflicts(t *testing.T, tg Target) {
	c, _, _ := tg.pool(t)
	workspace, app := tg.Want(t, true)
	first := newStore(t, workspace, app)
	for name, change := range map[string]func(*brokerv1.StoreOffer){
		"another app": func(o *brokerv1.StoreOffer) { o.App = newID("app_") },
		"no app":      func(o *brokerv1.StoreOffer) { o.App = "" },
		"another broker id": func(o *brokerv1.StoreOffer) {
			o.Store = &brokerv1.StoreRef{EnrolmentId: first.ref.GetEnrolmentId(), Workspace: workspace, BrokerId: NewKeys(t).ID}
		},
		"another csr": func(o *brokerv1.StoreOffer) { o.Csr = NewKeys(t).CSR },
	} {
		t.Log(name)
		c.sendOffer(c.offer(first, change))
		c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	}
	c.sendOffer(c.offer(first, nil))
	c.bound(first)
	// Now it is kept. A second store for the workspace would take its place.
	c.sendOffer(c.offer(newStore(t, workspace, app), nil))
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	again := first
	again.ref = &brokerv1.StoreRef{EnrolmentId: newID("enr_"), Workspace: workspace, BrokerId: first.keys.ID}
	c.sendOffer(c.offer(again, nil))
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	sealing := NewKeys(t)
	c.sendOffer(c.offer(first, func(o *brokerv1.StoreOffer) {
		o.SealingPub, o.SealingPubSig = sealing.Sealing, ed25519.Sign(first.keys.Identity, sas.SealingKeyMessage(sealing.Sealing))
	}))
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	c.catchUp(first, poolwire.List{})
}

func unknownStore(t *testing.T, tg Target) {
	c, _, _ := tg.pool(t)
	known := tg.enrol(c, true)
	stranger := newStore(t, newID("wsp_"), known.app)
	c.sendStanding(stranger, poolwire.List{Highest: 3})
	c.refused(brokerv1.StoreRefusal_CODE_UNKNOWN)
	c.sendOffer(c.offer(stranger, nil))
	c.refused(brokerv1.StoreRefusal_CODE_UNKNOWN)
	wanted, app := tg.Want(t, true) // asked for, but never offered
	c.sendStanding(newStore(t, wanted, app), poolwire.List{Highest: 3})
	c.refused(brokerv1.StoreRefusal_CODE_UNKNOWN)
	for _, ref := range []*brokerv1.StoreRef{
		{EnrolmentId: newID("enr_"), Workspace: known.ref.GetWorkspace(), BrokerId: known.ref.GetBrokerId()},
		{EnrolmentId: known.ref.GetEnrolmentId(), Workspace: known.ref.GetWorkspace(), BrokerId: NewKeys(t).ID},
	} {
		c.sendStanding(store{ref: ref}, poolwire.List{Highest: 3})
		c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	}
	c.catchUp(known, poolwire.List{})
}

func word(t *testing.T, tg Target) {
	c, k, cert := tg.pool(t)
	s := tg.enrol(c, true)
	tg.order(t, s.ref.GetWorkspace(), conA, slot, 5)
	c.sendStanding(s, poolwire.List{Highest: 9, Retired: []poolwire.Retirement{retired(conA, 2), retired(conB, 7)}})
	expect := func(highest uint64, want ...poolwire.Retirement) []byte {
		t.Helper()
		l, digest := c.hear(s)
		slices.SortFunc(l.Retired, func(a, b poolwire.Retirement) int { return bytes.Compare([]byte(a.Connection), []byte(b.Connection)) })
		if l.Highest != highest || !slices.Equal(l.Retired, want) {
			t.Fatalf("word %+v, want %d and %v", l, highest, want)
		}
		return digest
	}
	// The store may hold a sign-in under a number that the gateway didn't know, so the order covers all there are. The other
	// slot was only reported.
	c.sendCaughtUp(s, expect(9, retired(conA, 9), retired(conB, 7)))
	c.permit(s)
	// The store comes back from a backup, and what was confirmed counts no more: the keys may have come back too.
	c.end()
	c = tg.connect(t, k, cert)
	c.sendStanding(s, poolwire.List{Highest: 1})
	expect(9, retired(conA, 9), retired(conB, 7))
}

func ordinaryStore(t *testing.T, tg Target) {
	c, _, _ := tg.pool(t)
	s := tg.enrol(c, false)
	tg.order(t, s.ref.GetWorkspace(), conA, slot, 5)
	c.sendStanding(s, poolwire.List{Highest: 3, Retired: []poolwire.Retirement{retired(conB, 2)}})
	l, digest := c.hear(s)
	if l.Highest != 5 || len(l.Retired) != 0 {
		t.Fatalf("word %+v, want the number 5 and no order", l)
	}
	c.sendCaughtUp(s, digest)
	tg.admits(t, "an ordinary workspace's store", true, s.keys, s.cert, c.permit(s))
}

func noPermit(t *testing.T, tg Target) {
	c, _, _ := tg.pool(t)
	s := tg.enrol(c, true)
	c.sendCaughtUp(s, poolwire.List{}.Digest()) // before it heard anything
	c.refused(brokerv1.StoreRefusal_CODE_INVALID)
	tg.order(t, s.ref.GetWorkspace(), conA, slot, 5)
	c.sendStanding(s, poolwire.List{Highest: 1})
	_, digest := c.hear(s)
	for _, d := range [][]byte{nil, poolwire.List{Highest: 5}.Digest()} { // the second one leaves the order out
		c.sendCaughtUp(s, d)
		c.refused(brokerv1.StoreRefusal_CODE_INVALID)
	}
	tg.admits(t, "a store without a permit", false, s.keys, s.cert, nil)
	c.sendCaughtUp(s, digest)
	c.permit(s)
}

func permits(t *testing.T, tg Target) {
	c, k, cert := tg.pool(t)
	a, b := tg.enrol(c, true), tg.enrol(c, true)
	forA := c.catchUp(a, poolwire.List{})
	forB := c.catchUp(b, poolwire.List{})
	tg.admits(t, "no permit", false, a.keys, a.cert, nil)
	tg.admits(t, "another store's permit", false, a.keys, a.cert, forB)
	tg.admits(t, "an invented permit", false, a.keys, a.cert, make([]byte, poolwire.NonceSize))
	tg.admits(t, "its own permit", true, a.keys, a.cert, forA)
	tg.admits(t, "its own permit again", true, a.keys, a.cert, forA) // the tunnel broke, the pool's connection didn't
	c.end()
	c = tg.connect(t, k, cert)
	tg.admits(t, "a permit of the pool's last connection", false, a.keys, a.cert, forA)
	tg.admits(t, "the new permit", true, a.keys, a.cert, c.catchUp(a, poolwire.List{}))
	tg.admits(t, "a store that hasn't caught up again", false, b.keys, b.cert, forB)
}

func oldEpoch(t *testing.T, tg Target) {
	c, _, _ := tg.pool(t)
	s := tg.enrol(c, true)
	c.sendStanding(s, poolwire.List{})
	_, digest := c.hear(s)
	for _, epoch := range []uint64{c.epoch - 1, c.epoch + 1} {
		if epoch == 0 {
			continue // send would fill it in
		}
		c.send(&brokerv1.PoolFrame{Epoch: epoch, Frame: &brokerv1.PoolFrame_CaughtUp{CaughtUp: &brokerv1.StoreCaughtUp{Store: s.ref, Digest: digest}}})
		c.send(&brokerv1.PoolFrame{Epoch: epoch, Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: s.ref}}})
	}
	// Frames are handled in order. If one of those had counted, a permit or a removal would come before this word.
	c.sendStanding(s, poolwire.List{Highest: 4})
	select {
	case fr := <-c.frames:
		if fr.GetWord().GetHighest() != 4 {
			t.Fatalf("got %v, want the word", fr)
		}
	case <-time.After(wait):
		t.Fatal("no answer")
	}
}

func newerConnection(t *testing.T, tg Target) {
	old, k, cert := tg.pool(t)
	s := tg.enrol(old, true)
	permit := old.catchUp(s, poolwire.List{})
	c := tg.connect(t, k, cert)
	if c.epoch <= old.epoch {
		t.Fatalf("epoch %d after %d", c.epoch, old.epoch)
	}
	old.ended()
	tg.admits(t, "the older connection's permit", false, s.keys, s.cert, permit)
	c.catchUp(s, poolwire.List{})
}

func removal(t *testing.T, tg Target) {
	c, k, cert := tg.pool(t)
	s := tg.enrol(c, true)
	permit := c.catchUp(s, poolwire.List{})
	if err := tg.Remove(t, s.ref.GetWorkspace()); err != nil {
		t.Fatal(err)
	}
	ordered := func() {
		t.Helper()
		if r := next(c, (*brokerv1.PoolGatewayFrame).GetRemove); !same(r.GetStore(), s.ref) {
			t.Fatalf("remove %v, want %v", r.GetStore(), s.ref)
		}
	}
	ordered()
	tg.admits(t, "a store that is being removed", false, s.keys, s.cert, permit)
	// A pool from an older backup never had it. The store may be somewhere else then, so it doesn't count as removed.
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Refusal{Refusal: &brokerv1.StoreRefusal{Store: s.ref, Code: brokerv1.StoreRefusal_CODE_NOT_HERE}}})
	c.sendOffer(c.offer(s, nil))
	c.refused(brokerv1.StoreRefusal_CODE_REMOVED) // the frame before is heard
	if err := tg.Again(t, s.ref.GetWorkspace()); err == nil {
		t.Fatal("another store is asked for, because the pool doesn't know the one there was")
	}
	// The answer is lost. Whatever the pool says about the store then, the order comes again and nothing else.
	c.end()
	c = tg.connect(t, k, cert)
	c.sendStanding(s, poolwire.List{Highest: 2})
	ordered()
	c.sendOffer(c.offer(s, nil))
	c.refused(brokerv1.StoreRefusal_CODE_REMOVED)
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: s.ref}}})
	c.sendOffer(c.offer(s, nil))
	c.refused(brokerv1.StoreRefusal_CODE_REMOVED)
	c.sendOffer(c.offer(newStore(t, s.ref.GetWorkspace(), s.app), nil))
	c.refused(brokerv1.StoreRefusal_CODE_REMOVED)
	c.sendStanding(s, poolwire.List{Highest: 2}) // the pool's own backup brought it back
	ordered()
}

func forgottenRemoval(t *testing.T, tg Target) {
	c, _, _ := tg.pool(t)
	s := tg.enrol(c, true)
	permit := c.catchUp(s, poolwire.List{})
	gone := func(ref *brokerv1.StoreRef) {
		c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: ref}}})
	}
	gone(&brokerv1.StoreRef{EnrolmentId: newID("enr_"), Workspace: s.ref.GetWorkspace(), BrokerId: s.ref.GetBrokerId()})
	gone(&brokerv1.StoreRef{EnrolmentId: s.ref.GetEnrolmentId(), Workspace: s.ref.GetWorkspace(), BrokerId: NewKeys(t).ID})
	c.sendOffer(c.offer(s, nil))
	c.bound(s) // those named another store
	gone(s.ref)
	c.sendOffer(c.offer(s, nil))
	c.refused(brokerv1.StoreRefusal_CODE_REMOVED)
	tg.admits(t, "a removed store", false, s.keys, s.cert, permit)
}

func nextStore(t *testing.T, tg Target) {
	c, k, cert := tg.pool(t)
	s := tg.enrol(c, true)
	workspace := s.ref.GetWorkspace()
	const highest = 7
	if err := tg.Order(t, workspace, conA, slot, highest); err != nil {
		t.Fatal(err)
	}
	old := c.catchUp(s, poolwire.List{})
	_ = tg.Again(t, workspace) // that it has one already may be no error, but changes nothing
	tg.admits(t, "the store there is", true, s.keys, s.cert, old)
	if err := tg.Remove(t, workspace); err != nil {
		t.Fatal(err)
	}
	next(c, (*brokerv1.PoolGatewayFrame).GetRemove)
	if err := tg.Again(t, workspace); err == nil {
		t.Fatal("another store is asked for while the old one may still be there")
	}
	gone := func() {
		c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: s.ref}}})
		c.sendOffer(c.offer(s, nil))
		c.refused(brokerv1.StoreRefusal_CODE_REMOVED)
	}
	gone()
	if err := tg.Again(t, workspace); err != nil {
		t.Fatal(err)
	}
	asked := func() {
		t.Helper()
		if e := next(c, (*brokerv1.PoolGatewayFrame).GetEnrol); e.GetWorkspace() != workspace || e.GetApp() != s.app || e.GetAfter() != s.ref.GetEnrolmentId() {
			t.Fatalf("asked for %v, want the store after %s", e, s.ref.GetEnrolmentId())
		}
	}
	asked()
	gone()                                             // also now, when none is bound
	c.sendStanding(s, poolwire.List{Highest: highest}) // the pool is from a backup, in which the old one is still there
	if r := next(c, (*brokerv1.PoolGatewayFrame).GetRemove); !same(r.GetStore(), s.ref) {
		t.Fatalf("remove %v, want %v", r.GetStore(), s.ref)
	}
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: s.ref}}})
	asked() // again: such a pool refused the first time
	again := s
	again.ref = &brokerv1.StoreRef{EnrolmentId: newID("enr_"), Workspace: workspace, BrokerId: s.ref.GetBrokerId()}
	c.sendOffer(c.offer(again, nil))
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT) // the old store's keys
	n := newStore(t, workspace, s.app)
	c.sendOffer(c.offer(n, nil))
	n.cert = c.bound(n)
	c.sendStanding(n, poolwire.List{})
	word, digest := c.hear(n)
	if word.Highest != 0 || len(word.Retired) != 0 {
		t.Fatalf("the new store hears %+v, want neither the numbers nor an order of the old one", word)
	}
	c.sendCaughtUp(n, digest)
	permit := c.permit(n)
	tg.admits(t, "the new store", true, n.keys, n.cert, permit)
	tg.admits(t, "the old store", false, s.keys, s.cert, permit)
	c.end()
	c = tg.connect(t, k, cert)
	c.sendOffer(c.offer(s, nil))
	c.refused(brokerv1.StoreRefusal_CODE_REMOVED)
	c.sendOffer(c.offer(n, nil))
	c.bound(n)
}

func longLists(t *testing.T, tg Target) {
	c, _, _ := tg.pool(t)
	s := tg.enrol(c, true)
	l := poolwire.List{Highest: 2*poolwire.PerPart + 1}
	for n := range l.Highest {
		l.Retired = append(l.Retired, retired(newID("con_"), n+1))
	}
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: s.ref, Highest: 9, Part: 1, Parts: 2}}})
	c.refused(brokerv1.StoreRefusal_CODE_INVALID)
	c.sendStanding(s, l)
	got, digest := c.hear(s)
	if !bytes.Equal(got.Digest(), l.Digest()) {
		t.Fatalf("%d orders came back, %d were sent, or they are others", len(got.Retired), len(l.Retired))
	}
	c.sendCaughtUp(s, digest)
	c.permit(s)
}

// orderMeanwhile: somebody asks for a destruction while the store carries out the word. The store then confirms a word that
// lacks the order, and a permit for that would let it in without ever hearing of it.
func orderMeanwhile(t *testing.T, tg Target) {
	c, k, cert := tg.pool(t)
	s := tg.enrol(c, true)
	plain := tg.enrol(c, false)
	hearsAgain := func(s store, digest []byte, want poolwire.List) {
		t.Helper()
		c.sendCaughtUp(s, digest)
		l, digest := c.hearNext(s)
		if !bytes.Equal(l.Digest(), want.Digest()) {
			t.Fatalf("the second word is %+v, want %+v", l, want)
		}
		c.sendCaughtUp(s, digest)
		c.permit(s)
	}
	c.sendStanding(s, poolwire.List{Highest: 5})
	_, digest := c.hear(s)
	tg.order(t, s.ref.GetWorkspace(), conA, slot, 5)
	hearsAgain(s, digest, poolwire.List{Highest: 5, Retired: []poolwire.Retirement{retired(conA, 5)}})
	// In an ordinary workspace it is only the number that must not be given again.
	c.sendStanding(plain, poolwire.List{Highest: 5})
	_, digest = c.hear(plain)
	tg.order(t, plain.ref.GetWorkspace(), conA, slot, 6)
	hearsAgain(plain, digest, poolwire.List{Highest: 6})

	// The same, and the connection breaks before the store confirms.
	c.sendStanding(s, poolwire.List{Highest: 5})
	_, digest = c.hear(s)
	tg.order(t, s.ref.GetWorkspace(), conB, slot, 4)
	c.end()
	c = tg.connect(t, k, cert)
	c.sendCaughtUp(s, digest)
	c.refused(brokerv1.StoreRefusal_CODE_INVALID)
	c.sendStanding(s, poolwire.List{Highest: 5})
	l, _ := c.hear(s)
	if want := (poolwire.List{Highest: 5, Retired: []poolwire.Retirement{retired(conA, 5), retired(conB, 5)}}); !bytes.Equal(l.Digest(), want.Digest()) {
		t.Fatalf("word %+v, want %+v", l, want)
	}
}

// hearNext is hear for a case where a permit would be wrong.
func (c *poolConn) hearNext(s store) (poolwire.List, []byte) {
	c.t.Helper()
	select {
	case fr := <-c.frames:
		if fr.GetWord() == nil {
			c.t.Fatalf("%T, want another word", fr.GetFrame())
		}
		rest := c.frames
		c.frames = make(chan *brokerv1.PoolGatewayFrame, cap(rest)+1)
		c.frames <- fr
		go func(to chan<- *brokerv1.PoolGatewayFrame) {
			defer close(to)
			for fr := range rest {
				to <- fr
			}
		}(c.frames)
		return c.hear(s)
	case <-time.After(wait):
		c.t.Fatal("no answer")
		return poolwire.List{}, nil
	}
}

func ordinaryRemoval(t *testing.T, tg Target) {
	c, _, _ := tg.pool(t)
	s := tg.enrol(c, false)
	permit := c.catchUp(s, poolwire.List{})
	if err := tg.Remove(t, s.ref.GetWorkspace()); err == nil {
		t.Error("an ordinary workspace's store is ordered removed")
	}
	tg.admits(t, "an ordinary store that can't be removed", true, s.keys, s.cert, permit)
	c.sendStanding(s, poolwire.List{})
	c.hearNext(s) // no order to remove came
}

// gatewayRestarts stops the gateway after each thing it must have stored before it answered.
func gatewayRestarts(t *testing.T, tg Target) {
	c, k, cert := tg.pool(t)
	s := tg.enrol(c, true)
	epoch := c.epoch
	restart := func() {
		t.Helper()
		tg = tg.Restart(t)
		c = tg.connect(t, k, cert)
		if c.epoch <= epoch {
			t.Fatalf("epoch %d after %d: the permits of the older one would count again", c.epoch, epoch)
		}
		epoch = c.epoch
	}
	restart() // the binding
	c.sendOffer(c.offer(newStore(t, s.ref.GetWorkspace(), s.app), nil))
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	c.sendStanding(s, poolwire.List{Highest: 9, Retired: []poolwire.Retirement{retired(conA, 2)}})
	c.hear(s)
	restart() // what the store said
	c.sendStanding(s, poolwire.List{})
	l, digest := c.hear(s)
	if want := (poolwire.List{Highest: 9, Retired: []poolwire.Retirement{retired(conA, 2)}}); !bytes.Equal(l.Digest(), want.Digest()) {
		t.Fatalf("word %+v, want %+v", l, want)
	}
	c.sendCaughtUp(s, digest)
	permit := c.permit(s)
	restart() // the permit, which was for the older connection
	tg.admits(t, "a permit from before the restart", false, s.keys, s.cert, permit)
	tg.admits(t, "a store that caught up again", true, s.keys, s.cert, c.catchUp(s, poolwire.List{}))
	if err := tg.Remove(t, s.ref.GetWorkspace()); err != nil {
		t.Fatal(err)
	}
	restart() // the order to remove it
	c.sendStanding(s, poolwire.List{})
	next(c, (*brokerv1.PoolGatewayFrame).GetRemove)
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: s.ref}}})
	c.sendOffer(c.offer(s, nil))
	c.refused(brokerv1.StoreRefusal_CODE_REMOVED)
	restart() // and that it is gone
	c.sendOffer(c.offer(newStore(t, s.ref.GetWorkspace(), s.app), nil))
	c.refused(brokerv1.StoreRefusal_CODE_REMOVED)
}

// unknown is a frame field of a later version.
func unknown(m proto.Message, size int) {
	m.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 1000, protowire.BytesType), make([]byte, size)))
}

func largeFrames(t *testing.T, tg Target) {
	k, cert := tg.join(t, true)
	workspace, app := tg.Want(t, true)
	s := newStore(t, workspace, app)
	for name, opts := range map[string][]connect.ClientOption{"as it is": nil, "compressed": {connect.WithSendGzip()}} {
		c := tg.connect(t, k, cert, opts...)
		c.sendLarge(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Offer{Offer: c.offer(s, func(o *brokerv1.StoreOffer) { o.Csr = make([]byte, poolwire.MaxFrame) })}})
		t.Log("a large field", name)
		c.ended()
		c = tg.connect(t, k, cert, opts...)
		o := c.offer(s, nil)
		unknown(o, poolwire.MaxFrame)
		c.sendLarge(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Offer{Offer: o}})
		t.Log("a large field nobody knows", name)
		c.ended()
	}
	c := tg.connect(t, k, cert)
	c.sendOffer(c.offer(s, func(o *brokerv1.StoreOffer) { o.Csr = make([]byte, poolwire.MaxCSR+1) }))
	c.refused(brokerv1.StoreRefusal_CODE_BAD_SIGNATURE) // the frame is small enough, the field isn't
	o := c.offer(newStore(t, workspace, app), nil)      // none of those was kept, and a later version may add a field
	unknown(o, 10)
	c.sendOffer(o)
	next(c, (*brokerv1.PoolGatewayFrame).GetBinding)
}

// sendLarge doesn't care about an error: the gateway may have ended the connection before all of it was sent.
func (c *poolConn) sendLarge(fr *brokerv1.PoolFrame) {
	fr.Epoch = c.epoch
	_ = c.stream.Send(fr)
}

// longList has n entries of the largest size.
func longList(n int) poolwire.List {
	l := poolwire.List{Highest: 9}
	name := strings.Repeat("s", 64)
	for i := range n {
		l.Retired = append(l.Retired, poolwire.Retirement{Connection: fmt.Sprintf("con_%0128d", i), Slot: name, UpTo: 1})
	}
	return l
}

func fullStore(t *testing.T, tg Target) {
	c, _, _ := tg.pool(t)
	s := tg.enrol(c, true)
	per := longList(1).Size()
	c.sendStanding(s, longList(poolwire.MaxList/per+1))
	c.refused(brokerv1.StoreRefusal_CODE_TOO_MUCH)
	// Nothing of that was counted: all of the next one has room, and leaves room for one short entry.
	full := longList(poolwire.MaxList / per)
	c.sendStanding(s, full)
	l, _ := c.hear(s)
	if len(l.Retired) != len(full.Retired) {
		t.Fatalf("%d orders, want %d", len(l.Retired), len(full.Retired))
	}
	tg.order(t, s.ref.GetWorkspace(), conA, slot, 5)
	if err := tg.Order(t, s.ref.GetWorkspace(), conB, slot, 5); err == nil {
		t.Error("an order is taken that can't be kept")
	}
	tg.order(t, s.ref.GetWorkspace(), conA, slot, 10) // this one needs no more room
	c.sendStanding(s, poolwire.List{Highest: 9, Retired: []poolwire.Retirement{retired(conB, 3)}})
	c.refused(brokerv1.StoreRefusal_CODE_TOO_MUCH)
	c.sendStanding(s, poolwire.List{Highest: 9})
	l, digest := c.hear(s)
	if len(l.Retired) != len(full.Retired)+1 || !slices.Contains(l.Retired, retired(conA, 10)) {
		t.Fatalf("%d orders, want %d with the last one", len(l.Retired), len(full.Retired)+1)
	}
	c.sendCaughtUp(s, digest)
	c.permit(s)
}

// slowPool: more words wait for a pool that doesn't read than may wait. The gateway stops for it or ends the connection. If it
// went on without some of them, the pool would miss orders and never know.
func slowPool(t *testing.T, tg Target) {
	k, cert := tg.join(t, true)
	// Compressed, these lists are so small that the network holds them all, and nothing would wait at the gateway.
	c := tg.connect(t, k, cert, connect.WithAcceptCompression("gzip", nil, nil))
	s := tg.enrol(c, true)
	full := longList(poolwire.MaxList/longList(1).Size() - 1)
	c.sendStanding(s, full)
	c.hear(s)

	const words = 6 // over MaxQueue, and what the network holds
	c.stall.Lock()
	for range words {
		_ = c.stream.Send(&brokerv1.PoolFrame{Epoch: c.epoch, Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: s.ref,
			Highest: full.Highest, Parts: 1}}}) // the connection may have ended
	}
	n := full.Highest + 1
	tg.order(t, s.ref.GetWorkspace(), conA, slot, n)
	time.Sleep(2 * time.Second) // the gateway fills what can wait
	c.stall.Unlock()
	var col poolwire.Collector
	for whole, limit := 0, time.After(wait); whole < words; { // for each word: under load one takes seconds
		select {
		case fr, ok := <-c.frames:
			w := fr.GetWord()
			if !ok {
				whole = words // it ended
			} else if w != nil {
				l, err := col.Add(w.GetStore().GetEnrolmentId(), w.GetHighest(), fromWire(w.GetOrders()), w.GetPart(), w.GetParts())
				if err != nil {
					t.Fatalf("part %d of %d after a gap: %v", w.GetPart(), w.GetParts(), err)
				}
				if l != nil {
					whole++
					limit = time.After(wait)
				}
			}
		case <-limit:
			t.Fatalf("the gateway goes on after %d of %d words", whole, words)
		}
	}

	c.end()
	c = tg.connect(t, k, cert)
	c.sendStanding(s, poolwire.List{Highest: full.Highest})
	l, digest := c.hear(s)
	if len(l.Retired) != len(full.Retired)+1 || !slices.Contains(l.Retired, retired(conA, n)) {
		t.Fatalf("%d orders, want %d with the last one", len(l.Retired), len(full.Retired)+1)
	}
	c.sendCaughtUp(s, digest)
	c.permit(s)
}
