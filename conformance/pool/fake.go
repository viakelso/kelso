// Package pool has the cases that every gateway must pass towards a broker pool (cases.go) and those that every pool must
// pass towards a gateway (pool_cases.go), with a fake of each side that passes its own (this file and fake_pool.go). So
// neither side is tested only against what its author thinks of the other.
//
// It is test support: throwaway keys, nothing durable, never part of a build.
package pool

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/poolwire"
	"viakelso.com/kelso/pkg/sas"
)

// Fake is a gateway that keeps everything in memory.
type Fake struct {
	t    testing.TB
	srv  *httptest.Server
	key  ed25519.PrivateKey // the gateway's identity
	home string             // the workspace that the pool's own trust bundle names
	// CertLife is how long an issued certificate is valid from now on: an hour, unless a test sets it.
	CertLife time.Duration

	mu     sync.Mutex
	cas    map[string]*authority // by what it is for: a workspace, "pool" or "broker"
	roots  *x509.CertPool
	serial int64
	tokens map[string]*token
	gone   map[string]bool // the revoked brokers and pools
	hangUp bool
	epoch  uint64
	link   *link   // the pool's present connection
	script *script // a case plays the gateway's part (pool_cases.go), nil otherwise
	stores map[string]*fakeStore
	// signIns are the sign-ins that each workspace's store reported last, by its tunnel.
	signIns map[string]*brokerv1.SignInOffers
}

type authority struct {
	cert   *x509.Certificate
	key    ed25519.PrivateKey
	bundle []byte // the trust bundle that names it
}

type token struct {
	pool              bool
	identity, sealing []byte // bound by the first Register
	approved, used    bool
}

type link struct {
	epoch uint64
	nonce []byte
	pool  string
	end   context.CancelCauseFunc
	heard poolwire.Collector // one for the connection, whichever store speaks
	queue []*brokerv1.PoolGatewayFrame
	size  int
	wake  chan struct{}
}

// put queues a frame, or ends the connection when too much waits: a frame that is dropped alone could be an order.
func (l *link) put(fr *brokerv1.PoolGatewayFrame) {
	if l.size += proto.Size(fr); l.size > poolwire.MaxQueue {
		l.end(errors.New("the pool doesn't read"))
		return
	}
	l.queue = append(l.queue, fr)
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

type fakeStore struct {
	workspace, app string
	pool           string
	offer          *brokerv1.StoreOffer // the first one
	known
	word        []byte // the digest sent in this epoch
	permit      []byte
	permitEpoch uint64
	removing    bool
	gone        bool // the pool said so
	former      []*brokerv1.StoreRef
	ordered     map[[2]string]bool // the slots that somebody ordered destroyed, not those that the store reported
}

// Start runs a fake gateway until the test ends.
func Start(t testing.TB) *Fake {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &Fake{t: t, key: key, home: newID("wsp_"), CertLife: time.Hour, cas: map[string]*authority{}, roots: x509.NewCertPool(), serial: 1, tokens: map[string]*token{}, gone: map[string]bool{}, stores: map[string]*fakeStore{}}
	f.newCA("pool")
	f.newCA("broker")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/kelso", f.wellKnown)
	path, h := brokerv1connect.NewPoolHandler(&poolService{f: f}, connect.WithReadMaxBytes(poolwire.MaxFrame))
	mux.Handle(path, withPeer(h))
	path, h = brokerv1connect.NewTunnelHandler(&tunnelService{f: f})
	mux.Handle(path, withPeer(h))
	f.srv = httptest.NewUnstartedServer(mux)
	f.srv.EnableHTTP2 = true
	f.srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13}
	f.srv.StartTLS()
	t.Cleanup(func() {
		f.mu.Lock()
		if f.link != nil {
			f.link.end(errors.New("the gateway stops"))
		}
		f.mu.Unlock()
		f.srv.CloseClientConnections()
		f.srv.Close()
	})
	return f
}

// Target is the fake as the cases see it.
func (f *Fake) Target() Target {
	roots := x509.NewCertPool()
	roots.AddCert(f.srv.Certificate())
	return Target{URL: f.srv.URL, RootCAs: roots, Token: f.Token, Approve: f.Approve, Want: f.Want, Order: f.Order, Remove: f.Remove, Again: f.Again, Restart: f.Restart}
}

func newID(prefix string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return prefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
}

func (f *Fake) newCA(name string) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA " + name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		f.t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		f.t.Fatal(err)
	}
	workspace := name
	if !strings.HasPrefix(name, "wsp_") {
		workspace = f.home
	}
	f.cas[name] = &authority{cert: c, key: key, bundle: f.trustBundle(workspace, der, f.identity())}
}

func (f *Fake) identity() []byte { return gatewayid.GID(f.key.Public().(ed25519.PublicKey)) } //nolint:forcetypeassert // Ed25519

func (f *Fake) trustBundle(workspace string, ca, identity []byte) []byte {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	const kid = "gk_1"
	keyset, err := grant.SignKeyset(context.Background(), cose.Ed25519Signer{Kid: kid, Priv: key}, grant.Keyset{V: 1, Wsp: workspace, Seq: 1,
		Iat: unix(-time.Hour), Keys: []grant.KeysetKey{{Kid: kid, Alg: grant.AlgEd25519, Pub: pub}}})
	if err != nil {
		f.t.Fatal(err)
	}
	b, err := grant.EncodeTrustBundle(grant.TrustBundle{V: 1, Wsp: workspace, Keyset: keyset, BrokerCA: ca, GatewayIdentity: identity})
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func unix(from time.Duration) uint64 { return uint64(time.Now().Add(from).Unix()) } //nolint:gosec // G115: after 1970

// groupConfig names a broker group, as a registration and a binding carry it.
func groupConfig() []byte {
	b, _ := dcbor.Marshal(map[string]any{"v": 1, "group": newID("bgr_")}) // of strings and numbers: it can't fail
	return b
}

// wellKnown proves that the TLS key is the gateway's: a broker looks before it sends anything.
func (f *Fake) wellKnown(w http.ResponseWriter, _ *http.Request) {
	origin, err := gatewayid.CanonicalOrigin(f.srv.URL)
	if err != nil {
		http.Error(w, "origin", http.StatusInternalServerError)
		return
	}
	spki := sha256.Sum256(f.srv.Certificate().RawSubjectPublicKeyInfo)
	b, err := gatewayid.SignBinding(context.Background(), gatewayid.NewSigner(f.key), gatewayid.Binding{V: 1, Origin: origin, SPKI: [][]byte{spki[:]},
		Iat: unix(-time.Minute), Exp: unix(time.Hour)})
	if err != nil {
		http.Error(w, "binding", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(gatewayid.Discovery{IdentityPub: f.key.Public().(ed25519.PublicKey), TLSBinding: b}.Encode()) //nolint:forcetypeassert // Ed25519
}

// Token makes a join token, for a pool or for an ordinary broker.
func (f *Fake) Token(_ testing.TB, pool bool) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := newID("kelso_join_") + "_test"
	f.tokens[id] = &token{pool: pool}
	return id
}

// PoolGateway is this gateway for a pool that is about to join: its token's registration is approved at once.
func (f *Fake) PoolGateway(t testing.TB) PoolGateway {
	token, target := f.Token(t, true), f.Target()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[token].approved = true
	return PoolGateway{URL: target.URL, RootCAs: target.RootCAs, Token: token, Identity: f.identity(), TrustBundleHash: grant.TrustBundleHash(f.cas["pool"].bundle)}
}

// Binding is what the gateway answers the offer with, for a test that carries the frames itself.
func (f *Fake) Binding(t testing.TB, o *brokerv1.StoreOffer) *brokerv1.StoreBinding {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	workspace := o.GetStore().GetWorkspace()
	if f.cas[workspace] == nil {
		f.newCA(workspace)
	}
	der, err := f.issue(workspace, o.GetCsr(), o.GetIdentityPub())
	if err != nil {
		t.Fatal(err)
	}
	return &brokerv1.StoreBinding{Store: o.GetStore(), Certificate: der, TrustBundle: f.cas[workspace].bundle, GroupConfig: groupConfig()}
}

// NewGrantKeys gives the workspace grant keys that nothing it had before signed, as after a compromise.
func (f *Fake) NewGrantKeys(_ testing.TB, workspace string) (bundle []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ca := f.cas[workspace]
	ca.bundle = f.trustBundle(workspace, ca.cert.Raw, f.identity())
	return ca.bundle
}

// Approve is the admin who typed the code of the registration that used the token.
func (f *Fake) Approve(t testing.TB, tok, _ string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if k := f.tokens[tok]; k == nil || k.identity == nil {
		t.Fatal("nobody registered with this token")
	} else {
		k.approved = true
	}
}

// HangUp makes the pool's Connect end every stream before its Hello, without a reason.
func (f *Fake) HangUp() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hangUp = true
}

// Revoke ends a pool or a broker for good.
func (f *Fake) Revoke(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gone[id] = true; f.link != nil && f.link.pool == id {
		f.link.end(errRevoked)
	}
}

// Want makes a workspace and asks the pool for its store.
func (f *Fake) Want(_ testing.TB, managed bool) (workspace, app string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	workspace = newID("wsp_")
	if managed {
		app = newID("app_")
	}
	f.newCA(workspace)
	f.stores[workspace] = &fakeStore{workspace: workspace, app: app, ordered: map[[2]string]bool{}}
	f.send(enrol(f.stores[workspace]))
	return workspace, app
}

// Order destroys a slot's sign-ins up to a number. It also counts as seen, as a sign-in the gateway began would.
func (f *Fake) Order(_ testing.TB, workspace, con, slot string, upTo uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.stores[workspace]
	if err := s.learnOf(poolwire.List{Highest: upTo, Retired: []poolwire.Retirement{{Connection: con, Slot: slot, UpTo: upTo}}}); err != nil {
		return err
	}
	if s.app != "" {
		s.ordered[[2]string{con, slot}] = true
	}
	return nil
}

// reported takes over what the store says. No sign-in goes through this gateway, so whatever is in a slot that was ordered destroyed
// is what the order was for, also under a number that the gateway didn't know.
func (s *fakeStore) reported(l poolwire.List) error {
	if err := s.learnOf(l); err != nil {
		return err
	}
	for id := range s.ordered {
		s.retired[id] = max(s.retired[id], l.Highest)
	}
	return nil
}

// learnOf is learn for what somebody ordered or the store said. An ordinary workspace's store takes no order.
func (s *fakeStore) learnOf(l poolwire.List) error {
	if s.app == "" {
		l.Retired = nil
	}
	return s.learn(l)
}

// known is what a side keeps for a store: the highest number and what is retired, by connection and slot.
type known struct {
	highest uint64
	retired map[[2]string]uint64
}

// learn adds a list, all of it or nothing if there would then be more than one list holds.
func (k *known) learn(l poolwire.List) error {
	next := known{highest: max(k.highest, l.Highest), retired: maps.Clone(k.retired)}
	if next.retired == nil {
		next.retired = map[[2]string]uint64{}
	}
	for _, r := range l.Retired {
		id := [2]string{r.Connection, r.Slot}
		next.retired[id] = max(next.retired[id], r.UpTo)
	}
	if err := next.list().Check(); err != nil {
		return err
	}
	*k = next
	return nil
}

func (k known) list() poolwire.List {
	l := poolwire.List{Highest: k.highest}
	for id, n := range k.retired {
		l.Retired = append(l.Retired, poolwire.Retirement{Connection: id[0], Slot: id[1], UpTo: n})
	}
	return l
}

// Remove orders the store of a managed workspace removed.
func (f *Fake) Remove(_ testing.TB, workspace string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.stores[workspace]
	if s.app == "" {
		return errors.New("an ordinary workspace's store is its host's")
	}
	s.removing, s.permit = true, nil
	if s.offer != nil {
		f.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Remove{Remove: &brokerv1.RemoveStore{Store: s.offer.GetStore()}}})
	}
	return nil
}

// Again asks for another store once the pool said that nothing is left of the one there was.
func (f *Fake) Again(_ testing.TB, workspace string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.stores[workspace]
	if !s.removing {
		return nil
	}
	if !s.gone {
		return errors.New("the store may still be there")
	}
	f.stores[workspace] = &fakeStore{workspace: workspace, app: s.app, ordered: map[[2]string]bool{}, former: append(s.former, s.offer.GetStore())}
	f.send(enrol(f.stores[workspace]))
	return nil
}

// was reports whether ref is a store that the workspace had before.
func (s *fakeStore) was(ref *brokerv1.StoreRef) bool {
	return slices.ContainsFunc(s.former, func(o *brokerv1.StoreRef) bool { return same(o, ref) })
}

// Restart is a crash and a new start: what the gateway hadn't stored is gone.
func (f *Fake) Restart(testing.TB) Target {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.link != nil {
		f.link.end(errors.New("the gateway stops"))
		f.link = nil
	}
	for _, s := range f.stores {
		s.word = nil
	}
	return f.Target()
}

func enrol(s *fakeStore) *brokerv1.PoolGatewayFrame {
	e := &brokerv1.EnrolStore{Workspace: s.workspace, App: s.app}
	if n := len(s.former); n > 0 {
		e.After = s.former[n-1].GetEnrolmentId()
	}
	return &brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Enrol{Enrol: e}}
}

// send queues a frame on the pool's present connection, if there is one. Callers hold f.mu.
func (f *Fake) send(fr *brokerv1.PoolGatewayFrame) {
	if f.link == nil {
		return
	}
	fr.Epoch = f.link.epoch
	f.link.put(fr)
}

func (f *Fake) refuse(ref *brokerv1.StoreRef, code brokerv1.StoreRefusal_Code) {
	f.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Refusal{Refusal: &brokerv1.StoreRefusal{Store: ref, Code: code}}})
}

// Expired is the pool's certificate, signed anew so that it has just expired: what a pool has that was off for longer than
// its certificate lives. A short CertLife would do that too, but could end before the join is through.
func (f *Fake) Expired(der []byte) ([]byte, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.cas["pool"]
	c.NotAfter = time.Now().Add(-time.Second)
	return x509.CreateCertificate(rand.Reader, c, a.cert, c.PublicKey, a.key)
}

// issue makes a certificate for the CSR, whose key and name must be the broker's. Callers hold f.mu.
func (f *Fake) issue(ca string, csrDER, identity []byte) ([]byte, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("csr")
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, identity) || csr.Subject.CommonName != grant.BrokerID(pub) {
		return nil, errors.New("csr names another broker")
	}
	f.serial++
	a := f.cas[ca]
	return x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(f.serial), Subject: csr.Subject,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(f.CertLife), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, a.cert, pub, a.key)
}

type peerKey struct{}

func withPeer(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			r = r.WithContext(context.WithValue(r.Context(), peerKey{}, r.TLS.PeerCertificates[0]))
		}
		h.ServeHTTP(w, r)
	})
}

// peer says which CA signed the client's certificate, and for which broker. The CA decides, not the certificate's names. One that has
// expired counts only where it is renewed.
func (f *Fake) peer(ctx context.Context, renews bool) (ca, broker string, pub ed25519.PublicKey) {
	c, _ := ctx.Value(peerKey{}).(*x509.Certificate)
	if c == nil {
		return "", "", nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	at := time.Now()
	if renews && at.After(c.NotAfter) {
		at = c.NotAfter
	}
	for name, a := range f.cas {
		roots := x509.NewCertPool()
		roots.AddCert(a.cert)
		if _, err := c.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
			pub, _ := c.PublicKey.(ed25519.PublicKey)
			return name, grant.BrokerID(pub), pub
		}
	}
	return "", "", nil
}

var errRevoked = denied("broker revoked")

func denied(why string) error { return connect.NewError(connect.CodePermissionDenied, errors.New(why)) }

type poolService struct{ f *Fake }

func (s *poolService) RenewCertificate(ctx context.Context, req *connect.Request[brokerv1.RenewCertificateRequest]) (*connect.Response[brokerv1.RenewCertificateResult], error) {
	ca, _, pub := s.f.peer(ctx, true)
	if ca != "pool" {
		return nil, denied("not a pool")
	}
	return s.f.renew(ca, pub, req)
}

func (f *Fake) renew(ca string, pub ed25519.PublicKey, req *connect.Request[brokerv1.RenewCertificateRequest]) (*connect.Response[brokerv1.RenewCertificateResult], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gone[grant.BrokerID(pub)] {
		return nil, errRevoked
	}
	der, err := f.issue(ca, req.Msg.GetCsr(), pub)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&brokerv1.RenewCertificateResult{Certificate: der}), nil
}

func (s *poolService) Connect(ctx context.Context, stream *connect.BidiStream[brokerv1.PoolFrame, brokerv1.PoolGatewayFrame]) error {
	f := s.f
	ca, id, _ := f.peer(ctx, false)
	f.mu.Lock()
	hangUp, gone := f.hangUp, f.gone[id]
	f.mu.Unlock()
	switch {
	case hangUp:
		panic(http.ErrAbortHandler) //nolint:forbidigo // net/http's abort sentinel, recovered by the server
	case ca != "pool":
		return denied("not a pool")
	case gone:
		return errRevoked
	}
	first, err := stream.Receive()
	if err != nil {
		return err
	}
	if h := first.GetHello(); h == nil || h.GetProtocol() != poolwire.Protocol {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("hello"))
	} else if !poolwire.ValidHello(h.GetVersion(), h.GetRun()) {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("version or run"))
	} else if h.GetPoolId() != id {
		return denied("another pool's id")
	}
	ctx, end := context.WithCancelCause(ctx)
	defer end(nil)
	l := &link{nonce: make([]byte, poolwire.NonceSize), pool: id, end: end, wake: make(chan struct{}, 1)}
	_, _ = rand.Read(l.nonce)
	f.mu.Lock()
	if f.link != nil {
		f.link.end(errors.New("the pool connected again"))
	}
	f.epoch++
	l.epoch = f.epoch
	f.link = l
	if f.script != nil {
		f.script.connected(l, first.GetHello())
		f.mu.Unlock()
		return f.serve(ctx, l, stream, end)
	}
	f.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Welcome{Welcome: &brokerv1.PoolWelcome{
		Protocol: poolwire.Protocol, Nonce: l.nonce}}})
	for _, st := range f.stores {
		st.word = nil
		if st.offer == nil && !st.removing {
			f.send(enrol(st))
		}
	}
	f.mu.Unlock()
	return f.serve(ctx, l, stream, end)
}

// serve moves the frames of a connection until it ends.
func (f *Fake) serve(ctx context.Context, l *link, stream *connect.BidiStream[brokerv1.PoolFrame, brokerv1.PoolGatewayFrame], end context.CancelCauseFunc) error {
	defer func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.script != nil {
			f.script.gone(l)
		}
		if f.link == l {
			f.link = nil
		}
	}()
	go func() {
		for {
			if f.script != nil {
				f.script.mayRead()
			}
			fr, err := stream.Receive()
			if err != nil {
				end(err)
				return
			}
			f.receive(l, fr)
		}
	}()
	for {
		select {
		case <-l.wake:
			f.mu.Lock()
			frames := l.queue
			l.queue = nil
			f.mu.Unlock()
			for _, fr := range frames {
				if err := stream.Send(fr); err != nil {
					return err
				}
				f.mu.Lock()
				l.size -= proto.Size(fr)
				f.mu.Unlock()
			}
		case <-ctx.Done():
			return connect.NewError(connect.CodeAborted, context.Cause(ctx))
		}
	}
}

func (f *Fake) receive(l *link, fr *brokerv1.PoolFrame) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.script != nil {
		f.script.heard(l, fr)
		return
	}
	if f.link != l || fr.GetEpoch() != l.epoch {
		return
	}
	switch m := fr.GetFrame().(type) {
	case *brokerv1.PoolFrame_Offer:
		f.offered(l, m.Offer)
	case *brokerv1.PoolFrame_Standing:
		if s := f.bound(l, m.Standing.GetStore()); s != nil {
			f.standing(l, s, m.Standing)
		}
	case *brokerv1.PoolFrame_CaughtUp:
		if s := f.bound(l, m.CaughtUp.GetStore()); s != nil {
			f.caughtUp(l, s, m.CaughtUp)
		}
	case *brokerv1.PoolFrame_Removed:
		// It counts also when the gateway ordered nothing: a gateway from a backup has forgotten its order.
		if s := f.stores[m.Removed.GetStore().GetWorkspace()]; s != nil && s.offer != nil && s.pool == l.pool && same(s.offer.GetStore(), m.Removed.GetStore()) {
			s.removing, s.gone, s.permit = true, true, nil
		} else if s != nil && s.offer == nil && s.was(m.Removed.GetStore()) {
			f.send(enrol(s)) // the pool had it still when it was asked for the next one
		}
	}
}

func same(a, b *brokerv1.StoreRef) bool {
	return a.GetEnrolmentId() == b.GetEnrolmentId() && a.GetWorkspace() == b.GetWorkspace() && a.GetBrokerId() == b.GetBrokerId()
}

func (f *Fake) offered(l *link, o *brokerv1.StoreOffer) {
	ref := o.GetStore()
	s := f.stores[ref.GetWorkspace()]
	signed := poolwire.VerifyOffer(poolwire.Offer{Pool: l.pool, Epoch: l.epoch, Nonce: l.nonce, Enrolment: ref.GetEnrolmentId(),
		Workspace: ref.GetWorkspace(), Broker: ref.GetBrokerId(), App: o.GetApp(), Identity: o.GetIdentityPub(),
		Sealing: o.GetSealingPub(), SealingSig: o.GetSealingPubSig(), CSR: o.GetCsr()}, o.GetSignature())
	switch {
	case s == nil:
		f.refuse(ref, brokerv1.StoreRefusal_CODE_UNKNOWN)
		return
	case !signed || !sas.VerifySealingKey(o.GetIdentityPub(), o.GetSealingPub(), o.GetSealingPubSig()):
		f.refuse(ref, brokerv1.StoreRefusal_CODE_BAD_SIGNATURE)
		return
	case s.removing, s.was(ref):
		f.refuse(ref, brokerv1.StoreRefusal_CODE_REMOVED)
		return
	case slices.ContainsFunc(s.former, func(o *brokerv1.StoreRef) bool { return o.GetBrokerId() == ref.GetBrokerId() }):
		f.refuse(ref, brokerv1.StoreRefusal_CODE_CONFLICT)
		return
	case o.GetApp() != s.app || ref.GetEnrolmentId() == "" || ref.GetBrokerId() != grant.BrokerID(o.GetIdentityPub()),
		s.offer != nil && (s.pool != l.pool || !same(s.offer.GetStore(), ref) || !bytes.Equal(s.offer.GetSealingPub(), o.GetSealingPub())):
		f.refuse(ref, brokerv1.StoreRefusal_CODE_CONFLICT)
		return
	}
	der, err := f.issue(s.workspace, o.GetCsr(), o.GetIdentityPub())
	if err != nil {
		f.refuse(ref, brokerv1.StoreRefusal_CODE_CONFLICT)
		return
	}
	if s.offer == nil {
		s.offer, s.pool = o, l.pool
	}
	f.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Binding{Binding: &brokerv1.StoreBinding{Store: ref, Certificate: der,
		TrustBundle: f.cas[s.workspace].bundle, GroupConfig: groupConfig()}}})
}

// bound returns the store that a frame names, or refuses the frame.
func (f *Fake) bound(l *link, ref *brokerv1.StoreRef) *fakeStore {
	s := f.stores[ref.GetWorkspace()]
	switch {
	case s != nil && s.was(ref): // as below
		f.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Remove{Remove: &brokerv1.RemoveStore{Store: ref}}})
	case s == nil || s.offer == nil:
		f.refuse(ref, brokerv1.StoreRefusal_CODE_UNKNOWN)
	case s.pool != l.pool || !same(s.offer.GetStore(), ref):
		f.refuse(ref, brokerv1.StoreRefusal_CODE_CONFLICT)
	case s.removing: // it came back, from a backup
		f.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Remove{Remove: &brokerv1.RemoveStore{Store: ref}}})
	default:
		return s
	}
	return nil
}

func (f *Fake) standing(link *link, s *fakeStore, m *brokerv1.StoreStanding) {
	l, err := link.heard.Add(m.GetStore().GetEnrolmentId(), m.GetHighest(), fromWire(m.GetRetired()), m.GetPart(), m.GetParts())
	if err == nil && l != nil {
		err = s.reported(*l)
	}
	switch {
	case errors.Is(err, poolwire.ErrTooMuch):
		f.refuse(m.GetStore(), brokerv1.StoreRefusal_CODE_TOO_MUCH)
	case err != nil:
		f.refuse(m.GetStore(), brokerv1.StoreRefusal_CODE_INVALID)
	case l != nil:
		f.sendWord(s)
	}
}

func (f *Fake) sendWord(s *fakeStore) {
	word := s.list()
	s.word = word.Digest()
	parts := word.Parts()
	for i, p := range parts {
		f.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Word{Word: &brokerv1.StoreWord{Store: s.offer.GetStore(),
			Highest: word.Highest, Orders: toWire(p), Part: uint32(i), Parts: uint32(len(parts)), Digest: s.word}}}) //nolint:gosec // G115: few parts
	}
}

func (f *Fake) caughtUp(l *link, s *fakeStore, m *brokerv1.StoreCaughtUp) {
	if s.word == nil || !bytes.Equal(m.GetDigest(), s.word) {
		f.refuse(m.GetStore(), brokerv1.StoreRefusal_CODE_INVALID)
		return
	}
	// Under the same lock as every order. One that came since the word would otherwise be in no word and in no tunnel.
	if !bytes.Equal(s.list().Digest(), s.word) {
		f.sendWord(s)
		return
	}
	if s.permit == nil || s.permitEpoch != l.epoch {
		s.permit, s.permitEpoch = make([]byte, poolwire.NonceSize), l.epoch
		_, _ = rand.Read(s.permit)
	}
	f.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Permit{Permit: &brokerv1.StorePermit{Store: m.GetStore(), Permit: s.permit}}})
}

func fromWire(rs []*brokerv1.Retirement) []poolwire.Retirement {
	out := make([]poolwire.Retirement, 0, len(rs))
	for _, r := range rs {
		out = append(out, poolwire.Retirement{Connection: r.GetConnectionId(), Slot: r.GetSlot(), UpTo: r.GetUpTo()})
	}
	return out
}

func toWire(rs []poolwire.Retirement) []*brokerv1.Retirement {
	out := make([]*brokerv1.Retirement, 0, len(rs))
	for _, r := range rs {
		out = append(out, &brokerv1.Retirement{ConnectionId: r.Connection, Slot: r.Slot, UpTo: r.UpTo})
	}
	return out
}

func signedBy(csrDER, identity []byte) bool {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		return false
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	return ok && bytes.Equal(pub, identity)
}

type tunnelService struct{ f *Fake }

func (s *tunnelService) Register(_ context.Context, req *connect.Request[brokerv1.RegisterRequest]) (*connect.Response[brokerv1.RegisterResult], error) {
	f, m := s.f, req.Msg
	if !sas.VerifySealingKey(m.GetIdentityPub(), m.GetSealingPub(), m.GetSealingPubSig()) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("sealing_pub_sig"))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	k := f.tokens[m.GetJoinToken()]
	if k != nil && !k.used && k.pool == m.GetPool() && f.gone[grant.BrokerID(m.GetIdentityPub())] && signedBy(m.GetCsr(), m.GetIdentityPub()) {
		return nil, errRevoked
	}
	if k == nil || k.used || k.pool != m.GetPool() ||
		k.identity != nil && (!bytes.Equal(k.identity, m.GetIdentityPub()) || !bytes.Equal(k.sealing, m.GetSealingPub())) {
		return nil, denied("join token")
	}
	if k.identity == nil {
		for _, o := range f.tokens { // an approved key joins again as what it was approved for, and a waiting one keeps its token
			if !bytes.Equal(o.identity, m.GetIdentityPub()) {
				continue
			}
			if !o.approved || o.pool != k.pool || !bytes.Equal(o.sealing, m.GetSealingPub()) || !signedBy(m.GetCsr(), m.GetIdentityPub()) {
				return nil, denied("join token")
			}
			k.approved = true
		}
	}
	k.identity, k.sealing = m.GetIdentityPub(), m.GetSealingPub()
	res := &brokerv1.RegisterResult{BrokerId: grant.BrokerID(m.GetIdentityPub()), Status: brokerv1.RegisterResult_STATUS_PENDING}
	if k.approved {
		ca := "broker"
		if k.pool {
			ca = "pool"
		}
		der, err := f.issue(ca, m.GetCsr(), m.GetIdentityPub())
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
		k.used = true
		res.Certificate, res.Status = der, brokerv1.RegisterResult_STATUS_ACTIVE
		res.TrustBundle, res.GroupConfig = f.cas[ca].bundle, groupConfig()
	}
	return connect.NewResponse(res), nil
}

func (s *tunnelService) RenewCertificate(ctx context.Context, req *connect.Request[brokerv1.RenewCertificateRequest]) (*connect.Response[brokerv1.RenewCertificateResult], error) {
	ca, _, pub := s.f.peer(ctx, true)
	if ca == "" || ca == "pool" {
		return nil, denied("not a broker")
	}
	return s.f.renew(ca, pub, req)
}

// Connect admits a tunnel and then keeps it until the broker ends it.
func (s *tunnelService) Connect(ctx context.Context, stream *connect.BidiStream[brokerv1.BrokerFrame, brokerv1.GatewayFrame]) error {
	ca, id, _ := s.f.peer(ctx, false)
	first, err := stream.Receive()
	if err != nil {
		return err
	}
	h := first.GetHello()
	if s.f.script != nil {
		return s.f.script.tunnel(ctx, ca, h, stream)
	}
	if h == nil || h.GetBrokerId() != id || !s.f.admits(ca, id, h.GetPoolPermit()) {
		return denied("tunnel")
	}
	if err := stream.Send(welcome()); err != nil {
		return err
	}
	for {
		fr, err := stream.Receive()
		if err != nil {
			return nil //nolint:nilerr // the broker ended it
		}
		if o := fr.GetState().GetConsents().GetSignIns(); o != nil {
			s.f.mu.Lock()
			if s.f.signIns == nil {
				s.f.signIns = map[string]*brokerv1.SignInOffers{}
			}
			s.f.signIns[ca] = o
			s.f.mu.Unlock()
		}
	}
}

// SignIns is what the workspace's store reported last of the sign-ins it offers, nil before it did.
func (f *Fake) SignIns(workspace string) *brokerv1.SignInOffers {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.signIns[workspace]
}

func welcome() *brokerv1.GatewayFrame {
	return &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Welcome{Welcome: &brokerv1.Welcome{Selected: 1}}}
}

func (f *Fake) admits(ca, id string, permit []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch ca {
	case "", "pool":
		return false
	case "broker":
		return len(permit) == 0
	}
	s := f.stores[ca]
	return s.offer != nil && s.offer.GetStore().GetBrokerId() == id && !s.removing && f.link != nil && s.permitEpoch == f.link.epoch &&
		len(permit) == poolwire.NonceSize && bytes.Equal(permit, s.permit)
}
