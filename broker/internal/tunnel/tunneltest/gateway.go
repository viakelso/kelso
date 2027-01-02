// Package tunneltest is a test gateway for the broker tunnel: an HTTP/2 TLS server that serves /.well-known/kelso
// with a TLS binding signed by a gateway identity key, the Tunnel service (Register with admin approval, Connect,
// RenewCertificate) over mTLS with a broker CA, and a grant keyset. Tests drive each Connect session frame by frame.
//
// It is test support: it uses throwaway keys and is never part of a broker build.
package tunneltest

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/sas"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// Fixed identifiers of the test gateway.
const (
	Workspace   = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	Group       = "bgr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	JoinToken   = "kelso_join_1_secret" //nolint:gosec // G101: a test token
	JoinTokenID = "join_1"
	// JoinToken2 is a second token of the same workspace (a re-run of an installer mints a new one).
	JoinToken2   = "kelso_join_2_secret" //nolint:gosec // G101: a test token
	JoinToken2ID = "join_2"
	GrantKid     = "gk_1"
)

// Gateway is a running test gateway.
type Gateway struct {
	URL             string
	GID             []byte // the join token's gateway identity
	TrustBundle     []byte
	TrustBundleHash []byte
	Keyset          grant.Keyset
	GrantKey        cose.Ed25519Signer
	// CertLife is the life of issued broker certificates (default 24 h).
	CertLife time.Duration
	// Ahead is how far the gateway's clock is ahead when it signs a certificate.
	Ahead time.Duration
	// Group is the group a join puts the broker in (default the constant).
	Group string
	// FileProtocol is the Welcome.file_protocol the gateway announces (default 0, a gateway before file support).
	FileProtocol uint32
	// ReceiptVersion is the Welcome.receipt_version the gateway announces (default 0, a gateway before receipts with an opening).
	ReceiptVersion uint32
	// OAuthCallback is the Welcome.oauth_callback the gateway announces (default none, a gateway before it).
	OAuthCallback string
	// Approvers is the dCBOR approver-set RegisterResult carries (26 Pinned approvers), ApproverOffer the one Welcome
	// offers and an ApproversRequest is answered with (change it during a session with SetApproverOffer). Empty: none.
	Approvers     []byte
	ApproverOffer []byte
	// IgnoreApprovers: ApproversRequest goes unanswered, as by a gateway before 26.
	IgnoreApprovers bool
	// MaxResponseBody is the Welcome.max_response_body the gateway announces (default 0, a gateway before it).
	MaxResponseBody uint64
	// MaxRequestBody and MaxRequestHeaders are the Welcome's request sizes (0: tunnelwire's defaults).
	MaxRequestBody, MaxRequestHeaders uint64

	srv      *httptest.Server
	caKey    ed25519.PrivateKey
	ca       *x509.Certificate
	sessions chan *Session

	mu          sync.Mutex
	idKey       ed25519.PrivateKey
	chain       [][]byte
	binding     []byte
	noBinding   bool
	pending     int               // Register calls still answered PENDING
	registered  map[string][]byte // join token -> the identity key it is bound to
	tokenOf     map[string]string // identity key -> the join token id it registered with
	joined      map[string]bool   // the identity keys whose join was approved
	revoked     map[string]bool   // broker ids an admin revoked
	hangUp      bool
	registers   int
	renewals    int
	discoveries int
	serial      int64
	active      []*Session
}

// Start runs a test gateway until the test ends.
func Start(t testing.TB) *Gateway {
	t.Helper()
	g := &Gateway{CertLife: 24 * time.Hour, Group: Group, sessions: make(chan *Session, 16), registered: map[string][]byte{},
		tokenOf: map[string]string{}, joined: map[string]bool{}, revoked: map[string]bool{}, serial: 1}
	_, g.idKey, _ = ed25519.GenerateKey(rand.Reader)
	g.GID = gatewayid.GID(g.idKey.Public().(ed25519.PublicKey))
	_, g.caKey, _ = ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kelso test broker CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, g.caKey.Public(), g.caKey)
	if err != nil {
		t.Fatal(err)
	}
	g.ca, _ = x509.ParseCertificate(der)
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	g.GrantKey = cose.Ed25519Signer{Kid: GrantKid, Priv: gpriv}
	g.Keyset = grant.Keyset{V: 1, Wsp: Workspace, Seq: 1, Iat: uint64(time.Now().Add(-40 * 24 * time.Hour).Unix()), //nolint:gosec // test time
		Keys: []grant.KeysetKey{{Kid: GrantKid, Alg: grant.AlgEd25519, Pub: gpub}}}
	ksDoc, err := grant.SignKeyset(context.Background(), g.GrantKey, g.Keyset)
	if err != nil {
		t.Fatal(err)
	}
	g.TrustBundle, err = grant.EncodeTrustBundle(grant.TrustBundle{V: 1, Wsp: Workspace, Keyset: ksDoc, BrokerCA: der,
		GatewayIdentity: g.GID})
	if err != nil {
		t.Fatal(err)
	}
	g.TrustBundleHash = grant.TrustBundleHash(g.TrustBundle)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/kelso", g.wellKnown)
	path, h := brokerv1connect.NewTunnelHandler(&service{g: g})
	mux.Handle(path, peerCert(h))
	g.srv = httptest.NewUnstartedServer(mux)
	g.srv.EnableHTTP2 = true
	// As the real gateway: an expired certificate passes the handshake, and renews itself but opens no session.
	g.srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return nil
			}
			return cs.PeerCertificates[0].CheckSignatureFrom(g.ca)
		}}
	g.srv.StartTLS()
	t.Cleanup(g.Close)
	g.URL = g.srv.URL
	g.mu.Lock()
	g.signBindingLocked()
	g.mu.Unlock()
	return g
}

// SetOrigin makes url the gateway's origin, while it goes on listening where it did.
func (g *Gateway) SetOrigin(url string) {
	g.mu.Lock()
	g.URL = url
	g.signBindingLocked()
	g.mu.Unlock()
}

// Close drops every session and stops the server.
func (g *Gateway) Close() {
	g.DropAll()
	g.srv.Close()
}

// RootCAs trusts the server's TLS certificate.
func (g *Gateway) RootCAs() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(g.srv.Certificate())
	return p
}

// BrokerCA returns the broker CA certificate (DER).
func (g *Gateway) BrokerCA() []byte { return g.ca.Raw }

func (g *Gateway) spki() []byte {
	h := sha256.Sum256(g.srv.Certificate().RawSubjectPublicKeyInfo)
	return h[:]
}

func (g *Gateway) signBindingLocked() {
	o, _ := gatewayid.CanonicalOrigin(g.URL)
	now := time.Now()
	b, err := gatewayid.SignBinding(context.Background(), gatewayid.NewSigner(g.idKey), gatewayid.Binding{V: 1,
		Origin: o, SPKI: [][]byte{g.spki()}, Iat: uint64(now.Add(-time.Minute).Unix()), //nolint:gosec // test time
		Exp: uint64(now.Add(24 * time.Hour).Unix())}) //nolint:gosec // test time
	if err != nil {
		panic(err) //nolint:forbidigo // test support
	}
	g.binding = b
}

// BreakBinding makes the discovery document omit (true) or serve (false) a binding for the presented TLS key.
func (g *Gateway) BreakBinding(broken bool) {
	g.mu.Lock()
	g.noBinding = broken
	g.mu.Unlock()
}

// RotateIdentity moves the gateway to a new identity key; with chained, the old key signs the rotation statement.
func (g *Gateway) RotateIdentity(chained bool) []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, next, _ := ed25519.GenerateKey(rand.Reader)
	if chained {
		st, err := gatewayid.SignRotation(context.Background(), gatewayid.NewSigner(g.idKey), gatewayid.Rotation{V: 1,
			Prev: gatewayid.GID(g.idKey.Public().(ed25519.PublicKey)), Next: next.Public().(ed25519.PublicKey),
			Iat: uint64(time.Now().Unix())}) //nolint:gosec // test time
		if err != nil {
			panic(err) //nolint:forbidigo // test support
		}
		g.chain = append(g.chain, st)
	} else {
		g.chain = nil
	}
	g.idKey = next
	g.signBindingLocked()
	return gatewayid.GID(next.Public().(ed25519.PublicKey))
}

// SetPending makes the next n Register calls answer PENDING.
func (g *Gateway) SetPending(n int) {
	g.mu.Lock()
	g.pending = n
	g.mu.Unlock()
}

// Revoke makes Register refuse a broker id as revoked.
func (g *Gateway) Revoke(brokerID string) {
	g.mu.Lock()
	g.revoked[brokerID] = true
	g.mu.Unlock()
}

// HangUp makes Connect end every stream before its Hello, without a reason.
func (g *Gateway) HangUp() {
	g.mu.Lock()
	g.hangUp = true
	g.mu.Unlock()
}

// Spend uses a join token up: the join that bound it is over.
func (g *Gateway) Spend(token string) {
	g.mu.Lock()
	g.registered[token] = nil
	g.mu.Unlock()
}

// Counts returns how many Register, RenewCertificate and discovery requests the gateway served.
func (g *Gateway) Counts() (registers, renewals, discoveries int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.registers, g.renewals, g.discoveries
}

// NextKeyset signs a keyset with seq+1 and a new key, signed by the current grant key, and makes it current.
func (g *Gateway) NextKeyset(t testing.TB, iat time.Time) []byte {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	kid := "gk_" + big.NewInt(int64(g.Keyset.Seq+1)).String()                                  //nolint:gosec // test seq
	next := grant.Keyset{V: 1, Wsp: Workspace, Seq: g.Keyset.Seq + 1, Iat: uint64(iat.Unix()), //nolint:gosec // test time
		Keys: append(append([]grant.KeysetKey(nil), g.Keyset.Keys...), grant.KeysetKey{Kid: kid, Alg: grant.AlgEd25519, Pub: pub})}
	doc, err := grant.SignKeyset(context.Background(), g.GrantKey, next)
	if err != nil {
		t.Fatal(err)
	}
	g.Keyset = next
	g.GrantKey = cose.Ed25519Signer{Kid: kid, Priv: priv}
	return doc
}

// PruneKeyset returns the next keyset with only the newest key left, signed by it, as the gateway sends once the
// previous grant key's overlap has ended.
func (g *Gateway) PruneKeyset(t testing.TB, iat time.Time) []byte {
	t.Helper()
	next := grant.Keyset{V: 1, Wsp: Workspace, Seq: g.Keyset.Seq + 1, Iat: uint64(iat.Unix()), //nolint:gosec // test time
		Keys: []grant.KeysetKey{g.Keyset.Keys[len(g.Keyset.Keys)-1]}}
	doc, err := grant.SignKeyset(context.Background(), g.GrantKey, next)
	if err != nil {
		t.Fatal(err)
	}
	g.Keyset = next
	return doc
}

func (g *Gateway) wellKnown(w http.ResponseWriter, _ *http.Request) {
	g.mu.Lock()
	g.discoveries++
	d := gatewayid.Discovery{IdentityPub: g.idKey.Public().(ed25519.PublicKey), TLSBinding: g.binding,
		IdentityChain: g.chain}
	broken := g.noBinding
	g.mu.Unlock()
	if broken {
		// A binding for another TLS key.
		other := sha256.Sum256([]byte("another key"))
		o, _ := gatewayid.CanonicalOrigin(g.URL)
		now := time.Now()
		g.mu.Lock()
		d.TLSBinding, _ = gatewayid.SignBinding(context.Background(), gatewayid.NewSigner(g.idKey), gatewayid.Binding{V: 1,
			Origin: o, SPKI: [][]byte{other[:]}, Iat: uint64(now.Unix()), Exp: uint64(now.Add(time.Hour).Unix())}) //nolint:gosec // test time
		g.mu.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(d.Encode())
}

// issue signs a broker certificate for a CSR.
func (g *Gateway) issue(csrDER []byte) ([]byte, string, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		return nil, "", errors.New("bad csr")
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, "", errors.New("csr key is not Ed25519")
	}
	brk := grant.BrokerID(pub)
	if csr.Subject.CommonName != brk {
		return nil, "", errors.New("csr names another broker")
	}
	g.mu.Lock()
	g.serial++
	serial := g.serial
	g.mu.Unlock()
	now := time.Now().Add(g.Ahead)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{CommonName: brk}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(g.CertLife),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		g.ca, pub, g.caKey)
	return der, brk, err
}

// Expired is the same certificate, signed anew so that it has just expired: what a broker has that was off for longer than
// its certificate lives. A short CertLife would do that too, but could end before the join is through.
func (g *Gateway) Expired(der []byte) ([]byte, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c.NotAfter = time.Now().Add(-time.Second)
	return x509.CreateCertificate(rand.Reader, c, g.ca, c.PublicKey, g.caKey)
}

type peerKey struct{}

// peerCert puts the verified client certificate in the request context.
func peerCert(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			r = r.WithContext(context.WithValue(r.Context(), peerKey{}, r.TLS.PeerCertificates[0]))
		}
		h.ServeHTTP(w, r)
	})
}

func peer(ctx context.Context) *x509.Certificate {
	c, _ := ctx.Value(peerKey{}).(*x509.Certificate)
	return c
}

type service struct{ g *Gateway }

func (s *service) Register(_ context.Context, req *connect.Request[brokerv1.RegisterRequest]) (*connect.Response[brokerv1.RegisterResult], error) {
	g := s.g
	m := req.Msg
	tokenID, ok := map[string]string{JoinToken: JoinTokenID, JoinToken2: JoinToken2ID}[m.GetJoinToken()]
	if !ok {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("join token unknown"))
	}
	if !sas.VerifySealingKey(m.GetIdentityPub(), m.GetSealingPub(), m.GetSealingPubSig()) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("sealing_pub_sig"))
	}
	g.mu.Lock()
	g.registers++
	if g.revoked[grant.BrokerID(m.GetIdentityPub())] {
		g.mu.Unlock()
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("broker revoked"))
	}
	if prev, ok := g.registered[m.GetJoinToken()]; ok && string(prev) != string(m.GetIdentityPub()) {
		g.mu.Unlock()
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("join token bound to another key"))
	}
	// A waiting broker stays with its token; an active one joins again with a new one.
	if prev, ok := g.tokenOf[string(m.GetIdentityPub())]; ok && prev != tokenID && !g.joined[string(m.GetIdentityPub())] {
		g.mu.Unlock()
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("join token refused"))
	}
	g.registered[m.GetJoinToken()] = m.GetIdentityPub()
	g.tokenOf[string(m.GetIdentityPub())] = tokenID
	pending := g.pending > 0
	if pending {
		g.pending--
	} else {
		g.joined[string(m.GetIdentityPub())] = true
	}
	g.mu.Unlock()
	code, _ := sas.Derive(m.GetIdentityPub(), m.GetSealingPub(), g.GID, tokenID)
	brk := grant.BrokerID(m.GetIdentityPub())
	if pending {
		return connect.NewResponse(&brokerv1.RegisterResult{BrokerId: brk, Status: brokerv1.RegisterResult_STATUS_PENDING,
			Sas: code}), nil
	}
	der, issued, err := g.issue(m.GetCsr())
	if err != nil || issued != brk {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("csr"))
	}
	gc, _ := dcbor.Marshal(map[string]any{"v": 1, "group": g.Group})
	return connect.NewResponse(&brokerv1.RegisterResult{BrokerId: brk, Certificate: der, TrustBundle: g.TrustBundle,
		GroupConfig: gc, Status: brokerv1.RegisterResult_STATUS_ACTIVE, Sas: code, Approvers: g.Approvers}), nil
}

func (s *service) RenewCertificate(ctx context.Context, req *connect.Request[brokerv1.RenewCertificateRequest]) (*connect.Response[brokerv1.RenewCertificateResult], error) {
	p := peer(ctx)
	if p == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("no client certificate"))
	}
	s.g.mu.Lock()
	revoked := s.g.revoked[p.Subject.CommonName]
	s.g.mu.Unlock()
	if revoked {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("broker revoked"))
	}
	der, brk, err := s.g.issue(req.Msg.GetCsr())
	if err != nil || brk != p.Subject.CommonName {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("csr"))
	}
	s.g.mu.Lock()
	s.g.renewals++
	s.g.mu.Unlock()
	return connect.NewResponse(&brokerv1.RenewCertificateResult{Certificate: der}), nil
}

func (s *service) Connect(ctx context.Context, stream *connect.BidiStream[brokerv1.BrokerFrame, brokerv1.GatewayFrame]) error {
	p := peer(ctx)
	if p == nil || time.Now().After(p.NotAfter) || time.Now().Before(p.NotBefore) {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("client certificate not valid"))
	}
	s.g.mu.Lock()
	revoked, hangUp := s.g.revoked[p.Subject.CommonName], s.g.hangUp
	s.g.mu.Unlock()
	if hangUp {
		panic(http.ErrAbortHandler) //nolint:forbidigo // net/http's abort sentinel, recovered by the server
	}
	if revoked {
		return connect.NewError(connect.CodePermissionDenied, errors.New("broker revoked"))
	}
	f, err := stream.Receive()
	if err != nil {
		return err
	}
	h := f.GetHello()
	if h == nil || h.GetBrokerId() != p.Subject.CommonName {
		return connect.NewError(connect.CodePermissionDenied, errors.New("hello"))
	}
	if err := stream.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Welcome{Welcome: &brokerv1.Welcome{
		Selected: 1, ServerTimeUnixMs: time.Now().UnixMilli(), FileProtocol: s.g.FileProtocol, ReceiptVersion: s.g.ReceiptVersion,
		Approvers: s.g.offer(), OauthCallback: s.g.OAuthCallback, MaxResponseBody: s.g.MaxResponseBody,
		MaxRequestBody:    cmp.Or(s.g.MaxRequestBody, tunnelwire.DefaultMaxRequest),
		MaxRequestHeaders: cmp.Or(s.g.MaxRequestHeaders, tunnelwire.DefaultMaxHeaders)}}}); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ss := &Session{Hello: h, Cert: p, recv: make(chan *brokerv1.BrokerFrame, 256), send: make(chan *brokerv1.GatewayFrame),
		drop: cancel, done: ctx.Done(), gate: make(chan struct{})}
	close(ss.gate)
	s.g.mu.Lock()
	s.g.active = append(s.g.active, ss)
	s.g.mu.Unlock()
	s.g.sessions <- ss
	go func() {
		defer close(ss.recv)
		for {
			select {
			case <-ss.reading():
			case <-ctx.Done():
				return
			}
			f, err := stream.Receive()
			if err != nil {
				cancel()
				return
			}
			ss.mu.Lock()
			ss.frames = append(ss.frames, f)
			ss.mu.Unlock()
			if r := f.GetApproversRequest(); r != nil && !s.g.ignoreApprovers() {
				go func() {
					_ = ss.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_ApproverOffer{
						ApproverOffer: &brokerv1.ApproverOffer{RequestId: r.GetRequestId(), Approvers: s.g.offer()}}})
				}()
			}
			select {
			case ss.recv <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return connect.NewError(connect.CodeUnavailable, errors.New("dropped"))
		case f := <-ss.send:
			if err := stream.Send(f); err != nil {
				return err
			}
		}
	}
}

// SetApproverOffer changes the approver set the gateway offers from now on (an owner added or removed a passkey).
func (g *Gateway) SetApproverOffer(b []byte) {
	g.mu.Lock()
	g.ApproverOffer = b
	g.mu.Unlock()
}

func (g *Gateway) offer() []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ApproverOffer
}

func (g *Gateway) ignoreApprovers() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.IgnoreApprovers
}

// DropAll ends every active session.
func (g *Gateway) DropAll() {
	g.mu.Lock()
	act := g.active
	g.active = nil
	g.mu.Unlock()
	for _, s := range act {
		s.Drop()
	}
}

// Session waits for the next tunnel session (after its Hello and Welcome).
func (g *Gateway) Session(t testing.TB) *Session {
	t.Helper()
	select {
	case s := <-g.sessions:
		return s
	case <-time.After(10 * time.Second):
		t.Fatal("no tunnel session")
		return nil
	}
}

// Session is one Connect stream as the gateway sees it.
type Session struct {
	Hello *brokerv1.Hello
	Cert  *x509.Certificate
	recv  chan *brokerv1.BrokerFrame
	send  chan *brokerv1.GatewayFrame
	drop  func()
	done  <-chan struct{}

	mu      sync.Mutex
	backlog []*brokerv1.BrokerFrame
	frames  []*brokerv1.BrokerFrame
	gate    chan struct{} // closed while the gateway reads the stream
}

// Pause stops reading the broker's frames, so its writes back up behind the HTTP/2 flow control; Resume reads on.
func (s *Session) Pause() {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.gate:
		s.gate = make(chan struct{})
	default:
	}
}

// Resume reads the broker's frames again after Pause.
func (s *Session) Resume() {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.gate:
	default:
		close(s.gate)
	}
}

func (s *Session) reading() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gate
}

// Frames returns every frame the broker sent on this session after its Hello, in order.
func (s *Session) Frames() []*brokerv1.BrokerFrame {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.frames)
}

// Send sends a gateway frame; it fails if the session ended.
func (s *Session) Send(f *brokerv1.GatewayFrame) error {
	select {
	case s.send <- f:
		return nil
	case <-s.done:
		return errors.New("session ended")
	}
}

// Recv returns the next broker frame, or nil after timeout or when the session ended.
func (s *Session) Recv(timeout time.Duration) *brokerv1.BrokerFrame {
	select {
	case f := <-s.recv:
		return f
	case <-time.After(timeout):
		return nil
	}
}

// Next returns the first broker frame that match accepts. Frames it skips are kept, in order, for later calls.
func (s *Session) Next(t testing.TB, match func(*brokerv1.BrokerFrame) bool) *brokerv1.BrokerFrame {
	t.Helper()
	s.mu.Lock()
	for i, f := range s.backlog {
		if match(f) {
			s.backlog = append(s.backlog[:i:i], s.backlog[i+1:]...)
			s.mu.Unlock()
			return f
		}
	}
	s.mu.Unlock()
	deadline := time.Now().Add(10 * time.Second)
	for {
		f := s.Recv(time.Until(deadline))
		if f == nil {
			t.Fatal("no matching broker frame")
			return nil
		}
		if match(f) {
			return f
		}
		s.mu.Lock()
		s.backlog = append(s.backlog, f)
		s.mu.Unlock()
	}
}

// Drop ends the session abruptly.
func (s *Session) Drop() { s.drop() }

// Done is closed when the session ends.
func (s *Session) Done() <-chan struct{} { return s.done }

// Exec sends an execution request (and its body in chunks) and returns the result with its body.
func (s *Session) Exec(t testing.TB, req *brokerv1.ExecRequest, body []byte) (*brokerv1.ExecResult, []byte) {
	t.Helper()
	if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Exec{Exec: req}}); err != nil {
		t.Fatal(err)
	}
	for seq := uint32(0); len(body) > 0; seq++ {
		n := min(len(body), 64<<10)
		if err := s.Send(&brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Body{Body: &brokerv1.ExecBody{
			ExecId: req.GetExecId(), Seq: seq, Data: body[:n], Last: n == len(body)}}}); err != nil {
			t.Fatal(err)
		}
		body = body[n:]
	}
	return s.Result(t, req.GetExecId())
}

// Result waits for the result of an execution and assembles its body.
func (s *Session) Result(t testing.TB, id string) (*brokerv1.ExecResult, []byte) {
	t.Helper()
	r := s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetResult().GetExecId() == id }).GetResult()
	var body []byte
	if r.GetHttp().GetBodySize() == 0 && r.GetMcp().GetResultSize() == 0 {
		return r, nil
	}
	for {
		b := s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetBody().GetExecId() == id }).GetBody()
		body = append(body, b.GetData()...)
		if b.GetLast() {
			return r, body
		}
	}
}
