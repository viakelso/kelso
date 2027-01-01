package browserhost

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
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/sas"
)

// enrolment is the fake gateway's side of a worker's enrolment (38 Enrolment): its identity, which it proves on every
// connection, a workspace CA, and the join tokens it made. It asks nobody whether a token may be made.
type enrolment struct {
	t        testing.TB
	identity ed25519.PrivateKey
	srv      *httptest.Server
	ca       *x509.Certificate
	caKey    ed25519.PrivateKey
	bundle   []byte
	certLife time.Duration

	mu        sync.Mutex
	tokens    map[string]*fakeToken // by id
	host      string                // the worker's id once it registered
	hostKey   ed25519.PublicKey
	serial    int64
	registers int
	unbound   bool   // the discovery document binds another TLS key
	wrong     string // what the answer of an enrolment gets wrong (Wrong)
	// otherGateway is the bundle of WrongGateway, the same for the token and the answer.
	otherGateway []byte
	refusing     string // Refusing
}

type fakeToken struct {
	id, secret string
	local      string // the key id it is for; "": a token to paste
	refused    bool   // spent or expired
	approved   bool
	key        ed25519.PublicKey // bound at the first registration
}

// HostToken is what a person's page shows of a join token for the worker.
type HostToken struct {
	Token, Gateway, GatewayIdentity, TrustBundleHash string
}

func newEnrolment(t testing.TB) *enrolment {
	_, id, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, caKey := newCA(t)
	e := &enrolment{t: t, identity: id, ca: ca, caKey: caKey, certLife: 24 * time.Hour, tokens: map[string]*fakeToken{}}
	e.bundle = e.trustBundle(ca.Raw, e.gid())
	return e
}

// newCA is a workspace CA.
func newCA(t testing.TB) (*x509.Certificate, ed25519.PrivateKey) {
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test broker CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, caKey
}

func (e *enrolment) gid() []byte { return gatewayid.GID(e.identity.Public().(ed25519.PublicKey)) } //nolint:forcetypeassert // Ed25519

func (e *enrolment) trustBundle(ca, gid []byte) []byte {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	const kid, workspace = "gk_1", "wsp_test"
	keyset, err := grant.SignKeyset(context.Background(), cose.Ed25519Signer{Kid: kid, Priv: key}, grant.Keyset{V: 1, Wsp: workspace, Seq: 1,
		Iat: uint64(time.Now().Add(-time.Hour).Unix()), Keys: []grant.KeysetKey{{Kid: kid, Alg: grant.AlgEd25519, Pub: pub}}}) //nolint:gosec // after 1970
	if err != nil {
		e.t.Fatal(err)
	}
	b, err := grant.EncodeTrustBundle(grant.TrustBundle{V: 1, Wsp: workspace, Keyset: keyset, BrokerCA: ca, GatewayIdentity: gid})
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// serveGateway serves the Link, Register and the discovery document on one TLS server, as the gateway's listener for
// workers does. It asks for a client certificate and leaves the check to the handlers, as a renewal takes an expired one.
func serveGateway(t *testing.T, g *FakeGateway) (string, *http.Client, *x509.Certificate) {
	mux := http.NewServeMux()
	mux.Handle(browserhostv1connect.NewLinkHandler(g))
	mux.Handle(brokerv1connect.NewTunnelHandler(tunnel{g.enrolment}))
	mux.HandleFunc("GET /.well-known/kelso", g.enrolment.wellKnown)
	s := httptest.NewUnstartedServer(withPeer(mux))
	s.EnableHTTP2 = true
	s.Config.HTTP2 = windows()
	s.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13}
	s.StartTLS()
	if t, ok := s.Client().Transport.(*http.Transport); ok {
		t.HTTP2 = windows()
	}
	t.Cleanup(func() { s.CloseClientConnections(); s.Close() })
	g.enrolment.srv = s
	return s.URL, s.Client(), s.Certificate()
}

// wellKnown proves that the TLS key is the gateway's, as a worker checks before it sends anything.
func (e *enrolment) wellKnown(w http.ResponseWriter, _ *http.Request) {
	origin, _ := gatewayid.CanonicalOrigin(e.srv.URL)
	spki := sha256.Sum256(e.srv.Certificate().RawSubjectPublicKeyInfo)
	e.mu.Lock()
	if e.unbound {
		spki = sha256.Sum256([]byte("another TLS key"))
	}
	e.mu.Unlock()
	now := uint64(time.Now().Unix()) //nolint:gosec // after 1970
	b, err := gatewayid.SignBinding(context.Background(), gatewayid.NewSigner(e.identity), gatewayid.Binding{V: 1, Origin: origin,
		SPKI: [][]byte{spki[:]}, Iat: now - 60, Exp: now + 3600})
	if err != nil {
		http.Error(w, "binding", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(gatewayid.Discovery{IdentityPub: e.identity.Public().(ed25519.PublicKey), TLSBinding: b}.Encode()) //nolint:forcetypeassert // Ed25519
}

// HostToken makes a join token for the worker: local for the key with that id, or one to paste when key is "".
func (g *FakeGateway) HostToken(key string) HostToken {
	e := g.enrolment
	var b [10]byte
	_, _ = rand.Read(b[:])
	id := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
	_, _ = rand.Read(b[:])
	secret := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
	e.mu.Lock()
	e.tokens["join_"+id] = &fakeToken{id: "join_" + id, secret: secret, local: key}
	h := sha256.Sum256(e.bundle)
	if e.wrong == WrongGateway {
		h = sha256.Sum256(e.answered())
	}
	e.mu.Unlock()
	return HostToken{Token: "kelso_join_" + id + "_" + secret, Gateway: e.srv.URL,
		GatewayIdentity: base64.RawURLEncoding.EncodeToString(e.gid()), TrustBundleHash: base64.RawURLEncoding.EncodeToString(h[:])}
}

// What the answer of an enrolment can get wrong, for tests of what a worker checks.
const (
	WrongBundle  = "bundle"  // another trust bundle than the token's
	WrongGateway = "gateway" // the token's bundle names another gateway
	WrongID      = "id"      // no browser host's id
	WrongKey     = "key"     // a certificate for another key
	WrongName    = "name"    // a certificate for another name
	WrongIssuer  = "issuer"  // a certificate from another CA
	WrongTaken   = "taken"   // the name is another worker's: the registration is refused
)

// The gateway's texts of a host that a person withdrew and of one that doesn't come back (tunnelhub.HostWithdrawnMessage
// and HostGoneMessage), which a worker tells apart.
const (
	Withdrawn = "browser host withdrawn"
	Gone      = "browser host gone for good"
)

// Refusing makes every Connect, Carry and renewal of the worker from now on a refusal with that text, as Withdrawn or
// Gone; "" lets it in again.
func (g *FakeGateway) Refusing(text string) {
	g.enrolment.mu.Lock()
	g.enrolment.refusing = text
	g.enrolment.mu.Unlock()
}

// refused is the refusal of Refusing, or nil.
func (e *enrolment) refused() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.refusing == "" {
		return nil
	}
	return connect.NewError(connect.CodePermissionDenied, errors.New(e.refusing))
}

// Wrong makes every answer of an enrolment from now on wrong in that way; "" makes them right. A token made after
// WrongGateway has the hash of the bundle that names another gateway, so that only the name is wrong.
func (g *FakeGateway) Wrong(what string) {
	g.enrolment.mu.Lock()
	g.enrolment.wrong = what
	g.enrolment.mu.Unlock()
}

// answered is the trust bundle of an answer. Callers hold e.mu.
func (e *enrolment) answered() []byte {
	switch e.wrong {
	case WrongBundle:
		return e.trustBundle(e.ca.Raw, e.gid())
	case WrongGateway:
		if e.otherGateway == nil {
			e.otherGateway = e.trustBundle(e.ca.Raw, gatewayid.GID(make([]byte, ed25519.PublicKeySize)))
		}
		return e.otherGateway
	}
	return e.bundle
}

// ReplaceCA gives the workspace a new CA, as after a replacement: a certificate of the old one no longer renews.
func (g *FakeGateway) ReplaceCA() {
	e := g.enrolment
	ca, key := newCA(e.t)
	e.mu.Lock()
	e.ca, e.caKey = ca, key
	e.mu.Unlock()
}

// Approve lets the worker that waits with the token in, as a person who typed its code.
func (g *FakeGateway) Approve(token string) {
	g.enrolment.change(token, func(t *fakeToken) { t.approved = true })
}

// Refuse makes the token one the gateway no longer takes: spent, expired, or its maker may no longer let anybody in.
func (g *FakeGateway) Refuse(token string) {
	g.enrolment.change(token, func(t *fakeToken) { t.refused = true })
}

// Unbind makes the discovery document bind another TLS key than the one the gateway presents, or binds its own again.
func (g *FakeGateway) Unbind(on bool) {
	g.enrolment.mu.Lock()
	g.enrolment.unbound = on
	g.enrolment.mu.Unlock()
}

// Registrations is how many registrations reached the gateway.
func (g *FakeGateway) Registrations() int {
	g.enrolment.mu.Lock()
	defer g.enrolment.mu.Unlock()
	return g.enrolment.registers
}

// Host is the worker's id once it registered, "" before.
func (g *FakeGateway) Host() string {
	g.enrolment.mu.Lock()
	defer g.enrolment.mu.Unlock()
	return g.enrolment.host
}

// CertLife sets how long the certificates it issues from now on last.
func (g *FakeGateway) CertLife(d time.Duration) {
	g.enrolment.mu.Lock()
	g.enrolment.certLife = d
	g.enrolment.mu.Unlock()
}

func (e *enrolment) change(token string, f func(*fakeToken)) {
	rest, _ := strings.CutPrefix(token, "kelso_join_")
	id, _, _ := strings.Cut(rest, "_")
	e.mu.Lock()
	defer e.mu.Unlock()
	if t, ok := e.tokens["join_"+id]; ok {
		f(t)
	}
}

// tunnel is the fake's Register: for a worker only.
type tunnel struct{ e *enrolment }

var errTokenRefused = connect.NewError(connect.CodePermissionDenied, errors.New("join token refused"))

func (s tunnel) Register(_ context.Context, req *connect.Request[brokerv1.RegisterRequest]) (*connect.Response[brokerv1.RegisterResult], error) {
	e, m := s.e, req.Msg
	pub := ed25519.PublicKey(m.GetIdentityPub())
	if !m.GetBrowserHost() || len(pub) != ed25519.PublicKeySize {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a worker registers as a browser host, with its key"))
	}
	rest, ok := strings.CutPrefix(m.GetJoinToken(), "kelso_join_")
	id, secret, _ := strings.Cut(rest, "_")
	e.mu.Lock()
	defer e.mu.Unlock()
	e.registers++
	t := e.tokens["join_"+id]
	switch {
	case !ok || t == nil || t.secret != secret || t.refused:
		return nil, errTokenRefused
	case t.local != "" && t.local != grant.BrokerID(pub):
		return nil, errTokenRefused
	case t.key != nil && !bytes.Equal(t.key, pub):
		return nil, errTokenRefused
	}
	if e.wrong == WrongTaken {
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("a browser host with this name is enrolled already"))
	}
	t.key = pub
	code, err := sas.DeriveHost(pub, e.gid(), t.id)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("sas"))
	}
	if e.host == "" || !bytes.Equal(e.hostKey, pub) {
		var b [10]byte
		_, _ = rand.Read(b[:])
		e.host, e.hostKey = "brh_"+strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])), pub
	}
	res := &brokerv1.RegisterResult{BrokerId: grant.BrokerID(pub), BrowserHostId: e.host, Sas: code, Status: brokerv1.RegisterResult_STATUS_PENDING}
	if t.local == "" && !t.approved {
		return connect.NewResponse(res), nil
	}
	der, err := e.issue(m.GetCsr(), pub)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	t.refused = true // used
	res.Status, res.Certificate, res.TrustBundle = brokerv1.RegisterResult_STATUS_ACTIVE, der, e.answered()
	if e.wrong == WrongID {
		res.BrowserHostId = grant.BrokerID(pub)
	}
	return connect.NewResponse(res), nil
}

func (tunnel) RenewCertificate(context.Context, *connect.Request[brokerv1.RenewCertificateRequest]) (*connect.Response[brokerv1.RenewCertificateResult], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("a worker renews on the Link"))
}

func (tunnel) Connect(context.Context, *connect.BidiStream[brokerv1.BrokerFrame, brokerv1.GatewayFrame]) error {
	return connect.NewError(connect.CodeUnimplemented, errors.New("no brokers here"))
}

// issue makes a certificate for the CSR, whose key and name must be the worker's. Callers hold e.mu.
func (e *enrolment) issue(csrDER []byte, pub ed25519.PublicKey) ([]byte, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("csr")
	}
	if p, ok := csr.PublicKey.(ed25519.PublicKey); !ok || !p.Equal(pub) || csr.Subject.CommonName != grant.BrokerID(pub) {
		return nil, errors.New("the csr names another key")
	}
	e.serial++
	subject, ca, caKey := csr.Subject, e.ca, e.caKey
	switch e.wrong {
	case WrongKey:
		pub, _, _ = ed25519.GenerateKey(rand.Reader)
	case WrongName:
		subject = pkix.Name{CommonName: "brk_test" + rand.Text()}
	case WrongIssuer:
		ca, caKey = newCA(e.t)
	}
	return x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(e.serial), Subject: subject,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(e.certLife), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, ca, pub, caKey)
}

// renew is the Link's RenewCertificate: for the worker's key, with its certificate of the fake's CA, also an expired one.
func (e *enrolment) renew(req *connect.Request[v1.RenewCertificateRequest], peer *x509.Certificate) (*connect.Response[v1.RenewCertificateResult], error) {
	if err := e.refused(); err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if peer == nil || peer.CheckSignatureFrom(e.ca) != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("no certificate of the workspace"))
	}
	pub, ok := peer.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(e.hostKey) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("not the worker's key"))
	}
	der, err := e.issue(req.Msg.GetCsr(), pub)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&v1.RenewCertificateResult{Certificate: der}), nil
}

type peerKey struct{}

// withPeer hands the client certificate of a request to its handler.
func withPeer(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			r = r.WithContext(context.WithValue(r.Context(), peerKey{}, r.TLS.PeerCertificates[0]))
		}
		h.ServeHTTP(w, r)
	})
}

// errOutOfDate is the gateway's refusal of a Connect or a Carry whose connection shows a certificate out of date: only a
// renewal takes one.
var errOutOfDate = connect.NewError(connect.CodeUnauthenticated, errors.New("client certificate not valid"))

// inDate refuses a certificate that has ended or not begun, as the gateway does for everything but a renewal, and a host
// that Refusing refuses. A request without a certificate is a test of the host alone, whose client shows none.
func (e *enrolment) inDate(ctx context.Context) error {
	if err := e.refused(); err != nil {
		return err
	}
	if c := peerOf(ctx); c != nil && (time.Now().After(c.NotAfter) || time.Now().Before(c.NotBefore)) {
		return errOutOfDate
	}
	return nil
}

func peerOf(ctx context.Context) *x509.Certificate {
	c, _ := ctx.Value(peerKey{}).(*x509.Certificate)
	return c
}
