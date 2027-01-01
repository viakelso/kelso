package gatewaydial_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/gatewaydial"
	"viakelso.com/kelso/pkg/gatewayid"
)

// gateway serves a discovery document whose binding covers its own TLS key when bound, and counts the connections it
// accepted.
type gateway struct {
	srv         *httptest.Server
	key         ed25519.PrivateKey
	bound       atomic.Bool
	unavailable atomic.Bool
	conns       atomic.Int32
	closed      atomic.Int32
	release     chan struct{} // ends a /stream
}

func newGateway(t *testing.T) *gateway { return newGatewayWith(t, nil) }

// newGatewayWith lets prep change the server before it starts.
func newGatewayWith(t *testing.T, prep func(*httptest.Server)) *gateway {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g := &gateway{key: key, release: make(chan struct{})}
	g.bound.Store(true)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/kelso", g.wellKnown)
	mux.HandleFunc("GET /hello", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hello")) })
	mux.HandleFunc("GET /stream", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("first"))
		http.NewResponseController(w).Flush()
		<-g.release
	})
	g.srv = httptest.NewUnstartedServer(mux)
	g.srv.EnableHTTP2 = true
	g.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			g.conns.Add(1)
		case http.StateClosed:
			g.closed.Add(1)
		}
	}
	if prep != nil {
		prep(g.srv)
	}
	g.srv.StartTLS()
	t.Cleanup(g.srv.Close)
	return g
}

func (g *gateway) wellKnown(w http.ResponseWriter, _ *http.Request) {
	if g.unavailable.Load() {
		http.Error(w, "restarting", http.StatusServiceUnavailable)
		return
	}
	origin, _ := gatewayid.CanonicalOrigin(g.srv.URL)
	spki := sha256.Sum256(g.srv.Certificate().RawSubjectPublicKeyInfo)
	if !g.bound.Load() {
		spki = sha256.Sum256([]byte("another key"))
	}
	now := uint64(time.Now().Unix())
	b, err := gatewayid.SignBinding(context.Background(), gatewayid.NewSigner(g.key), gatewayid.Binding{V: 1, Origin: origin,
		SPKI: [][]byte{spki[:]}, Iat: now - 60, Exp: now + 3600})
	if err != nil {
		http.Error(w, "binding", http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(gatewayid.Discovery{IdentityPub: g.key.Public().(ed25519.PublicKey), TLSBinding: b}.Encode()) //nolint:forcetypeassert // Ed25519
}

func (g *gateway) dialer() *gatewaydial.Gateway {
	pool := x509.NewCertPool()
	pool.AddCert(g.srv.Certificate())
	return &gatewaydial.Gateway{URL: g.srv.URL, GID: gatewayid.GID(g.key.Public().(ed25519.PublicKey)), RootCAs: pool} //nolint:forcetypeassert // Ed25519
}

func get(t *testing.T, c *http.Client, url string) error {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url+"/hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Do(req)
	if err != nil {
		return err
	}
	return r.Body.Close()
}

// The transport keeps one verified connection, and dials and checks a new one once it has ended. A gateway whose TLS
// key its identity no longer binds gets no request.
func TestTheTransportChecksEveryConnection(t *testing.T) {
	g := newGateway(t)
	tr := &gatewaydial.Transport{Gateway: g.dialer()}
	c := &http.Client{Transport: tr}
	for range 3 {
		if err := get(t, c, g.srv.URL); err != nil {
			t.Fatal(err)
		}
	}
	if n := g.conns.Load(); n != 1 {
		t.Fatalf("%d connections for three requests", n)
	}
	g.srv.CloseClientConnections()
	if err := get(t, c, g.srv.URL); err != nil {
		// the ended connection may fail one request before it is noticed
		if err := get(t, c, g.srv.URL); err != nil {
			t.Fatal(err)
		}
	}
	if n := g.conns.Load(); n != 2 {
		t.Fatalf("%d connections after one ended", n)
	}
	g.bound.Store(false)
	g.srv.CloseClientConnections()
	for range 2 {
		if err := get(t, c, g.srv.URL); !errors.Is(err, gatewaydial.ErrBindingMissing) && err == nil {
			t.Fatalf("a gateway whose key isn't bound: %v", err)
		}
	}
	if err := get(t, c, g.srv.URL); !errors.Is(err, gatewaydial.ErrBindingMissing) {
		t.Fatalf("a gateway whose key isn't bound: %v", err)
	}
}

// After Fresh the next request goes over a new connection, as a renewed client certificate needs, and the old one stays
// for the stream on it until that ends.
func TestFreshLeavesTheOldConnectionToItsStreams(t *testing.T) {
	g := newGateway(t)
	tr := &gatewaydial.Transport{Gateway: g.dialer()}
	t.Cleanup(func() { _ = tr.Close() })
	c := &http.Client{Transport: tr}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, g.srv.URL+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	long, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 5)
	if _, err := io.ReadFull(long.Body, first); err != nil {
		t.Fatal(err)
	}
	tr.Fresh()
	if err := get(t, c, g.srv.URL); err != nil {
		t.Fatal(err)
	}
	if n := g.conns.Load(); n != 2 {
		t.Fatalf("%d connections after Fresh", n)
	}
	time.Sleep(100 * time.Millisecond)
	if n := g.closed.Load(); n != 0 {
		t.Fatalf("%d connections closed while a stream is on the old one", n)
	}
	close(g.release)
	if _, err := io.ReadAll(long.Body); err != nil {
		t.Fatalf("the stream on the old connection: %v", err)
	}
	_ = long.Body.Close()
	for end := time.Now().Add(5 * time.Second); g.closed.Load() != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d connections closed after the stream ended, want the old one", g.closed.Load())
		}
	}
	if err := get(t, c, g.srv.URL); err != nil || g.conns.Load() != 2 {
		t.Fatalf("the new connection: %v, %d connections", err, g.conns.Load())
	}
}

// A gateway that accepts the connection and then says nothing ends a Dial after the dial's own time, and holds up no
// other caller of the transport for longer than that caller's own context.
func TestADialThatHangsEnds(t *testing.T) {
	defer gatewaydial.SetDialTimeout(500 * time.Millisecond)()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	gw := &gatewaydial.Gateway{URL: "https://" + l.Addr().String(), GID: gatewayid.GID(key.Public().(ed25519.PublicKey))} //nolint:forcetypeassert // Ed25519
	from := time.Now()
	if _, err := gw.Dial(context.Background()); err == nil || time.Since(from) > 5*time.Second {
		t.Fatalf("a dial to a gateway that says nothing: %v after %v", err, time.Since(from))
	}
	tr := &gatewaydial.Transport{Gateway: gw}
	c := &http.Client{Transport: tr}
	go func() { _ = get(t, c, gw.URL) }() // dials, and hangs for the dial's time
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, gw.URL+"/hello", nil)
	from = time.Now()
	r, err := c.Do(req)
	if err == nil {
		_ = r.Body.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(from) > 300*time.Millisecond {
		t.Errorf("a second caller: %v after %v", err, time.Since(from))
	}
}

// A gateway that answers its discovery with a server error, as while it restarts, is unavailable for now: not a gateway
// that failed its identity check.
func TestAGatewayThatRestartsIsUnavailable(t *testing.T) {
	g := newGateway(t)
	g.unavailable.Store(true)
	_, err := g.dialer().Dial(t.Context())
	if !errors.Is(err, gatewaydial.ErrUnavailable) || errors.Is(err, gatewaydial.ErrBindingMissing) {
		t.Fatalf("%v", err)
	}
	g.unavailable.Store(false)
	if c, err := g.dialer().Dial(t.Context()); err != nil {
		t.Fatal(err)
	} else {
		_ = c.Close()
	}
}

// A gateway that refuses the client certificate, as after its workspace's CA was replaced, is told apart from one that
// doesn't answer: only a new enrolment helps there.
func TestARefusedCertificateIsSaid(t *testing.T) {
	g := newGatewayWith(t, func(s *httptest.Server) {
		s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: x509.NewCertPool()}
	})
	cert := selfSigned(t)
	d := g.dialer()
	d.Certificate = func() *tls.Certificate { return cert }
	// The gateway's reset after its alert can come first and take the alert with it, so not every dial can tell.
	var err error
	for range 10 {
		if _, err = d.Dial(t.Context()); errors.Is(err, gatewaydial.ErrCertificateRefused) {
			break
		}
	}
	if !errors.Is(err, gatewaydial.ErrCertificateRefused) {
		t.Fatalf("Dial: %v, want ErrCertificateRefused", err)
	}
	// Without a certificate the same alert is no refusal of one.
	if _, err := g.dialer().Dial(t.Context()); err == nil || errors.Is(err, gatewaydial.ErrCertificateRefused) {
		t.Fatalf("Dial without a certificate: %v", err)
	}
}

func selfSigned(t *testing.T) *tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-client"}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// A connection handed to a request just before Fresh stays until that request has run on it: until then nothing is on it,
// and closing it would fail the request.
func TestFreshWaitsForARequestAboutToBegin(t *testing.T) {
	g := newGateway(t)
	tr := &gatewaydial.Transport{Gateway: g.dialer()}
	t.Cleanup(func() { _ = tr.Close() })
	c, err := tr.Next(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	tr.Fresh()
	time.Sleep(100 * time.Millisecond)
	if err := get(t, c.Client(), g.srv.URL); err != nil {
		t.Fatalf("the request handed the old connection: %v", err)
	}
}
