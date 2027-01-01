package gatewaydial_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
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
	srv   *httptest.Server
	key   ed25519.PrivateKey
	bound atomic.Bool
	conns atomic.Int32
}

func newGateway(t *testing.T) *gateway {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g := &gateway{key: key}
	g.bound.Store(true)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/kelso", g.wellKnown)
	mux.HandleFunc("GET /hello", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hello")) })
	g.srv = httptest.NewUnstartedServer(mux)
	g.srv.EnableHTTP2 = true
	g.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			g.conns.Add(1)
		}
	}
	g.srv.StartTLS()
	t.Cleanup(g.srv.Close)
	return g
}

func (g *gateway) wellKnown(w http.ResponseWriter, _ *http.Request) {
	origin, _ := gatewayid.CanonicalOrigin(g.srv.URL)
	spki := sha256.Sum256(g.srv.Certificate().RawSubjectPublicKeyInfo)
	if !g.bound.Load() {
		spki = sha256.Sum256([]byte("another key"))
	}
	now := uint64(time.Now().Unix()) //nolint:gosec // after 1970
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
