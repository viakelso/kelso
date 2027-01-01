// Package gatewaydial opens connections to a gateway whose identity is pinned, for a broker and for a browser worker
// alike (06 Gateway identity and TLS).
package gatewaydial

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/gatewayid"
)

// Errors of the gateway connection. They never carry key material or anything the gateway sent.
var (
	// ErrBindingMissing: the TLS key the gateway presented is not listed in an unexpired binding signed by the pinned
	// gateway identity (or a verified successor). The gateway operator runs `kelso-gateway tls bind --cert <file>`;
	// otherwise it is an attack. API code tls_binding_missing.
	ErrBindingMissing = errors.New("gatewaydial: tls_binding_missing: the gateway's TLS key is not signed by its pinned identity key")
	// ErrIdentityChanged: the gateway presents an identity key with no valid rotation chain from the pin. Re-pin
	// locally with `kelso-broker trust repin --gateway-identity <fingerprint>` after checking the fingerprint.
	ErrIdentityChanged = errors.New("gatewaydial: the gateway identity changed without a valid chain from the pinned key")
	// ErrNotHTTP2: the gateway (or a proxy in between) did not negotiate HTTP/2, which the link needs end to end.
	ErrNotHTTP2 = errors.New("gatewaydial: the gateway connection is not HTTP/2 (a TLS-inspecting or downgrading proxy?)")
)

// discoveryPath is the gateway's discovery document.
const discoveryPath = "/.well-known/kelso"

// maxDiscovery bounds the discovery document.
const maxDiscovery = 256 << 10

// Gateway dials the pinned gateway. Every connection is checked before anything else is sent on it: right after the
// TLS handshake (and the usual certificate validation, unless BindingOnly), the client fetches /.well-known/kelso
// over that same connection, without following redirects, and checks with pkg/gatewayid that the presented TLS key
// is listed in an unexpired binding signed by the pinned identity key, or by a key an unbroken rotation chain links
// to it (06 Gateway identity and TLS, ADR-0025). A TLS key renewal is accepted silently.
type Gateway struct {
	// URL is the gateway's https origin ("https://kelso.example.org[:port]").
	URL string
	// GID is the pinned gateway identity hash (the join token's gateway_identity).
	GID []byte
	// RootCAs verifies the gateway certificate; nil uses the system roots.
	RootCAs *x509.CertPool
	// BindingOnly skips CA validation for a self-signed or private-CA gateway: the binding signed by the pinned
	// identity then alone authenticates the TLS key. The local operator turns it on explicitly at join.
	BindingOnly bool
	// Certificate returns the client certificate for mTLS (Connect, RenewCertificate), or nil (Register).
	Certificate func() *tls.Certificate
	// HTTP2 is the HTTP/2 configuration of a connection; nil: pings after 15 s and Go's windows.
	HTTP2 *http.HTTP2Config
	// Proxy names an HTTP CONNECT proxy for a request URL (http.ProxyFromEnvironment); nil means none. https://
	// proxies are not supported, and a TLS-inspecting proxy fails the binding check by design.
	Proxy func(*http.Request) (*url.URL, error)
	// Dial opens the TCP connection (tests); nil uses a net.Dialer.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// Now is the clock for the binding's validity (default time.Now).
	Now func() time.Time
	// OnRotated is called when a verified identity chain moved the gateway to a new identity key; the caller re-pins
	// the new gid.
	OnRotated func(gid []byte)

	mu     sync.Mutex
	pinned []byte
}

func (g *Gateway) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Pinned returns the gid connections are checked against now (it moves forward after a verified rotation).
func (g *Gateway) Pinned() []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pinned == nil {
		return append([]byte(nil), g.GID...)
	}
	return append([]byte(nil), g.pinned...)
}

// Repin replaces the pinned gateway identity (`kelso-broker trust repin --gateway-identity`); later connections
// are checked against it.
func (g *Gateway) Repin(gid []byte) {
	g.mu.Lock()
	g.pinned = append([]byte(nil), gid...)
	g.mu.Unlock()
}

// Origin returns the canonical origin of URL.
func (g *Gateway) Origin() (string, error) { return gatewayid.CanonicalOrigin(g.URL) }

// Conn is one verified HTTP/2 connection to the gateway. Use Client for requests on it; Close it when done.
type Conn struct {
	cc     *http.ClientConn
	origin string
}

// Client returns an HTTP client whose requests all go over this connection and never follow redirects.
func (c *Conn) Client() *http.Client {
	return &http.Client{Transport: c.cc, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// Origin returns the gateway origin the connection was checked for.
func (c *Conn) Origin() string { return c.origin }

// Close closes the connection; outstanding requests are interrupted.
func (c *Conn) Close() error { return c.cc.Close() }

// Err returns the connection's terminal error once it is closed or broken, and nil while it is usable.
func (c *Conn) Err() error { return c.cc.Err() }

// Dial opens a new connection to the gateway and verifies it (see Gateway). On a binding failure it returns
// ErrBindingMissing, on an identity change without a chain ErrIdentityChanged.
func (g *Gateway) Dial(ctx context.Context) (*Conn, error) {
	origin, err := g.Origin()
	if err != nil {
		return nil, fmt.Errorf("gatewaydial: gateway url: %w", err)
	}
	if len(g.Pinned()) != sha256.Size {
		return nil, errors.New("gatewaydial: no pinned gateway identity")
	}
	u, _ := url.Parse(origin)
	port := u.Port()
	if port == "" {
		port = "443"
	}
	hostport := net.JoinHostPort(u.Hostname(), port)
	var spki []byte
	tr := &http.Transport{
		Proxy:              nil, // the dialer does CONNECT itself, so TLS and the binding check run end to end
		DisableCompression: true,
		Protocols:          new(http.Protocols),
		HTTP2:              g.HTTP2,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !strings.EqualFold(addr, hostport) {
				return nil, errors.New("gatewaydial: refusing a connection to another host than the gateway")
			}
			tc, err := g.dialTLS(ctx, network, addr, u.Hostname())
			if err != nil {
				return nil, err
			}
			spki = spkiHash(tc)
			return tc, nil
		},
	}
	if tr.HTTP2 == nil {
		tr.HTTP2 = &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: 15 * time.Second}
	}
	tr.Protocols.SetHTTP2(true)
	cc, err := tr.NewClientConn(ctx, "https", hostport)
	if err != nil {
		return nil, err
	}
	conn := &Conn{cc: cc, origin: origin}
	if err := g.verify(ctx, conn, origin, spki); err != nil {
		_ = cc.Close()
		return nil, err
	}
	return conn, nil
}

func spkiHash(tc *tls.Conn) []byte {
	st := tc.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return nil
	}
	h := sha256.Sum256(st.PeerCertificates[0].RawSubjectPublicKeyInfo)
	return h[:]
}

// dialTLS opens TCP (through a CONNECT proxy if one is configured) and runs the TLS handshake. It offers http/1.1
// as well only to name the failure: anything but h2 is refused with ErrNotHTTP2.
func (g *Gateway) dialTLS(ctx context.Context, network, addr, host string) (*tls.Conn, error) {
	raw, err := g.dialRaw(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: g.RootCAs, ServerName: host, NextProtos: []string{"h2", "http/1.1"}}
	if g.BindingOnly {
		// Chosen explicitly by the local operator with a pinned identity: the binding check below replaces the CA
		// check. The handshake still proves the server holds the private key of the certificate it presented.
		cfg.InsecureSkipVerify = true
	}
	if g.Certificate != nil {
		if c := g.Certificate(); c != nil {
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return c, nil }
		}
	}
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("gatewaydial: tls handshake with the gateway: %w", err)
	}
	if tc.ConnectionState().NegotiatedProtocol != "h2" {
		_ = tc.Close()
		return nil, ErrNotHTTP2
	}
	return tc, nil
}

func (g *Gateway) dialRaw(ctx context.Context, network, addr string) (net.Conn, error) {
	dial := g.DialContext
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	var proxy *url.URL
	if g.Proxy != nil {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/", nil)
		if err == nil {
			proxy, _ = g.Proxy(req)
		}
	}
	if proxy == nil {
		return dial(ctx, network, addr)
	}
	if proxy.Scheme != "http" || proxy.Host == "" {
		return nil, errors.New("gatewaydial: only http:// proxies (HTTP CONNECT) are supported")
	}
	phost := proxy.Host
	if proxy.Port() == "" {
		phost = net.JoinHostPort(proxy.Hostname(), "80")
	}
	c, err := dial(ctx, network, phost)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(30 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u := proxy.User; u != nil {
		pw, _ := u.Password()
		req.SetBasicAuth(u.Username(), pw)
		req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
		req.Header.Del("Authorization")
	}
	if err := req.Write(c); err != nil {
		_ = c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || br.Buffered() > 0 {
		_ = c.Close()
		return nil, fmt.Errorf("gatewaydial: proxy CONNECT answered %d", resp.StatusCode)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// verify fetches the discovery document over conn and checks the binding for the presented SPKI.
func (g *Gateway) verify(ctx context.Context, conn *Conn, origin string, spki []byte) error {
	if len(spki) != sha256.Size {
		return ErrBindingMissing
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+discoveryPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := conn.Client().Do(req)
	if err != nil {
		return fmt.Errorf("gatewaydial: discovery: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w (discovery answered %d)", ErrBindingMissing, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscovery+1))
	if err != nil || len(b) > maxDiscovery {
		return fmt.Errorf("%w (discovery document unreadable)", ErrBindingMissing)
	}
	var wk gatewayid.WellKnown
	if err := json.Unmarshal(b, &wk); err != nil {
		return fmt.Errorf("%w (discovery document malformed)", ErrBindingMissing)
	}
	d, err := wk.Decode()
	if err != nil {
		return classifyBinding(err)
	}
	ck, err := d.Verify(g.Pinned(), origin, spki, g.now())
	if err != nil {
		return classifyBinding(err)
	}
	if ck.Rotated {
		g.mu.Lock()
		g.pinned = append([]byte(nil), ck.GID...)
		g.mu.Unlock()
		if g.OnRotated != nil {
			g.OnRotated(ck.GID)
		}
	}
	return nil
}

func classifyBinding(err error) error {
	if errors.Is(err, gatewayid.ErrChain) {
		return ErrIdentityChanged
	}
	return ErrBindingMissing
}

// Transport sends each request over a verified connection to the gateway, and dials a new one when the last has ended.
// Every connection is checked as Dial checks it, so a request never goes over one that wasn't.
type Transport struct {
	Gateway *Gateway

	mu  sync.Mutex
	cur *Conn
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	c, err := t.conn(r.Context())
	if err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	return c.cc.RoundTrip(r)
}

func (t *Transport) conn(ctx context.Context) (*Conn, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur != nil && t.cur.Err() == nil {
		return t.cur, nil
	}
	c, err := t.Gateway.Dial(ctx)
	if err != nil {
		return nil, err
	}
	t.cur = c
	return c, nil
}

// Close closes the present connection; a later request dials anew.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur == nil {
		return nil
	}
	err := t.cur.Close()
	t.cur = nil
	return err
}
