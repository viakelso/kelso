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
	ErrBindingMissing = errors.New("gateway: tls_binding_missing: the gateway's TLS key is not signed by its pinned identity key")
	// ErrIdentityChanged: the gateway presents an identity key with no valid rotation chain from the pin. Re-pin
	// locally with `kelso-broker trust repin --gateway-identity <fingerprint>` after checking the fingerprint.
	ErrIdentityChanged = errors.New("gateway: the gateway identity changed without a valid chain from the pinned key")
	// ErrNotHTTP2: the gateway (or a proxy in between) did not negotiate HTTP/2, which the link needs end to end.
	ErrNotHTTP2 = errors.New("gateway: the gateway connection is not HTTP/2 (a TLS-inspecting or downgrading proxy?)")
	// ErrUnavailable: the gateway answered its discovery document with a server error, as while it restarts. Nothing was
	// sent; trying again later is right.
	ErrUnavailable = errors.New("gateway: the gateway is unavailable for now")
	// ErrCertificateRefused: the gateway ended the TLS session over the client certificate shown, as when it no longer
	// knows the CA that issued it.
	ErrCertificateRefused = errors.New("gateway: the gateway refused the client certificate")
)

// dialTimeout bounds the TCP connection and the TLS handshake of a Dial, as the discovery request after them is bounded:
// a gateway that accepts and then says nothing would otherwise hold the caller for as long as its context lasts.
var dialTimeout = 30 * time.Second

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
	// DialContext opens the TCP connection, where the way to the gateway differs from its address; nil uses a net.Dialer.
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
		return nil, fmt.Errorf("gateway: gateway url: %w", err)
	}
	if len(g.Pinned()) != sha256.Size {
		return nil, errors.New("gateway: no pinned gateway identity")
	}
	u, _ := url.Parse(origin)
	port := u.Port()
	if port == "" {
		port = "443"
	}
	hostport := net.JoinHostPort(u.Hostname(), port)
	var spki []byte
	var shown *tls.Conn
	tr := &http.Transport{
		Proxy:              nil, // the dialer does CONNECT itself, so TLS and the binding check run end to end
		DisableCompression: true,
		Protocols:          new(http.Protocols),
		HTTP2:              g.HTTP2,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !strings.EqualFold(addr, hostport) {
				return nil, errors.New("gateway: refusing a connection to another host than the gateway")
			}
			tc, err := g.dialTLS(ctx, network, addr, u.Hostname())
			if err != nil {
				return nil, err
			}
			spki, shown = spkiHash(tc), tc
			return tc, nil
		},
	}
	if tr.HTTP2 == nil {
		tr.HTTP2 = &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: 15 * time.Second}
	}
	tr.Protocols.SetHTTP2(true)
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	cc, err := tr.NewClientConn(dctx, "https", hostport)
	cancel()
	if err != nil {
		return nil, err
	}
	conn := &Conn{cc: cc, origin: origin}
	if err := g.verify(ctx, conn, origin, spki); err != nil {
		_ = cc.Close()
		return nil, g.alerted(err, shown)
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
		return nil, g.refused(fmt.Errorf("gateway: tls handshake with the gateway: %w", err))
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
		return nil, errors.New("gateway: only http:// proxies (HTTP CONNECT) are supported")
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
		return nil, fmt.Errorf("gateway: proxy CONNECT answered %d", resp.StatusCode)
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
		// In TLS 1.3 the client's handshake ends before the server has looked at the client certificate: its refusal
		// comes with the first answer.
		return g.refused(fmt.Errorf("gateway: discovery: %w", err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("%w (discovery answered %d)", ErrUnavailable, resp.StatusCode)
	}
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

// alerted is err, marked as a refused certificate when the gateway's alert ended the connection: HTTP/2 doesn't pass on
// an error of the connection that comes before its first request, but a tls.Conn keeps an alert it received and returns
// it again on every Read.
func (g *Gateway) alerted(err error, tc *tls.Conn) error {
	if errors.Is(err, ErrCertificateRefused) || tc == nil {
		return err
	}
	_ = tc.SetReadDeadline(time.Now())
	if _, rerr := tc.Read(make([]byte, 1)); g.refused(rerr) != rerr { //nolint:errorlint // refused wraps, or returns rerr itself
		return fmt.Errorf("%w: %w", ErrCertificateRefused, err)
	}
	return err
}

// refused marks a TLS alert from the gateway as a refusal of the client certificate, when one was shown.
func (g *Gateway) refused(err error) error {
	var op *net.OpError
	if g.Certificate == nil || g.Certificate() == nil || !errors.As(err, &op) || op.Op != "remote error" {
		return err
	}
	return fmt.Errorf("%w: %w", ErrCertificateRefused, err)
}

func classifyBinding(err error) error {
	if errors.Is(err, gatewayid.ErrChain) {
		return ErrIdentityChanged
	}
	return ErrBindingMissing
}

// Transport sends each request over a verified connection to the gateway, and dials a new one when the last has ended
// or Fresh was called. Every connection is checked as Dial checks it, so a request never goes over one that wasn't. A
// connection that Fresh retired stays for the requests on it, long streams too, and closes once the last has ended.
type Transport struct {
	Gateway *Gateway

	mu      sync.Mutex
	cur     *Conn
	dialing chan struct{} // closed when the dial under way has ended
	retired []*Conn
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

// conn is the connection for the next request. One caller dials at a time, without the lock, so that the others wait
// only as long as their own context lets them.
func (t *Transport) conn(ctx context.Context) (*Conn, error) {
	for {
		t.mu.Lock()
		if c := t.cur; c != nil && c.Err() == nil {
			// Reserved, so that closeIdle, after a Fresh, sees the request before RoundTrip has begun it. A connection at
			// its limit of streams can't be reserved; the request then waits in RoundTrip, as without.
			_ = c.cc.Reserve()
			t.mu.Unlock()
			return c, nil
		}
		if wait := t.dialing; wait != nil {
			t.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		done := make(chan struct{})
		t.dialing = done
		t.mu.Unlock()
		c, err := t.Gateway.Dial(ctx)
		t.mu.Lock()
		t.dialing = nil
		if err == nil {
			t.cur = c
			_ = c.cc.Reserve()
		}
		t.mu.Unlock()
		close(done)
		return c, err
	}
}

// Fresh makes the next request go over a new connection, as after a renewal of the client certificate, which only a
// new handshake shows. The connection of now stays for what is on it.
func (t *Transport) Fresh() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur == nil {
		return
	}
	old := t.cur
	t.cur = nil
	t.retired = append(t.retired, old)
	// Not in the hook itself, which may run inside the connection's own Body.Close.
	old.cc.SetStateHook(func(*http.ClientConn) { go t.closeIdle() })
	go t.closeIdle()
}

// closeIdle closes the retired connections that carry nothing any more.
func (t *Transport) closeIdle() {
	t.mu.Lock()
	var idle []*Conn
	kept := t.retired[:0]
	for _, c := range t.retired {
		if c.cc.InFlight() == 0 || c.Err() != nil {
			idle = append(idle, c)
		} else {
			kept = append(kept, c)
		}
	}
	t.retired = kept
	t.mu.Unlock()
	for _, c := range idle {
		_ = c.Close()
	}
}

// Close closes every connection; a later request dials anew.
func (t *Transport) Close() error {
	t.mu.Lock()
	all := t.retired
	if t.cur != nil {
		all = append(all, t.cur)
	}
	t.cur, t.retired = nil, nil
	t.mu.Unlock()
	var errs []error
	for _, c := range all {
		errs = append(errs, c.Close())
	}
	return errors.Join(errs...)
}
