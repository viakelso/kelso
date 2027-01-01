// Package gwtrust authenticates the gateway on every TLS connection the CLI opens (06 Gateway identity and TLS,
// ADR-0025). The CLI pins the gateway identity key (its gid), not the TLS key: right after the TLS handshake, and
// before anything else is sent on the connection, the dialer fetches /.well-known/kelso over that same connection
// (HTTP/1.1, no redirects) and checks with pkg/gatewayid that the TLS key the connection presented is listed in an
// unexpired binding signed by the pinned identity, or by a key an unbroken rotation chain links to it. A
// connection that fails is closed and the request fails with tls_binding_missing (or gateway_identity_changed).
//
// So a TLS key renewal is accepted silently, an identity change only through a verified chain (Trust.Rotated tells
// the caller to re-pin), and a redirect, an expired binding or an unlisted key never reaches the API client.
//
// Proxies: HTTPS_PROXY must be an http:// proxy (HTTP CONNECT, done inside the dialer so the TLS handshake and the
// check run end to end with the gateway). https:// proxies are not supported.
package gwtrust

import (
	"bufio"
	"bytes"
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

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/pkg/gatewayid"
)

// Error codes the dialer returns (as *clierr.Error, exit 4 unless noted).
const (
	CodeBindingMissing  = "tls_binding_missing"      // api/problem.TLSBindingMissing
	CodeIdentityChanged = "gateway_identity_changed" // another identity key without a chain from the pin
	CodeNotAGateway     = "not_a_gateway"            // exit 1
)

// maxDoc bounds the discovery document.
const maxDoc = 256 << 10

// discoveryTimeout bounds the discovery exchange on a new connection.
const discoveryTimeout = 30 * time.Second

// Policy decides whether a discovery document is acceptable for a connection. Exactly one of Pinned and FirstUse
// must be set.
type Policy struct {
	// Pinned is the gid the client trusts. The gateway's identity must be it or linked to it by a verified chain.
	Pinned []byte
	// FirstUse accepts, on the first verified connection only, any identity whose own binding covers the presented
	// key (trust on first use). That identity is pinned at once, atomically: every later connection of this Trust
	// must present it or a verified successor, exactly as with Pinned. The caller shows the fingerprint (Pinned()).
	FirstUse bool
	// BindingOnly skips the certificate's CA validation (self-signed or private-CA installs). The binding then
	// alone authenticates the gateway, so it needs a pinned identity, never FirstUse.
	BindingOnly bool
	// Now is the clock for the binding's time window (default time.Now).
	Now func() time.Time
}

// Trust is the verifying state for one gateway origin. Its Client is safe for concurrent use.
type Trust struct {
	origin   string // canonical https origin
	hostport string // host:port the dialer may connect to
	host     string // for SNI and certificate verification
	base     *http.Transport
	policy   Policy // BindingOnly and Now; the pin lives in the fields below

	mu       sync.Mutex
	pinned   []byte // the identity every connection must match (or chain to); nil until the first-use pin
	firstUse bool   // no identity pinned yet
	rotated  *gatewayid.Checked
	last     *State
}

// State is what the last verified connection showed: the gateway's identity, the document, its TLS certificate and that
// one's SPKI hash.
type State struct {
	Certificate *x509.Certificate
	Checked     gatewayid.Checked
	Discovery   gatewayid.Discovery
	SPKI        []byte
	Version     string
}

// New returns the Trust for gateway URL gw (https only). base supplies TLS roots, proxy and dial settings; nil uses
// http.DefaultTransport.
func New(gw string, base *http.Client, p Policy) (*Trust, error) {
	origin, err := gatewayid.CanonicalOrigin(gw)
	if err != nil {
		return nil, clierr.Usage("--gateway must be an https URL")
	}
	u, _ := url.Parse(origin)
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if p.BindingOnly && (p.FirstUse || len(p.Pinned) == 0) {
		return nil, clierr.Usage("--tls-binding-only needs --gateway-identity: without a CA the identity can't be trusted on first use")
	}
	if !p.FirstUse && len(p.Pinned) == 0 {
		return nil, clierr.New("no_gateway_pin", clierr.ExitDenied, "the gateway identity is not pinned", "run `kelso login`")
	}
	if p.FirstUse && len(p.Pinned) != 0 {
		return nil, errors.New("gwtrust: a policy is either pinned or first use, not both")
	}
	if p.Now == nil {
		p.Now = time.Now
	}
	var bt *http.Transport
	if base != nil {
		if t, ok := base.Transport.(*http.Transport); ok {
			bt = t
		}
	}
	if bt == nil {
		bt, _ = http.DefaultTransport.(*http.Transport)
	}
	return &Trust{
		origin: origin, hostport: net.JoinHostPort(u.Hostname(), port), host: u.Hostname(), base: bt, policy: p,
		pinned: append([]byte(nil), p.Pinned...), firstUse: p.FirstUse,
	}, nil
}

// Pinned returns the identity this Trust pins now: the policy's, the first-use identity once a connection was
// verified, or the latest verified successor. nil before a first-use pin.
func (t *Trust) Pinned() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.pinned...)
}

// Rotated returns the latest identity a verified rotation chain moved the pin to during this Trust's life, if any.
// The caller persists it once its request is done (nothing is written from inside the dialer).
func (t *Trust) Rotated() (gatewayid.Checked, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.rotated == nil {
		return gatewayid.Checked{}, false
	}
	return *t.rotated, true
}

// Client returns an HTTP client whose every new connection to the gateway is verified, that refuses any other
// host and never follows redirects. timeout is the client's overall request timeout (0: none).
func (t *Trust) Client(timeout time.Duration) *http.Client {
	tr := t.base.Clone()
	tr.DialTLSContext = t.dialTLS
	tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, clierr.New(CodeBindingMissing, clierr.ExitDenied, "refusing a plain connection to an https gateway", "")
	}
	// HTTP/1.1 on the verified connection; ALPN offers nothing else, so the transport can't switch to HTTP/2.
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	// The transport would run TLS itself after a proxy CONNECT, bypassing dialTLS; dialTLS does the CONNECT.
	tr.Proxy = nil
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Last returns what the most recent verified connection showed, or nil before the first one.
func (t *Trust) Last() *State {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last
}

// Origin is the canonical origin this Trust checks bindings for.
func (t *Trust) Origin() string { return t.origin }

func bindingErr(msg string) error {
	return clierr.New(CodeBindingMissing, clierr.ExitDenied, msg,
		"the gateway's TLS key is not signed by its identity key; the operator runs `kelso-gateway tls bind --cert <file>` (or it is an attack: don't continue)")
}

func (t *Trust) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	// net/http passes the request URL's host as typed; host names compare case-insensitively.
	if !strings.EqualFold(addr, t.hostport) {
		return nil, bindingErr("refusing a connection to another host than the gateway")
	}
	raw, err := t.dialRaw(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if t.base.TLSClientConfig != nil {
		cfg = t.base.TLSClientConfig.Clone()
	}
	cfg.ServerName = t.host
	cfg.NextProtos = []string{"http/1.1"}
	if t.policy.BindingOnly {
		// Self-signed install, chosen explicitly with a pinned identity: the CA check is replaced by the binding
		// check below. The handshake still proves the server holds the key of the certificate it presented.
		cfg.InsecureSkipVerify = true // the TLS binding signed by the pinned identity authenticates the key
	}
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	st, err := t.verify(ctx, tc)
	if err != nil {
		_ = tc.Close()
		return nil, err
	}
	t.mu.Lock()
	t.last = st
	t.mu.Unlock()
	return tc, nil
}

// dialRaw opens the TCP connection to addr, through an HTTP CONNECT proxy when the base transport's Proxy names one
// (HTTPS_PROXY), so the TLS handshake and the binding check always run end to end with the gateway.
func (t *Trust) dialRaw(ctx context.Context, network, addr string) (net.Conn, error) {
	dial := t.base.DialContext
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	var proxy *url.URL
	if t.base.Proxy != nil {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/", nil)
		if err == nil {
			proxy, _ = t.base.Proxy(req)
		}
	}
	if proxy == nil {
		return dial(ctx, network, addr)
	}
	if proxy.Scheme != "http" || proxy.Host == "" {
		return nil, clierr.New("unavailable", clierr.ExitRetry, "only http:// proxies (HTTP CONNECT) are supported", "check HTTPS_PROXY")
	}
	phost := proxy.Host
	if proxy.Port() == "" {
		phost = net.JoinHostPort(proxy.Hostname(), "80")
	}
	c, err := dial(ctx, network, phost)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(discoveryTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)
	connect := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u := proxy.User; u != nil {
		pw, _ := u.Password()
		connect.SetBasicAuth(u.Username(), pw)
	}
	br := bufio.NewReader(c)
	if err := connect.Write(c); err != nil {
		_ = c.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(br, connect)
	if err != nil || resp.StatusCode != http.StatusOK || br.Buffered() > 0 {
		_ = c.Close()
		return nil, clierr.New("unavailable", clierr.ExitRetry, "the proxy refused the connection to the gateway", "check HTTPS_PROXY")
	}
	_ = resp.Body.Close()
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// verify runs the discovery exchange on tc and applies the policy.
func (t *Trust) verify(ctx context.Context, tc *tls.Conn) (*State, error) {
	cs := tc.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return nil, bindingErr("the gateway presented no certificate")
	}
	sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
	doc, err := fetch(ctx, tc, t.hostport)
	if err != nil {
		return nil, err
	}
	d, err := doc.Decode()
	if err != nil {
		return nil, bindingErr("the gateway serves no valid identity or TLS binding")
	}
	now := t.policy.Now()
	// The pin can move while this connection verifies (a first-use pin or a rotation on another connection);
	// verify against a snapshot and commit only if the snapshot still holds, else verify again.
	for range 3 {
		t.mu.Lock()
		pinned, firstUse := t.pinned, t.firstUse
		t.mu.Unlock()
		var checked gatewayid.Checked
		if firstUse {
			checked, err = d.VerifyFirstUse(t.origin, sum[:], now)
		} else {
			checked, err = d.Verify(pinned, t.origin, sum[:], now)
		}
		switch {
		case errors.Is(err, gatewayid.ErrChain):
			return nil, clierr.New(CodeIdentityChanged, clierr.ExitDenied,
				fmt.Sprintf("the gateway identity changed: pinned %s, now %s, and no valid rotation chain links them",
					gatewayid.Fingerprint(pinned), gatewayid.Fingerprint(gatewayid.GID(d.IdentityPub))),
				"this can be an attack; if the operator replaced the identity key, compare the new fingerprint with them and run `kelso gateway repin`")
		case errors.Is(err, gatewayid.ErrBindingExpired):
			return nil, bindingErr("the gateway's TLS binding has expired")
		case err != nil:
			return nil, bindingErr("the TLS key the gateway presented is not covered by a binding of its identity key")
		}
		t.mu.Lock()
		if t.firstUse != firstUse || !bytes.Equal(t.pinned, pinned) {
			t.mu.Unlock()
			continue
		}
		switch {
		case firstUse:
			t.pinned, t.firstUse = checked.GID, false
		case checked.Rotated:
			t.pinned = checked.GID
			c := checked
			t.rotated = &c
		}
		t.mu.Unlock()
		return &State{Certificate: cs.PeerCertificates[0], Checked: checked, Discovery: d, SPKI: sum[:], Version: doc.Version}, nil
	}
	return nil, bindingErr("the gateway identity kept changing while the connection was verified")
}

type document struct {
	Version string `json:"version"`
	gatewayid.WellKnown
}

// fetch sends GET /.well-known/kelso on tc and reads the answer, leaving the connection ready for reuse.
func fetch(ctx context.Context, tc *tls.Conn, hostport string) (*document, error) {
	deadline := time.Now().Add(discoveryTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = tc.SetDeadline(deadline)
	defer func() { _ = tc.SetDeadline(time.Time{}) }()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+hostport+"/.well-known/kelso", nil)
	if err != nil {
		return nil, bindingErr("cannot build the discovery request")
	}
	req.Host = hostport
	req.Header.Set("Accept", "application/json")
	if err := req.Write(tc); err != nil {
		return nil, clierr.New("unavailable", clierr.ExitRetry, "cannot reach the gateway", "check the URL and the network")
	}
	br := bufio.NewReader(tc)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, clierr.New("unavailable", clierr.ExitRetry, "cannot reach the gateway", "check the URL and the network")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, bindingErr("the gateway redirected its discovery document; a binding through a redirect is not accepted")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDoc+1))
	if err != nil || len(body) > maxDoc {
		return nil, clierr.New(CodeNotAGateway, clierr.ExitOther, "this URL does not serve a kelso gateway", "")
	}
	var doc document
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &doc) != nil || doc.Version == "" {
		return nil, clierr.New(CodeNotAGateway, clierr.ExitOther, "this URL does not serve a kelso gateway", "")
	}
	if resp.Close || br.Buffered() > 0 {
		// The connection can't carry the next request (closed, or unexpected bytes after the answer).
		return nil, bindingErr("the gateway did not keep the verified connection open")
	}
	return &doc, nil
}
