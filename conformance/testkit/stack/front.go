package stack

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
)

// Front serves the real service hosts the first-party manifests name, on one loopback TLS listener with a
// certificate from the stack's CA, and forwards every request to conformance/fakes. The fakes have one generic OAuth
// authorization server; front maps each provider's authorize and token endpoints onto it. Every host the broker's
// manifests reach is listed in Hosts, so the broker's e2e hook (KELSO_E2E_SERVICES) and the browser send them here:
// the first-party manifests, unchanged, point at the fakes.
type Front struct {
	env  *fakes.Env
	Addr string // 127.0.0.1:port
	srv  *http.Server

	mu    sync.Mutex
	drops []dropRule
}

// dropRule makes front forward one matching request to the fake (so it takes effect there) and then abort the
// connection without an answer: the caller can't know the outcome.
type dropRule struct {
	method, host, pathPrefix string
}

// oauthRoutes maps provider OAuth endpoints (host + path) to the fake authorization server's paths.
var oauthRoutes = map[string]string{
	"github.com/login/oauth/authorize":     fakes.OAuthAuthorizePath,
	"github.com/login/oauth/access_token":  fakes.OAuthTokenPath,
	"slack.com/oauth/v2/authorize":         fakes.OAuthAuthorizePath,
	"slack.com/api/oauth.v2.access":        fakes.OAuthTokenPath,
	"accounts.google.com/o/oauth2/v2/auth": fakes.OAuthAuthorizePath,
	"oauth2.googleapis.com/token":          fakes.OAuthTokenPath,
	"linear.app/oauth/authorize":           fakes.OAuthAuthorizePath,
}

// FrontHosts are the hosts front serves: every fake host and the providers' OAuth hosts.
func FrontHosts() []string {
	hs := append([]string{"github.com", "accounts.google.com", "oauth2.googleapis.com", "linear.app"}, fakes.Hosts...)
	slices.Sort(hs)
	return slices.Compact(hs)
}

// StartFront starts front on addr ("127.0.0.1:0" for any port) in front of env.
func StartFront(ca *CA, env *fakes.Env, addr string) (*Front, error) {
	hosts := FrontHosts()
	cert, err := ca.Issue(hosts...)
	if err != nil {
		return nil, err
	}
	f := &Front{env: env}
	rp := &httputil.ReverseProxy{
		Transport: env.Transport(),
		Rewrite: func(r *httputil.ProxyRequest) {
			host := hostOnly(r.In.Host)
			target := host
			if p, ok := oauthRoutes[host+r.In.URL.Path]; ok {
				target = fakes.HostOAuth
				r.Out.URL.Path, r.Out.URL.RawPath = p, ""
			}
			r.Out.URL.Scheme, r.Out.URL.Host, r.Out.Host = "https", target, target
		},
		ModifyResponse: func(res *http.Response) error {
			if f.shouldDrop(res.Request) {
				return errDropped
			}
			return nil
		},
		ErrorHandler: func(http.ResponseWriter, *http.Request, error) {
			// Like a lost connection: no status, no body. ErrAbortHandler is net/http's way to abort a response, on
			// HTTP/1 and HTTP/2 alike; the server recovers it without a log line. Test support only.
			panic(http.ErrAbortHandler) //nolint:forbidigo // the documented abort, not a crash
		},
	}
	if !isLoopbackAddr(addr) {
		return nil, errors.New("stack: front listens on loopback only")
	}
	ln, err := testkit.Listen(addr) // a browser may fetch through it: never a port it refuses
	if err != nil {
		return nil, err
	}
	f.Addr = ln.Addr().String()
	f.srv = &http.Server{Handler: rp, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	go func() { _ = f.srv.ServeTLS(ln, "", "") }()
	return f, nil
}

// Close stops front.
func (f *Front) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = f.srv.Shutdown(ctx)
}

var errDropped = errors.New("stack: response dropped")

func hostOnly(h string) string {
	h = strings.ToLower(h)
	if x, _, err := net.SplitHostPort(h); err == nil {
		return x
	}
	return h
}

// DropNext arranges for the next request matching method, host and path prefix to be lost after the service saw it.
func (f *Front) DropNext(method, host, pathPrefix string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.drops = append(f.drops, dropRule{method, host, pathPrefix})
}

func (f *Front) shouldDrop(r *http.Request) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, d := range f.drops {
		if r.Method == d.method && hostOnly(r.Host) == d.host && strings.HasPrefix(r.URL.Path, d.pathPrefix) {
			f.drops = append(f.drops[:i], f.drops[i+1:]...)
			return true
		}
	}
	return false
}

// Hosts maps every front host to its address (for a browser's dialer).
func (f *Front) Hosts() map[string]string {
	m := map[string]string{}
	for _, h := range FrontHosts() {
		m[h] = f.Addr
	}
	return m
}

// ServicesEnv is the value of KELSO_E2E_SERVICES for a broker built with the kelso_e2e tag.
func (f *Front) ServicesEnv() string {
	var parts []string
	for _, h := range FrontHosts() {
		parts = append(parts, h+"="+f.Addr)
	}
	return strings.Join(parts, ",")
}

// isLoopbackAddr reports whether addr ("host:port") names a loopback IP.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
