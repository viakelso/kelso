package app

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/gwtrust"
)

// relayPath and the parameter token are as at the gateway: tools leave a query out of what they print, and not a path.
const relayPath = "/cdp"

const (
	relayDrain    = time.Second     // for what a tool said last before it closed
	relayPatience = 5 * time.Second // with a connection that doesn't say what it wants
)

// signedTimestamps is the extension with which a certificate shows that it is in the public logs (RFC 6962, 3.3).
var signedTimestamps = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// needsRelay reports whether a browser tool may refuse the certificate of the gateway at address, although this CLI has
// accepted the gateway. The authorities that tools know log what they sign, and a private one doesn't. This computer may
// trust a private one, but Node has a list of its own. A wrong yes costs nothing: the tool gets there through the relay too.
func (s *session) needsRelay(address string) bool {
	if s.trust == nil {
		return false
	}
	a, err := url.Parse(address)
	g, gerr := url.Parse(s.trust.Origin())
	last := s.trust.Last()
	if err != nil || gerr != nil || last == nil || a.Scheme != "wss" || !strings.EqualFold(a.Host, g.Host) {
		return false
	}
	return s.cfg.TLSBindingOnly || !slices.ContainsFunc(last.Certificate.Extensions, isSignedTimestamps)
}

// browserRelay lets a tool on this computer reach the browser at address, which is on the gateway of trust, without checking
// the gateway itself: each connection onwards is checked as the CLI's own are. It returns the tool's address, and what ends
// the relay with every connection through it.
//
// Every user of this computer can connect to a port on loopback, and a web page in their browser can try. So whoever
// doesn't show the secret of this address is refused before anything goes to the gateway. The secret opens this one
// browser, from this computer, until the relay ends; the gateway's own token stays here. The port stays taken until
// then, also after the session's end: somebody else who took it could pose as the browser.
//
// What a tool said last may still be on its way through the relay when the tool has ended; without a relay the operating
// system would deliver it. So the open connections have relayDrain to finish before they are cut.
func browserRelay(ctx context.Context, trust *gwtrust.Trust, address string) (tool string, stop func(), err error) {
	target, err := url.Parse(address)
	if err != nil {
		return "", nil, clierr.New("relay_failed", clierr.ExitOther, "the gateway gave no usable browser address", "")
	}
	target.Scheme = "https"
	l, err := new(net.ListenConfig).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, clierr.New("relay_failed", clierr.ExitOther, "can't listen on this computer for the command's browser connection: "+err.Error(), "")
	}
	secret := rand.Text()
	quiet := log.New(io.Discard, "", 0) // it would name addresses
	onward := &httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.Out.URL, r.Out.Host = new(*target), "" },
		Transport: trust.Client(0).Transport,
		ErrorLog:  quiet,
		// Tools show the answer in their error, so it says what is wrong.
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			e := clierr.From(&url.Error{Op: http.MethodGet, Err: err}) // as the HTTP client wraps what ends a request
			http.Error(w, "kelso can't connect to the browser: "+e.Message, http.StatusBadGateway)
		},
	}
	// A connection that was upgraded isn't the server's any more: only the end of its context cuts it.
	// An interrupted command still has its browser while it stops, so it isn't the end of the caller's.
	open, cut := context.WithCancel(context.WithoutCancel(ctx))
	var busy atomic.Int32
	srv := &http.Server{
		ReadHeaderTimeout: relayPatience,
		// It would answer OPTIONS * itself and keep the connection.
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     quiet,
		BaseContext:                  func(net.Listener) context.Context { return open },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != relayPath || subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("token")), []byte(secret)) != 1 {
				// A stranger can't hold the connection, neither idle nor with a body that never ends.
				w.Header().Set("Connection", "close")
				_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(relayPatience))
				http.NotFound(w, r)
				return
			}
			busy.Add(1)
			defer busy.Add(-1)
			onward.ServeHTTP(w, r)
		}),
	}
	go func() { _ = srv.Serve(l) }()
	return "ws://" + l.Addr().String() + relayPath + "?token=" + secret, func() {
		_ = l.Close()
		for until := time.Now().Add(relayDrain); busy.Load() > 0 && time.Now().Before(until); {
			time.Sleep(5 * time.Millisecond)
		}
		cut()
		_ = srv.Close()
	}, nil
}

func isSignedTimestamps(e pkix.Extension) bool { return e.Id.Equal(signedTimestamps) }

// withoutProxy is env for a command that connects to loopback. A tool that reads HTTP_PROXY would otherwise send the
// relay's address to that proxy. Windows ignores case in the names of variables.
func withoutProxy(env []string, goos string) []string {
	value := func(name string) (v string) {
		for _, kv := range env {
			if n, x, _ := strings.Cut(kv, "="); n == name || goos == "windows" && strings.EqualFold(n, name) {
				v = x
			}
		}
		return v
	}
	upper, lower := value("NO_PROXY"), value("no_proxy")
	out := slices.Clone(env)
	for name, v := range map[string]string{"NO_PROXY": cmp.Or(upper, lower), "no_proxy": cmp.Or(lower, upper)} {
		switch v {
		case "*":
			continue // every address already
		case "":
			v = "127.0.0.1"
		default:
			v += ",127.0.0.1"
		}
		out = append(out, name+"="+v)
	}
	return out
}
