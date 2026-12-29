package mcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Relay is a plain-HTTP loopback front for a gateway's /mcp endpoint. The conformance suite can't authenticate, so
// the relay adds what the gateway requires of every MCP client and changes nothing else:
//
//   - each request goes out through Transport, which adds the access token and a fresh DPoP proof (in the tests, the
//     Go SDK's kelso.Client.HTTPClient(kelso.ResourceMCP) transport);
//   - the relay's own address stands for the gateway's: an Origin or Host naming the relay is rewritten to the
//     gateway's, and any other Origin or Host goes through unchanged, so the gateway's DNS-rebinding check sees what
//     the suite sent;
//   - credentials the suite might send (Authorization, DPoP, cookies) are dropped, so the only identity is the
//     relay's;
//   - bodies and responses are streamed as they are, Server-Sent Events flushed per write;
//   - requests go out at Budget, below the gateway's per-principal request budget (see ClientBudget), and one the
//     gateway refuses with 429 all the same is sent again after Retry-After, as a well-behaved client would; nothing
//     ran for the refused one.
//
// The relay never interprets JSON-RPC, so a protocol failure the suite reports is the gateway's. Mutate, when set,
// changes each outgoing request after the rewriting; tests use it to break one behaviour on purpose.
type Relay struct {
	// Target is the gateway's /mcp endpoint, https://host:port/mcp.
	Target *url.URL
	// Transport authenticates and sends requests to Target. It must refuse every other origin.
	Transport http.RoundTripper
	// Mutate, if set, changes every outgoing request last (fault injection in tests).
	Mutate func(*http.Request)
	// Budget is the rate requests go out at; zero means ClientBudget.
	Budget Budget

	limited atomic.Int64
	srv     *http.Server
	ln      net.Listener
	url     *url.URL
}

// relayHeadersDropped are request headers the suite never gets to choose: the relay is the only identity.
var relayHeadersDropped = []string{"Authorization", "DPoP", "Cookie", "Proxy-Authorization", "Forwarded",
	"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip"}

// Start listens on a free loopback port and serves until Close. URL then returns the endpoint to give the suite.
func (r *Relay) Start() error {
	if r.Target == nil || r.Transport == nil {
		return errors.New("mcp relay: Target and Transport are required")
	}
	if r.Target.Scheme != "https" && r.Target.Scheme != "http" {
		return errors.New("mcp relay: Target must be an http(s) URL")
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	r.ln = ln
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	// localhost, not 127.0.0.1: the suite's DNS-rebinding scenario requires a localhost URL and sends its Host.
	r.url = &url.URL{Scheme: "http", Host: "localhost:" + port, Path: r.Target.Path}
	r.srv = &http.Server{Handler: r.handler(port), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = r.srv.Serve(ln) }()
	return nil
}

// URL returns the relay's endpoint (http://localhost:<port>/mcp) once started.
func (r *Relay) URL() string {
	if r.url == nil {
		return ""
	}
	return r.url.String()
}

// RateLimited returns how many times the gateway refused a request with 429 (each then sent again).
func (r *Relay) RateLimited() int64 { return r.limited.Load() }

// Close stops the relay.
func (r *Relay) Close() error {
	if r.srv == nil {
		return nil
	}
	return r.srv.Close() // ends open streams too: their clients are done
}

// selfHosts are the Host values that name the relay itself on port.
func selfHosts(port string) []string {
	return []string{"localhost:" + port, "127.0.0.1:" + port, "[::1]:" + port}
}

func (r *Relay) handler(port string) http.Handler {
	gwOrigin := r.Target.Scheme + "://" + r.Target.Host
	self := selfHosts(port)
	isSelf := func(host string) bool {
		for _, h := range self {
			if strings.EqualFold(host, h) {
				return true
			}
		}
		return false
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			out := pr.Out
			out.URL.Scheme = r.Target.Scheme
			out.URL.Host = r.Target.Host
			// The suite talks to the relay's /mcp; anything else is the same path at the gateway.
			out.Host = r.Target.Host
			if in := pr.In.Host; !isSelf(in) {
				out.Host = in
			}
			for _, h := range relayHeadersDropped {
				out.Header.Del(h)
			}
			out.Header.Del("Origin")
			for _, o := range pr.In.Header.Values("Origin") {
				if u, err := url.Parse(o); err == nil && (u.Scheme == "http" || u.Scheme == "https") && isSelf(u.Host) {
					out.Header.Add("Origin", gwOrigin)
				} else {
					out.Header.Add("Origin", o)
				}
			}
			if r.Mutate != nil {
				r.Mutate(out)
			}
		},
		Transport:     politeTransport{base: r.Transport, pace: newPacer(r.Budget), limited: &r.limited},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			// Only the relay's own failure; never a token or proof (the transport's errors carry neither).
			http.Error(w, "mcp relay: "+err.Error(), http.StatusBadGateway)
		},
	}
	return rp
}

// Retries of a rate-limited request. The gateway's /mcp has a request budget per principal (mcpserver
// DefaultRequestLimit) that the suite, which sends its scenarios back to back, can use up. A 429 is refused before
// anything runs, so sending the same request again after Retry-After is what any well-behaved client does; it changes
// nothing the suite checks.
const (
	maxRateRetries = 20
	maxRetryAfter  = 5 * time.Second
	minRetryAfter  = 100 * time.Millisecond
)

// retryAfter reads a Retry-After of whole seconds, bounded to [minRetryAfter, maxRetryAfter].
func retryAfter(v string) time.Duration {
	d := time.Second
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
		d = time.Duration(n) * time.Second
	}
	return min(max(d, minRetryAfter), maxRetryAfter)
}

// politeTransport sends requests at pace, and one the gateway answers with 429 again, after the time it asks for.
type politeTransport struct {
	base    http.RoundTripper
	pace    *pacer
	limited *atomic.Int64 // 429s met
}

func (p politeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		b, err := io.ReadAll(io.LimitReader(req.Body, MaxBridgeMessage+1))
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(b) > MaxBridgeMessage {
			// Never forward a cut body: refuse it as too large, as the gateway would refuse the whole one.
			return &http.Response{StatusCode: http.StatusRequestEntityTooLarge, Status: "413 Request Entity Too Large",
				Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
				Body: io.NopCloser(strings.NewReader("mcp relay: request body too large\n")), Request: req}, nil
		}
		body = b
	}
	for attempt := 0; ; attempt++ {
		r := req.Clone(req.Context())
		if body != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
			r.ContentLength = int64(len(body))
		}
		if err := p.pace.wait(req.Context()); err != nil {
			return nil, err
		}
		res, err := p.base.RoundTrip(r)
		if err != nil || res.StatusCode != http.StatusTooManyRequests || attempt == maxRateRetries {
			return res, err
		}
		p.limited.Add(1)
		wait := retryAfter(res.Header.Get("Retry-After"))
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
		_ = res.Body.Close()
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-req.Context().Done():
			t.Stop()
			return nil, req.Context().Err()
		}
	}
}
