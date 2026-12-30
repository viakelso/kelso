package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/stall"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// Nobody holds a connection open by sending a body slowly, whatever answers the request: a handler, a mux itself (a
// redirect, 404, 405), the broker session's route without a certificate, or net/http (an unknown Expect). The requests are HTTP/1.1, where
// the server reads what is left of a body after the answer, and carry no credential.
func TestSlowBodiesAreCutOnEveryRoute(t *testing.T) {
	const each = 25 // connections per request
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	cert, key := certAndKey(t)

	const tunnel, expect = "/kelso.broker.v1.Tunnel/", " with Expect: something"
	api := []string{"POST /v1/auth/sign-in", "POST //v1/auth/sign-in", "POST /v1/calls", "POST /v1/nothing", "POST /mcp",
		"POST /oauth2/token", "POST /", "GET /assets/nothing", "OPTIONS *", "CONNECT gw.test:443",
		"POST /v1/calls" + expect, "GET /" + expect}
	tun := []string{"POST " + tunnel + "Connect", "GET " + tunnel + "Connect", "POST " + tunnel + "Join", "POST /nothing",
		"POST /.well-known/kelso", "POST //.well-known/kelso", "OPTIONS *", "CONNECT gw.test:443", "POST " + tunnel + "Connect" + expect,
		"POST /nothing" + expect}
	for _, c := range []struct {
		name          string
		tunnelListen  string
		api, separate []string
	}{
		{name: "one listener", api: append(tun, api...)},
		{name: "the tunnel on its own listener", tunnelListen: "127.0.0.1:0", api: api, separate: tun},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := serveFlags{dir: dir, listen: "127.0.0.1:0", cert: cert, key: key, tunnelListen: c.tunnelListen}
			if c.tunnelListen != "" {
				f.tunnelOrigin = "https://gw.test:8444"
			}
			f.limits.bodyTimeout = time.Second
			g, err := assemble(context.Background(), f, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(g.close)
			var wg sync.WaitGroup
			listen := func(serve func(net.Listener) error, stop func() error, requests []string) {
				ln, err := testkit.Listen("127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				go func() { _ = serve(ln) }()
				t.Cleanup(func() { _ = stop() })
				for _, r := range requests {
					for range each {
						wg.Go(func() {
							if err := heldOpen(ln.Addr().String(), r); err != nil {
								t.Errorf("%s: %v", r, err)
							}
						})
					}
				}
			}
			hs := g.apiServer(f.limits)
			listen(hs.Serve, hs.Close, c.api)
			if c.tunnelListen != "" {
				ts := g.tunnelServer(f.limits)
				listen(ts.Serve, ts.Close, c.separate)
			}
			wg.Wait()
		})
	}
}

// heldOpen sends a request ("METHOD TARGET", or "METHOD TARGET with HEADER") with a body of which a byte comes now and then, and returns nil once the server closed the
// connection.
func heldOpen(addr, request string) error {
	const patience = 30 * time.Second // far over the body timeout, for a busy machine
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	line, header, _ := strings.Cut(request, " with ")
	if header != "" {
		header += "\r\n"
	}
	if _, err := io.WriteString(c, line+" HTTP/1.1\r\nHost: gw.test\r\n"+header+"Content-Type: application/json\r\nContent-Length: 100000\r\n\r\n{"); err != nil {
		return err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(200 * time.Millisecond):
				if _, err := io.WriteString(c, " "); err != nil {
					return
				}
			}
		}
	}()
	_ = c.SetReadDeadline(time.Now().Add(patience))
	var got strings.Builder
	if _, err := io.Copy(&got, c); errors.Is(err, os.ErrDeadlineExceeded) {
		line, _, _ := strings.Cut(got.String(), "\r\n")
		return errors.New("the connection is still open after " + patience.String() + "; the answer so far: " + line)
	}
	return nil
}

// Both servers leave a client that takes nothing of its response, over HTTP/1.1 and HTTP/2; the limit itself is tested in
// internal/stall.
func TestEveryServerHasTheLimitOnResponses(t *testing.T) {
	bodies, err := reqbody.New(reqbody.Limits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := http.NotFoundHandler()
	g := &gateway{log: slog.New(slog.DiscardHandler), bodies: bodies, handler: h, tunnelHandler: h}
	for name, srv := range map[string]*http.Server{"api": g.apiServer(requestLimits{}), "tunnel": g.tunnelServer(requestLimits{})} {
		if srv.WriteTimeout != stall.DefaultAfter || srv.HTTP2 == nil || srv.HTTP2.WriteByteTimeout != stall.DefaultAfter {
			t.Errorf("%s: %s %+v", name, srv.WriteTimeout, srv.HTTP2)
		}
	}
}

// The body timeout doesn't end a request whose body has arrived or that has none: a long poll or a stream of events goes
// on past it, over HTTP/1.1 and HTTP/2, and its connection serves the next request.
func TestLongPollsOutliveTheBodyTimeout(t *testing.T) {
	const timeout = 500 * time.Millisecond
	bodies, err := reqbody.New(reqbody.Limits{Timeout: timeout}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := &gateway{log: slog.New(slog.DiscardHandler), bodies: bodies}
	srv := g.server(bodies.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(3 * timeout):
			_, _ = io.WriteString(w, "done")
		}
	})), requestLimits{})
	cert, key := certAndKey(t)
	ln, err := testkit.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, cert, key) }()
	t.Cleanup(func() { _ = srv.Close() })
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				ForceAttemptHTTP2: proto == "HTTP/2.0", MaxConnsPerHost: 1}
			t.Cleanup(tr.CloseIdleConnections)
			for i, body := range []string{"", "a", ""} {
				req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://"+ln.Addr().String(), strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				res, err := tr.RoundTrip(req)
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				got, err := io.ReadAll(res.Body)
				_ = res.Body.Close()
				if err != nil || string(got) != "done" || res.Proto != proto {
					t.Fatalf("request %d: %s %q %v", i, res.Proto, got, err)
				}
			}
		})
	}
}
