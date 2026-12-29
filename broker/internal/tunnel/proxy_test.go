package tunnel_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
)

// connectProxy is a minimal HTTP CONNECT proxy; it counts the tunnels it opened.
func connectProxy(t *testing.T) (*url.URL, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer func() { _ = up.Close() }()
				n.Add(1)
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return &url.URL{Scheme: "http", Host: ln.Addr().String()}, &n
}

func TestThroughConnectProxy(t *testing.T) {
	gw := tunneltest.Start(t)
	pu, n := connectProxy(t)
	g := gateway(gw)
	g.Proxy = func(*http.Request) (*url.URL, error) { return pu, nil }
	conn, err := g.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if n.Load() != 1 {
		t.Fatal("the proxy was not used")
	}
	g.Proxy = func(*http.Request) (*url.URL, error) { return &url.URL{Scheme: "https", Host: pu.Host}, nil }
	if _, err := g.Dial(context.Background()); err == nil {
		t.Fatal("an https:// proxy was used")
	}
}

func TestRequiresHTTP2(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler()) // HTTP/1.1 only
	t.Cleanup(srv.Close)
	gw := tunneltest.Start(t)
	g := &tunnel.Gateway{URL: srv.URL, GID: gw.GID, RootCAs: gw.RootCAs()}
	if _, err := g.Dial(context.Background()); !errors.Is(err, tunnel.ErrNotHTTP2) {
		t.Fatalf("HTTP/1.1 gateway: %v", err)
	}
}
