package gwtrust_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/gwtrust"
	"viakelso.com/kelso/pkg/gatewayid"
)

func get(t *testing.T, c *http.Client, u string) error {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

func code(err error) string {
	var e *clierr.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestPinnedConnectionsAndRotation(t *testing.T) {
	g := fakegw.Start(t)
	tr, err := gwtrust.New(g.URL(), g.Client(), gwtrust.Policy{Pinned: g.GID()})
	if err != nil {
		t.Fatal(err)
	}
	c := tr.Client(10 * time.Second)
	if err := get(t, c, g.URL()+"/.well-known/kelso"); err != nil {
		t.Fatal(err)
	}
	if st := tr.Last(); st == nil || !gatewayid.EqualGID(st.Checked.GID, g.GID()) || st.Version == "" {
		t.Fatalf("%+v", st)
	}
	// Many concurrent new connections, across a TLS key change and a chained identity rotation.
	g.RotateTLSKey(true)
	g.RotateIdentity(true)
	c.Transport.(*http.Transport).DisableKeepAlives = true
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Go(func() { errs <- get(t, c, g.URL()+"/.well-known/kelso") })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if c, ok := tr.Rotated(); !ok || !gatewayid.EqualGID(c.GID, g.GID()) || !gatewayid.EqualGID(tr.Pinned(), g.GID()) {
		t.Fatalf("rotation not recorded: %v %x", ok, tr.Pinned())
	}
	// Another host, or plain http to it, is never dialled.
	for _, u := range []string{"https://localhost:1/x", "http://" + g.Server.Listener.Addr().String() + "/x"} {
		if err := get(t, c, u); code(err) != gwtrust.CodeBindingMissing {
			t.Fatalf("%s: %v", u, err)
		}
	}
}

// TestFirstUsePinsTheFirstIdentity: a trust-on-first-use pool pins the identity of its first verified connection;
// a later connection to a gateway with another identity (no chain) is refused, even under concurrency.
func TestFirstUsePinsTheFirstIdentity(t *testing.T) {
	g := fakegw.Start(t)
	tr, err := gwtrust.New(g.URL(), g.Client(), gwtrust.Policy{FirstUse: true})
	if err != nil {
		t.Fatal(err)
	}
	if tr.Pinned() != nil {
		t.Fatal("pinned before any connection")
	}
	c := tr.Client(10 * time.Second)
	c.Transport.(*http.Transport).DisableKeepAlives = true
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := get(t, c, g.URL()+"/.well-known/kelso"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	first := g.GID()
	if !gatewayid.EqualGID(tr.Pinned(), first) {
		t.Fatalf("pinned %x, want %x", tr.Pinned(), first)
	}
	g.RotateIdentity(false)
	if err := get(t, c, g.URL()+"/.well-known/kelso"); code(err) != gwtrust.CodeIdentityChanged {
		t.Fatalf("a new identity after first use: %v", err)
	}
	if !gatewayid.EqualGID(tr.Pinned(), first) {
		t.Fatal("the first-use pin moved")
	}
	if _, ok := tr.Rotated(); ok {
		t.Fatal("rotation recorded without a chain")
	}
}

// TestHostIsCaseInsensitive: an upper-case host in the URL is the same origin.
func TestHostIsCaseInsensitive(t *testing.T) {
	g := fakegw.Start(t)
	u, _ := url.Parse(g.URL())
	g.BindOrigin("https://localhost:" + u.Port())
	upper := "https://LOCALHOST:" + u.Port()
	tr, err := gwtrust.New(upper, g.Client(), gwtrust.Policy{Pinned: g.GID()})
	if err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{upper, "https://localhost:" + u.Port(), "https://LocalHost:" + u.Port()} {
		if err := get(t, tr.Client(10*time.Second), base+"/.well-known/kelso"); err != nil {
			t.Fatalf("%s: %v", base, err)
		}
	}
}

func TestNewRefusesBadPolicies(t *testing.T) {
	for name, c := range map[string]struct {
		gw string
		p  gwtrust.Policy
	}{
		"http":                    {"http://127.0.0.1:1", gwtrust.Policy{FirstUse: true}},
		"no pin":                  {"https://127.0.0.1:1", gwtrust.Policy{}},
		"binding only, first use": {"https://127.0.0.1:1", gwtrust.Policy{FirstUse: true, BindingOnly: true}},
		"binding only, no pin":    {"https://127.0.0.1:1", gwtrust.Policy{BindingOnly: true}},
		"pinned and first use":    {"https://127.0.0.1:1", gwtrust.Policy{FirstUse: true, Pinned: make([]byte, 32)}},
	} {
		if _, err := gwtrust.New(c.gw, nil, c.p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// connectProxy is a minimal HTTP CONNECT proxy on loopback that records the targets it was asked for.
func connectProxy(t *testing.T) (*url.URL, *[]string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var targets []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				mu.Lock()
				targets = append(targets, req.Host)
				mu.Unlock()
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return &url.URL{Scheme: "http", Host: ln.Addr().String()}, &targets
}

func TestThroughAConnectProxy(t *testing.T) {
	g := fakegw.Start(t)
	proxy, targets := connectProxy(t)
	base := g.Client()
	base.Transport.(*http.Transport).Proxy = http.ProxyURL(proxy)
	tr, err := gwtrust.New(g.URL(), base, gwtrust.Policy{Pinned: g.GID()})
	if err != nil {
		t.Fatal(err)
	}
	if err := get(t, tr.Client(10*time.Second), g.URL()+"/.well-known/kelso"); err != nil {
		t.Fatal(err)
	}
	if len(*targets) != 1 || tr.Last() == nil {
		t.Fatalf("proxy saw %v", *targets)
	}
	// Through the proxy, an unbound TLS key is refused just the same.
	g.RotateTLSKey(false)
	tr2, _ := gwtrust.New(g.URL(), base, gwtrust.Policy{Pinned: g.GID()})
	if err := get(t, tr2.Client(10*time.Second), g.URL()+"/.well-known/kelso"); code(err) != gwtrust.CodeBindingMissing {
		t.Fatalf("unbound key through the proxy: %v", err)
	}
}
