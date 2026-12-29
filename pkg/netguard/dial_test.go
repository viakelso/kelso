package netguard

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

// loopbackServer counts requests; any hit in a refusal case is a test failure.
func loopbackServer(t *testing.T) (port string, hits *atomic.Int64) {
	t.Helper()
	hits = new(atomic.Int64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	return port, hits
}

// get returns the status code of a GET through d.
func get(t *testing.T, d *Dialer, url string) (int, error) {
	t.Helper()
	tr := &http.Transport{DialContext: d.DialContext, Proxy: nil}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// Guarded fetch: IP literals and names resolving to blocked addresses never connect.
func TestDialerGuardedFetch(t *testing.T) {
	port, hits := loopbackServer(t)

	plain := &Dialer{Resolver: StaticResolver{}}
	if _, err := get(t, plain, "http://127.0.0.1:"+port+"/"); !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "loopback or private") {
		t.Errorf("loopback literal: %v", err)
	}
	if _, err := get(t, plain, "http://169.254.169.254/latest/meta-data/"); !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "metadata") {
		t.Errorf("metadata literal: %v", err)
	}
	// A public-looking name that resolves to the metadata address (DNS rebinding) is refused at connect.
	rebinding := &Dialer{Resolver: StaticResolver{"innocent.example": {netip.MustParseAddr("169.254.169.254")}}}
	if _, err := get(t, rebinding, "http://innocent.example/"); !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "metadata") {
		t.Errorf("rebinding: %v", err)
	}
	toLocal := &Dialer{Resolver: StaticResolver{"gitlab.tailnet.example": {netip.MustParseAddr("127.0.0.1")}}}
	if _, err := get(t, toLocal, "http://gitlab.tailnet.example:"+port+"/"); !errors.Is(err, ErrBlocked) || !strings.Contains(err.Error(), "loopback or private") {
		t.Errorf("name to loopback: %v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("server hit %d times by refused requests", n)
	}
	// A named private host may: the self-hosted source case.
	allowed := &Dialer{
		AllowPrivate: []string{"gitlab.tailnet.example"},
		Resolver:     StaticResolver{"gitlab.tailnet.example": {netip.MustParseAddr("127.0.0.1")}},
	}
	status, err := get(t, allowed, "http://gitlab.tailnet.example:"+port+"/")
	if err != nil || status != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("allowed private host: %v, hits %d", err, hits.Load())
	}
	// Allowing a host never allows a forbidden address.
	meta := &Dialer{AllowPrivate: []string{"x.example"}, Resolver: StaticResolver{"x.example": {netip.MustParseAddr("169.254.169.254")}}}
	if _, err := meta.Check(context.Background(), "x.example"); !errors.Is(err, ErrBlocked) {
		t.Errorf("allowed host to metadata: %v", err)
	}
}

func TestDialerAnyBlockedAddressRefusesHost(t *testing.T) {
	d := &Dialer{Resolver: StaticResolver{"mixed.example": {netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.1")}}}
	_, err := d.Check(context.Background(), "mixed.example")
	var be *BlockedError
	if !errors.As(err, &be) || be.Host != "mixed.example" || be.Addr != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("mixed answer: %v", err)
	}
	empty := &Dialer{Resolver: emptyResolver{}}
	if _, err := empty.Check(context.Background(), "none.example"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("empty answer: %v", err)
	}
}

type emptyResolver struct{}

func (emptyResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, nil
}

// The dialer connects only to the checked address, never to the name: a resolver that would answer differently
// the second time can't move the connection (resolver pinning).
func TestDialerPinsCheckedAddress(t *testing.T) {
	var dialed []string
	d := &Dialer{
		Resolver: &flipResolver{},
		Dial: func(_ context.Context, _ string, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			return nil, errors.New("test: no network")
		},
	}
	_, _ = d.DialContext(context.Background(), "tcp", "flip.example:443")
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Fatalf("dialed %v", dialed)
	}
}

type flipResolver struct{ n int }

func (r *flipResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.n++
	if r.n == 1 {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
}

func TestDialerRefusesOddInput(t *testing.T) {
	d := &Dialer{Resolver: StaticResolver{}}
	for _, c := range []struct{ network, addr string }{
		{"udp", "8.8.8.8:53"}, {"unix", "/tmp/x"}, {"tcp", "8.8.8.8"}, {"tcp", "8.8.8.8:0"}, {"tcp", "bad_host:443"},
		{"tcp", "[fe80::1%eth0]:443"},
	} {
		if _, err := d.DialContext(context.Background(), c.network, c.addr); err == nil {
			t.Errorf("%s %s accepted", c.network, c.addr)
		}
	}
}

// The default dial function re-checks at connect time.
func TestDefaultDialControlChecks(t *testing.T) {
	port, hits := loopbackServer(t)
	d := &Dialer{AllowPrivate: []string{"127.0.0.1"}}
	status, err := get(t, d, "http://127.0.0.1:"+port+"/")
	if err != nil || status != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("allowed literal: %v", err)
	}
}

// A network-specific NAT64 prefix hides the IPv4 address; ExtraForbidden lets the site forbid it. The list
// also applies to embedded IPv4 and at connect time.
func TestDialerExtraForbidden(t *testing.T) {
	nsp := netip.MustParsePrefix("2001:db9:64::/96")
	synth := netip.MustParseAddr("2001:db9:64::a9fe:a9fe") // NSP + 169.254.169.254
	if Classify(synth) != Public {
		t.Fatal("precondition: an NSP-synthesized address looks public")
	}
	d := &Dialer{Resolver: StaticResolver{"meta.example": {synth}}}
	if _, err := d.Check(context.Background(), "meta.example"); err != nil {
		t.Fatalf("without ExtraForbidden: %v", err)
	}
	d.ExtraForbidden = []netip.Prefix{nsp}
	var be *BlockedError
	if _, err := d.Check(context.Background(), "meta.example"); !errors.As(err, &be) || be.Class != Forbidden {
		t.Fatalf("with ExtraForbidden: %v", err)
	}
	// An IPv4 range forbids its IPv4-mapped spelling too, also for allowed private hosts.
	d = &Dialer{
		Resolver:       StaticResolver{"in.example": {netip.MustParseAddr("::ffff:10.9.0.1")}},
		AllowPrivate:   []string{"in.example"},
		ExtraForbidden: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")},
	}
	if _, err := d.Check(context.Background(), "in.example"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("mapped address in an extra range: %v", err)
	}
	if _, err := d.Check(context.Background(), "[::ffff:10.9.0.1]"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("literal in an extra range: %v", err)
	}
}

// Nit: only one exact pair of brackets is stripped from an IP literal.
func TestDialerCheckBrackets(t *testing.T) {
	d := &Dialer{Resolver: StaticResolver{}, AllowPrivate: []string{"[::1]", "::1"}}
	if _, err := d.Check(context.Background(), "[::1]"); err != nil {
		t.Fatalf("[::1]: %v", err)
	}
	for _, h := range []string{"]::1[", "[[::1]]", "::1]", "[::1"} {
		if _, err := d.Check(context.Background(), h); err == nil {
			t.Errorf("%q accepted", h)
		}
	}
}

// The transport never uses a proxy and dials through the guard.
func TestNewTransport(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	port, hits := loopbackServer(t)
	d := &Dialer{AllowPrivate: []string{"127.0.0.1"}}
	tr := NewTransport(d)
	if tr.Proxy != nil {
		t.Fatal("NewTransport sets a proxy")
	}
	c := &http.Client{Transport: tr}
	resp, err := c.Get("http://127.0.0.1:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if hits.Load() != 1 {
		t.Fatal("request did not reach the server directly")
	}
	// Without the private allowance the guard refuses loopback, proxy variables or not.
	c = &http.Client{Transport: NewTransport(&Dialer{})}
	if resp, err := c.Get("http://127.0.0.1:" + port + "/"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("loopback reached without allowance")
	} else if !errors.Is(err, ErrBlocked) {
		t.Fatalf("want ErrBlocked, got %v", err)
	}
}

// 06 step 11: redirects stay on the original origin and inside the fence.
func TestRedirectPolicy(t *testing.T) {
	req := func(s string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, s, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	inFence := func(tg Target) error {
		if !PathWithin("/repos/", tg.Path) {
			return errors.New("outside the fence")
		}
		return nil
	}
	orig := []*http.Request{req("https://api.github.com/repos/a/b")}
	policy := RedirectPolicy(inFence)
	if err := policy(req("https://api.github.com/repos/a/c"), orig); err != nil {
		t.Fatalf("same origin inside the fence: %v", err)
	}
	for _, target := range []string{
		"https://evil.example/repos/a/b",           // cross host
		"https://api.github.com:8443/repos/a/b",    // cross port
		"http://api.github.com/repos/a/b",          // downgrade
		"https://api.github.com/user",              // outside the fence
		"https://api.github.com/repos/%2e%2e/user", // not a valid URL
	} {
		if err := policy(req(target), orig); !errors.Is(err, ErrRedirect) {
			t.Errorf("%s: %v", target, err)
		}
	}
	long := make([]*http.Request, MaxRedirects)
	for i := range long {
		long[i] = orig[0]
	}
	if err := policy(req("https://api.github.com/repos/a/c"), long); !errors.Is(err, ErrRedirect) {
		t.Errorf("too many redirects: %v", err)
	}
	if err := RedirectPolicy(nil)(req("https://api.github.com/repos/a/c"), orig); !errors.Is(err, ErrRedirect) {
		t.Errorf("nil check: %v", err)
	}
	err := policy(req("https://evil.example/x?access_token=KELSOCANARY"), orig)
	if err == nil || strings.Contains(err.Error(), "KELSOCANARY") {
		t.Errorf("error leaks the query: %v", err)
	}
}
