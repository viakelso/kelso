package outbound_test

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"

	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// redirector is a service that answers with redirects, recording the credential each request carried.
type redirector struct {
	mu   sync.Mutex
	auth map[string]string // path → Authorization
}

func (r *redirector) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.mu.Lock()
	r.auth[q.URL.Path] = q.Header.Get("Authorization")
	r.mu.Unlock()
	switch q.URL.Path {
	case "/repos/a/b/issues/1":
		http.Redirect(w, q, "/repos/a/b/issues/2", http.StatusFound)
	case "/repos/a/b/issues/3":
		http.Redirect(w, q, "https://evil.example/steal", http.StatusFound)
	case "/repos/a/b/issues/4":
		http.Redirect(w, q, "/admin", http.StatusFound) // same host, outside the fence
	case "/repos/a/b/issues/5":
		http.Redirect(w, q, "/repos/a/b/delete-everything", http.StatusTemporaryRedirect) // keeps method and body
	default:
		_, _ = w.Write([]byte(`{"ok":true}`))
	}
}

func TestRedirects(t *testing.T) {
	ctx := context.Background()
	rd := &redirector{auth: map[string]string{}}
	srv := httptest.NewUnstartedServer(rd)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	// httptest's certificate is for example.com; the test resolves api.github.com to it and trusts it by name.
	resolve := netguard.StaticResolver{"example.com": {netip.MustParseAddr("127.0.0.1")},
		"evil.example": {netip.MustParseAddr("127.0.0.1")}}
	d := &netguard.Dialer{Resolver: resolve, AllowPrivate: []string{"example.com", "evil.example"},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, network, srv.Listener.Addr().String())
		}}
	dir := t.TempDir()
	if err := localfile.Create(filepath.Join(dir, "k")); err != nil {
		t.Fatal(err)
	}
	kr, _ := localfile.New(filepath.Join(dir, "k"))
	st, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "s.db"), KeyWrapper: kr, Workspace: workspace, BrokerGroup: group})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	o, err := outbound.New(outbound.Config{Dialer: d, RootCAs: pool}, st)
	if err != nil {
		t.Fatal(err)
	}
	o.SetPermits(anybody{})
	tok := canary.GitHubPAT("redirect")
	if _, err := st.CommitRotated(ctx, store.Credential{Connection: "con_r", Slot: "default", Kind: store.KindToken,
		Secret: store.NewSecret([]byte(tok)), Servers: []string{"https://example.com"}}, 0); err != nil {
		t.Fatal(err)
	}
	m := manifests(t)
	gh, _ := m.Get("github", 1)
	var doMethod func(method, path string, redirs uint64) (int, error)
	rec := brokerlocal.ConnectionRecord{ID: "con_r", Fence: map[string][]brokerlocal.FenceEntry{
		"default": {{Scheme: "https", Host: "example.com", PathPrefix: "/repos/"}}}}
	do := func(path string, redirs uint64) (int, error) {
		return doMethod(http.MethodGet, path, redirs)
	}
	doMethod = func(method, path string, redirs uint64) (int, error) {
		c := callFor(rec, gh, httpReq{method: method, url: "https://example.com" + path, header: http.Header{}})
		c.Redirects = redirs
		resp, err := o.Do(ctx, c)
		if err != nil {
			return 0, err
		}
		return resp.Status, nil
	}
	if st, err := do("/repos/a/b/issues/1", 0); err != nil || st != http.StatusFound {
		t.Fatalf("not followed by default: %d %v", st, err)
	}
	if st, err := do("/repos/a/b/issues/1", 1); err != nil || st != http.StatusOK {
		t.Fatalf("same-host redirect inside the fence: %d %v", st, err)
	}
	if rd.auth["/repos/a/b/issues/2"] != "Bearer "+tok {
		t.Fatal("credential not sent after a same-host redirect")
	}
	if _, err := do("/repos/a/b/issues/3", 5); code(err) != grant.RefusalUpstreamError || !sent(err) {
		t.Fatalf("cross-host redirect: %v", err)
	}
	if _, err := do("/repos/a/b/issues/4", 5); code(err) != grant.RefusalUpstreamError {
		t.Fatalf("redirect outside the fence: %v", err)
	}
	if _, ok := rd.auth["/steal"]; ok {
		t.Fatal("a cross-host redirect was followed")
	}
	if _, ok := rd.auth["/admin"]; ok {
		t.Fatal("a redirect outside the fence was followed")
	}
	// Only GET and HEAD are followed: a 307 would resend a write's method, body and credential to a path step 8
	// never checked.
	if st, err := doMethod(http.MethodPost, "/repos/a/b/issues/5", 5); err != nil || st != http.StatusTemporaryRedirect {
		t.Fatalf("a POST's redirect: %d %v", st, err)
	}
	if _, ok := rd.auth["/repos/a/b/delete-everything"]; ok {
		t.Fatal("a POST's 307 was followed")
	}
	t.Run("a declared MCP endpoint keeps its own route after a redirect", func(t *testing.T) {
		gh.Manifest.MCP = manifest.MCPServers{{ID: "docs", URL: "https://example.com/repos/a/b/issues/2"}}
		rd.mu.Lock()
		delete(rd.auth, "/repos/a/b/issues/2")
		rd.mu.Unlock()
		if _, err := do("/repos/a/b/issues/1", 1); code(err) != grant.RefusalUpstreamError || !sent(err) {
			t.Fatal("redirect into the declared MCP route was not refused", err)
		}
		rd.mu.Lock()
		defer rd.mu.Unlock()
		if _, ok := rd.auth["/repos/a/b/issues/2"]; ok {
			t.Fatal("redirect reached the MCP endpoint")
		}
	})
}
