package outbound_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	firstparty "viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// The Telegram Bot API takes its token only in the URL path (manifest.AuthPath). These tests check the broker's
// side: the token is inserted after the route and fence checks, never follows a redirect, and never appears in an
// error, whatever fails.

// telegramManifest is the first-party telegram manifest as the broker loads it.
func telegramManifest(t *testing.T) *state.Manifest {
	t.Helper()
	mf, err := firstparty.Get("telegram", 1)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := state.NewManifests([]state.ManifestSource{{JSON: mf.JSON}})
	if err != nil {
		t.Fatal(err)
	}
	m, ok := ms.Get("telegram", 1)
	if !ok {
		t.Fatal("no telegram manifest")
	}
	return m
}

// telegramStore is a broker store holding tok as con_tg's token.
func telegramStore(t *testing.T, tok string) *store.Store {
	t.Helper()
	ctx := context.Background()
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
	if _, err := st.CommitRotated(ctx, store.Credential{Connection: "con_tg", Slot: "default", Kind: store.KindToken,
		Secret: store.NewSecret([]byte(tok)), Servers: []string{"https://api.telegram.org", "https://example.com"}}, 0); err != nil {
		t.Fatal(err)
	}
	return st
}

func telegramRecord(host string) brokerlocal.ConnectionRecord {
	return brokerlocal.ConnectionRecord{ID: "con_tg", Connector: "telegram", Major: 1,
		Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: host, PathPrefix: "/"}}}}
}

// noCanary fails when an error, in any of its renderings, carries a canary.
func noCanary(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, s := range []string{err.Error(), fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		if canary.Contains([]byte(s)) {
			t.Fatalf("%s: the error carries the token: %s", what, s)
		}
	}
}

func TestTelegramPathInjection(t *testing.T) {
	env := fakes.Start(t)
	st := telegramStore(t, fakes.TelegramBotToken)
	o, err := outbound.New(outbound.Config{Dialer: dialer(env, nil), RootCAs: env.CA.Pool}, st)
	if err != nil {
		t.Fatal(err)
	}
	o.SetPermits(anybody{})
	t.Cleanup(o.CloseIdle)
	m := telegramManifest(t)
	rec := telegramRecord(fakes.HostTelegram)
	ctx := context.Background()

	c := callFor(rec, m, httpReq{method: http.MethodGet, url: "https://api.telegram.org/getChat?chat_id=" +
		strconv.Itoa(fakes.TelegramSupergroup)})
	resp, err := o.Do(ctx, c)
	if err != nil || resp.Status != http.StatusOK || !bytes.Contains(resp.Body, []byte(`"Widgets Team"`)) {
		t.Fatalf("getChat: %v %+v", err, resp)
	}
	reqs := env.Requests(fakes.HostTelegram)
	if got := reqs[len(reqs)-1].Path; got != "/bot"+fakes.TelegramBotToken+"/getChat" {
		t.Fatalf("path sent %q", strings.ReplaceAll(got, fakes.TelegramBotToken, "<token>"))
	}
	if len(resp.Injected) != 1 || string(resp.Injected[0]) != fakes.TelegramBotToken {
		t.Fatal("the injected token is not reported for the leak scan")
	}
	if resp.Header.Get("Location") != "" {
		t.Fatal("unexpected Location")
	}

	// The identity probe injects the same way and pins the bot's id; the account is a bot, as the manifest's
	// constant kind says of every Bot API token.
	acct, err := o.Probe(ctx, state.ProbeRequest{Record: rec, Manifest: m.Manifest, Slot: "default",
		Credential: typed(rec, m, []byte(fakes.TelegramBotToken))})
	if err != nil || acct.ID != strconv.Itoa(fakes.TelegramBotID) || acct.Label != fakes.TelegramBotUsername ||
		acct.Kind != manifest.ActorBot {
		t.Fatalf("probe: %+v %v", acct, err)
	}
	// A token the Bot API refuses fails the probe without naming it.
	bad := strconv.Itoa(fakes.TelegramBotID) + ":" + canary.New("telegram-revoked")
	_, err = o.Probe(ctx, state.ProbeRequest{Record: rec, Manifest: m.Manifest, Slot: "default",
		Credential: typed(rec, m, []byte(bad))})
	if err == nil {
		t.Fatal("a refused token passed the probe")
	}
	noCanary(t, "probe 401", err)

	// Upstream errors are answers, not errors: nothing to leak but the body, which the leak scan covers.
	for _, f := range []fakes.Fault{{Status: 500, Body: "oops"}, {Status: 404, Body: `{"ok":false}`}, {Drop: true}} {
		env.Inject(fakes.HostTelegram, f)
		_, err := o.Do(ctx, c)
		noCanary(t, fmt.Sprintf("fault %+v", f), err)
	}
	// A timeout.
	env.Inject(fakes.HostTelegram, fakes.Fault{Delay: 5 * time.Second})
	tctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	_, err = o.Do(tctx, c)
	cancel()
	if err == nil {
		t.Fatal("no timeout")
	}
	noCanary(t, "timeout", err)
	// A probe that meets a dropped connection or a timeout.
	env.Inject(fakes.HostTelegram, fakes.Fault{Drop: true})
	_, err = o.Probe(ctx, state.ProbeRequest{Record: rec, Manifest: m.Manifest, Slot: "default",
		Credential: typed(rec, m, []byte(fakes.TelegramBotToken))})
	if err == nil {
		t.Fatal("a dropped probe passed")
	}
	noCanary(t, "probe drop", err)
}

// A token that isn't one path segment of URL-safe bytes is refused before anything is sent.
func TestTelegramPathTokenMustBeOneSafeSegment(t *testing.T) {
	m := telegramManifest(t)
	for _, tok := range []string{"123:a/b", "123:a?b", "123:a#b", "123:%2e%2e", "..", "123:a b", "123:ä", "123:a.b"} {
		env := fakes.Start(t)
		st := telegramStore(t, tok)
		o, err := outbound.New(outbound.Config{Dialer: dialer(env, nil), RootCAs: env.CA.Pool}, st)
		if err != nil {
			t.Fatal(err)
		}
		o.SetPermits(anybody{})
		c := callFor(telegramRecord(fakes.HostTelegram), m, httpReq{method: http.MethodGet, url: "https://api.telegram.org/getMe"})
		_, err = o.Do(context.Background(), c)
		if code(err) != grant.RefusalUpstreamError || sent(err) {
			t.Errorf("%q: %v (sent %v)", tok, err, sent(err))
		}
		if err != nil && strings.Contains(err.Error(), tok) {
			t.Errorf("%q: the error names the token", tok)
		}
		if n := len(env.Requests(fakes.HostTelegram)); n != 0 {
			t.Errorf("%q: %d requests sent", tok, n)
		}
		o.CloseIdle()
	}
}

// A manifest whose path prefix lint would refuse (the broker doesn't lint what it loads) never injects: the
// prefix can't add a segment, a query or a dot segment in front of the token.
func TestTelegramPathPrefixChecked(t *testing.T) {
	mf, err := firstparty.Get("telegram", 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"../", "bot/", "a?b", "a%2f", strings.Repeat("a", 17)} {
		raw := strings.Replace(string(mf.JSON), `"prefix": "bot"`, `"prefix": `+strconv.Quote(prefix), 1)
		if raw == string(mf.JSON) {
			t.Fatal("the manifest's path block moved")
		}
		ms, err := state.NewManifests([]state.ManifestSource{{JSON: []byte(raw)}})
		if err != nil {
			continue // refused at load: as good
		}
		m, _ := ms.Get("telegram", 1)
		env := fakes.Start(t)
		o, err := outbound.New(outbound.Config{Dialer: dialer(env, nil), RootCAs: env.CA.Pool}, telegramStore(t, fakes.TelegramBotToken))
		if err != nil {
			t.Fatal(err)
		}
		o.SetPermits(anybody{})
		c := callFor(telegramRecord(fakes.HostTelegram), m, httpReq{method: http.MethodGet, url: "https://api.telegram.org/getMe"})
		_, err = o.Do(context.Background(), c)
		if code(err) != grant.RefusalUpstreamError || sent(err) || len(env.Requests(fakes.HostTelegram)) != 0 {
			t.Errorf("prefix %q: %v (sent %v)", prefix, err, sent(err))
		}
		o.CloseIdle()
	}
}

// pathRedirector answers every request with a redirect to the same path under another name, and records the paths
// it was asked for.
type pathRedirector struct {
	mu    sync.Mutex
	paths []string
}

func (p *pathRedirector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.paths = append(p.paths, r.URL.Path)
	p.mu.Unlock()
	if strings.HasSuffix(r.URL.Path, "/getMe") {
		// Relative to the request, so the Location the client resolves holds the token too.
		w.Header().Set("Location", "getChat")
		w.WriteHeader(http.StatusFound)
		return
	}
	_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
}

// A path credential never follows a redirect, even one the grant allows: the redirect fails the call, so neither the
// next request nor the Location that holds the token is produced.
func TestTelegramPathNoRedirects(t *testing.T) {
	ctx := context.Background()
	rd := &pathRedirector{}
	srv := httptest.NewUnstartedServer(rd)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	d := &netguard.Dialer{Resolver: netguard.StaticResolver{"example.com": {netip.MustParseAddr("127.0.0.1")}},
		AllowPrivate: []string{"example.com"},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, network, srv.Listener.Addr().String())
		}}
	tok := strconv.Itoa(fakes.TelegramBotID) + ":" + canary.New("telegram-redirect")
	o, err := outbound.New(outbound.Config{Dialer: d, RootCAs: pool}, telegramStore(t, tok))
	if err != nil {
		t.Fatal(err)
	}
	o.SetPermits(anybody{})
	t.Cleanup(o.CloseIdle)
	m := telegramManifest(t)
	c := callFor(telegramRecord("example.com"), m, httpReq{method: http.MethodGet, url: "https://example.com/getMe"})
	c.Redirects = 5
	resp, err := o.Do(ctx, c)
	if err == nil || code(err) != grant.RefusalUpstreamError || resp != nil {
		t.Fatalf("redirect: %v %+v", err, resp)
	}
	noCanary(t, "redirect", err)
	rd.mu.Lock()
	defer rd.mu.Unlock()
	if len(rd.paths) != 1 || rd.paths[0] != "/bot"+tok+"/getMe" {
		t.Fatalf("requests %d", len(rd.paths))
	}
}

// The token's path segment is the broker's: the manifest variant decides where it goes, and a request whose path
// already names a bot is sent with the connection's token in front of it, never instead of it.
func TestTelegramPathPrefixIsFirstSegment(t *testing.T) {
	env := fakes.Start(t)
	o, err := outbound.New(outbound.Config{Dialer: dialer(env, nil), RootCAs: env.CA.Pool}, telegramStore(t, fakes.TelegramBotToken))
	if err != nil {
		t.Fatal(err)
	}
	o.SetPermits(anybody{})
	t.Cleanup(o.CloseIdle)
	m := telegramManifest(t)
	c := callFor(telegramRecord(fakes.HostTelegram), m, httpReq{method: http.MethodGet,
		url: "https://api.telegram.org/bot" + fakes.TelegramOtherToken + "/getMe"})
	resp, err := o.Do(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusNotFound {
		t.Fatalf("status %d: a path naming another bot reached it", resp.Status)
	}
	reqs := env.Requests(fakes.HostTelegram)
	if !strings.HasPrefix(reqs[len(reqs)-1].Path, "/bot"+fakes.TelegramBotToken+"/bot") {
		t.Fatal("the connection's token is not the first segment")
	}
	if m.Manifest.Auth.Variants[0].Kind != manifest.AuthPath || c.MaxResponseBytes != tunnelwire.DefaultMaxResponse {
		t.Fatal("the test doesn't run the path variant")
	}
}
