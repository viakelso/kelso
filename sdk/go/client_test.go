package kelso

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/sdk/go/dpop"
)

// as is a small fake authorization and resource server. It checks only what these unit tests need; the CLI's tests
// validate every proof with an independent reference checker.
type as struct {
	t        *testing.T
	mu       sync.Mutex
	srv      *httptest.Server
	pending  int    // device polls answered authorization_pending before success
	slowDown bool   // answer slow_down once
	tokenTyp string // token_type to issue
	nonce    string // required DPoP nonce at the resource ("" = none)
	refresh  string // current valid refresh token
	used     map[string]bool
	access   map[string]bool
	refreshN atomic.Int32
	polls    int
	revoked  []string // hint:token of each revocation
	// onRefresh runs before a refresh is answered.
	onRefresh func()
	// failRevoke are tokens whose revocation fails.
	failRevoke map[string]bool
}

func newAS(t *testing.T) *as {
	a := &as{t: t, tokenTyp: "DPoP", used: map[string]bool{}, access: map[string]bool{}}
	a.srv = httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *as) issue(w http.ResponseWriter) {
	a.mu.Lock()
	n := len(a.access) + 1
	at := fmt.Sprintf("at-%d", n)
	rt := fmt.Sprintf("rt-%d", n)
	a.access[at] = true
	a.refresh = rt
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": at, "token_type": a.tokenTyp, "expires_in": 600, "refresh_token": rt})
}

func oauthErr(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func claims(t *testing.T, proof string) map[string]any {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Errorf("bad proof")
		return nil
	}
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c map[string]any
	_ = json.Unmarshal(b, &c)
	return c
}

func (a *as) serve(w http.ResponseWriter, r *http.Request) {
	// The gateway's CSRF check: every request names its client, and a POST without Authorization is refused
	// without it.
	if v := r.Header.Values(ClientHeader); len(v) != 1 || v[0] != DefaultClientName {
		a.t.Errorf("%s %s: %s = %q, want %q", r.Method, r.URL.Path, ClientHeader, v, DefaultClientName)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/oauth2/device_authorization":
		_ = r.ParseForm()
		if r.Form.Get("client_id") != DefaultClientID {
			oauthErr(w, "invalid_client")
			return
		}
		// As the gateway: kelso's clients bind their key from the start.
		if r.Header.Get("DPoP") == "" {
			oauthErr(w, "invalid_dpop_proof")
			return
		}
		if c := claims(a.t, r.Header.Get("DPoP")); c["htu"] != a.srv.URL+"/oauth2/device_authorization" || c["htm"] != http.MethodPost {
			a.t.Errorf("device authorization proof htu %v htm %v", c["htu"], c["htm"])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"agent_pairing": r.Form.Get("agent_name") != "", "device_code": "dc", "user_code": "ABCD-EFGH", "verification_uri": a.srv.URL + "/device", "expires_in": 600, "interval": 5})
	case "/oauth2/token":
		_ = r.ParseForm()
		if r.Header.Get("DPoP") == "" {
			oauthErr(w, "invalid_dpop_proof")
			return
		}
		if c := claims(a.t, r.Header.Get("DPoP")); c["ath"] != nil {
			a.t.Errorf("ath at the token endpoint")
		}
		switch r.Form.Get("grant_type") {
		case "urn:ietf:params:oauth:grant-type:device_code":
			a.mu.Lock()
			a.polls++
			slow := a.slowDown
			a.slowDown = false
			pend := a.polls <= a.pending
			a.mu.Unlock()
			if r.Form.Get("resource") != a.srv.URL+"/v1" {
				oauthErr(w, "invalid_target")
				return
			}
			switch {
			case slow:
				oauthErr(w, "slow_down")
			case pend:
				oauthErr(w, "authorization_pending")
			default:
				a.issue(w)
			}
		case "refresh_token":
			a.refreshN.Add(1)
			if a.onRefresh != nil {
				a.onRefresh()
			}
			a.mu.Lock()
			rt := r.Form.Get("refresh_token")
			ok := rt == a.refresh && !a.used[rt]
			a.used[rt] = true
			a.mu.Unlock()
			if rt == "rt-ended" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"session ended","code":"session_ended","can_pass":false}`))
				return
			}
			if !ok {
				oauthErr(w, "invalid_grant")
				return
			}
			a.issue(w)
		default:
			oauthErr(w, "unsupported_grant_type")
		}
	case "/oauth2/revoke":
		a.mu.Lock()
		_ = r.ParseForm()
		a.revoked = append(a.revoked, r.Form.Get("token_type_hint")+":"+r.Form.Get("token"))
		fail := a.failRevoke[r.Form.Get("token")]
		a.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	default:
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "DPoP ")
		a.mu.Lock()
		ok := a.access[auth]
		nonce := a.nonce
		a.mu.Unlock()
		c := claims(a.t, r.Header.Get("DPoP"))
		if nonce != "" && c["nonce"] != nonce {
			w.Header().Set("DPoP-Nonce", nonce)
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce", error_description="nonce, please"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if c["ath"] != dpop.ATH(auth) || c["htu"] != a.srv.URL+r.URL.Path {
			a.t.Errorf("bad proof claims %v", c)
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"type":"https://viakelso.com/errors/policy_denied","title":"Denied by policy","status":403,"code":"policy_denied","detail":"rule bots-never-write"}`))
	}
}

func newClient(t *testing.T, a *as, store TokenStore) *Client {
	k, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{BaseURL: a.srv.URL, Key: k, Tokens: store})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDeviceFlow(t *testing.T) {
	a := newAS(t)
	a.pending, a.slowDown = 2, true
	store := NewMemoryTokenStore(nil)
	c := newClient(t, a, store)
	da, err := c.StartDeviceAuthorization(t.Context(), "ops:read")
	if err != nil {
		t.Fatal(err)
	}
	var waits []time.Duration
	sleep := func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	if err := c.PollDeviceToken(t.Context(), da, sleep); err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 10 * time.Second} // slow_down, pending, success
	if fmt.Sprint(waits) != fmt.Sprint(want) {
		t.Fatalf("waits = %v, want %v (slow_down adds 5 s)", waits, want)
	}
	tok, _ := store.Load(t.Context())
	if tok.Refresh == "" || tok.Access[ResourceAPI].Token == "" {
		t.Fatalf("tokens = %+v", tok)
	}
}

func TestDeviceFlowRefusesBearer(t *testing.T) {
	a := newAS(t)
	a.tokenTyp = "Bearer"
	c := newClient(t, a, NewMemoryTokenStore(nil))
	da, _ := c.StartDeviceAuthorization(t.Context(), "")
	err := c.PollDeviceToken(t.Context(), da, func(context.Context, time.Duration) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "not DPoP-bound") {
		t.Fatalf("err = %v", err)
	}
}

func TestDeviceFlowDenied(t *testing.T) {
	for code, want := range map[string]error{"access_denied": ErrDeviceDenied, "expired_token": ErrDeviceExpired} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { oauthErr(w, code) }))
		k, _ := dpop.Generate()
		c, _ := New(Config{BaseURL: srv.URL, Key: k, Tokens: NewMemoryTokenStore(nil)})
		err := c.PollDeviceToken(t.Context(), &DeviceAuthorization{DeviceCode: "d", ExpiresIn: 60, Interval: 1}, func(context.Context, time.Duration) error { return nil })
		srv.Close()
		if !errors.Is(err, want) {
			t.Errorf("%s: err = %v", code, err)
		}
	}
}

func TestTransportNonceAndRefresh(t *testing.T) {
	a := newAS(t)
	a.nonce = "n-42"
	a.mu.Lock()
	a.refresh = "rt-0"
	a.mu.Unlock()
	// An access token the server doesn't know: the transport refreshes once and retries.
	store := NewMemoryTokenStore(&Tokens{Refresh: "rt-0", Access: map[string]AccessToken{ResourceAPI: {Token: "stale", Expiry: time.Now().Add(time.Hour)}}})
	c := newClient(t, a, store)
	resp, err := c.HTTPClient(ResourceAPI).Post(a.srv.URL+"/v1/connections/x/ops/github.issue.get", "application/json", strings.NewReader(`{"n":1}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	p := ParseProblem(resp)
	if p.Code != "policy_denied" || p.Detail != "rule bots-never-write" || p.Status != 403 {
		t.Fatalf("problem = %+v", p)
	}
	if n := a.refreshN.Load(); n != 1 {
		t.Fatalf("refreshes = %d", n)
	}
}

func TestConcurrentRefreshUsesTheTokenOnce(t *testing.T) {
	a := newAS(t)
	a.mu.Lock()
	a.refresh = "rt-0"
	a.mu.Unlock()
	store := NewMemoryTokenStore(&Tokens{Refresh: "rt-0"})
	// Several clients share one store, as several CLI processes share the token file.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := newClient(t, a, store)
			if _, err := c.accessToken(t.Context(), ResourceAPI, false); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := a.refreshN.Load(); n != 1 {
		t.Fatalf("refresh token used %d times; reuse would revoke the family", n)
	}
}

// A renewal that has begun is finished and saved when its request is cancelled: the gateway used the old token up. One that
// never gets an answer doesn't hold the caller for long, and a request that was cancelled before begins none.
func TestCancelledRequestFinishesItsRenewal(t *testing.T) {
	for name, c := range map[string]struct {
		tokens Tokens
		ask    func(ctx context.Context, c *Client)
		saved  func(*Tokens) string
	}{
		"login": {Tokens{Refresh: "rt-0"}, func(ctx context.Context, c *Client) { _, _ = c.accessToken(ctx, ResourceAPI, false) },
			func(t *Tokens) string { return t.Refresh }},
		"exchanged": {Tokens{Refresh: "rt-login", Exchanged: map[string]string{ResourceMCP: "rt-0"}},
			func(ctx context.Context, c *Client) { _, _ = c.accessToken(ctx, ResourceMCP, false) },
			func(t *Tokens) string { return t.Exchanged[ResourceMCP] }},
		"top": {Tokens{Refresh: "rt-login", TopRefresh: map[string]string{ResourceAPI: "rt-0"}},
			func(ctx context.Context, c *Client) { _, _ = c.refreshTop(ctx, ResourceAPI) },
			func(t *Tokens) string { return t.TopRefresh[ResourceAPI] }},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAS(t)
			a.refresh = "rt-0"
			ctx, cancel := context.WithCancel(t.Context())
			a.onRefresh = func() { cancel(); time.Sleep(50 * time.Millisecond) }
			store := NewMemoryTokenStore(&c.tokens)
			c.ask(ctx, newClient(t, a, store))
			got, err := store.Load(t.Context())
			if err != nil || c.saved(got) != "rt-1" {
				t.Fatalf("stored %+v, %v", got, err)
			}
			c.ask(ctx, newClient(t, a, NewMemoryTokenStore(&c.tokens)))
			if n := a.refreshN.Load(); n != 1 {
				t.Errorf("a request cancelled before sent a renewal: %d", n)
			}
		})
	}
	t.Run("no answer", func(t *testing.T) {
		a := newAS(t)
		ctx, cancel := context.WithCancel(t.Context())
		answer := make(chan struct{})
		defer close(answer)
		a.onRefresh = func() { cancel(); <-answer }
		c := newClient(t, a, NewMemoryTokenStore(&Tokens{Refresh: "rt-0"}))
		c.grace = 100 * time.Millisecond
		done := make(chan error, 1)
		go func() { _, err := c.accessToken(ctx, ResourceAPI, false); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Error("no error")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("waits for ever")
		}
	})
}

// A renewal that has no connection yet has used nothing up: whoever cancels does not wait for it, and it sends nothing.
func TestCancelledRequestStopsAnUnsentRenewal(t *testing.T) {
	for name, connects := range map[string]bool{"no connection": false, "a connection after the cancel": true} {
		t.Run(name, func(t *testing.T) {
			a := newAS(t)
			var sent atomic.Bool
			a.onRefresh = func() { sent.Store(true) }
			ctx, cancel := context.WithCancel(t.Context())
			end := make(chan struct{})
			defer close(end)
			c := newClient(t, a, NewMemoryTokenStore(&Tokens{Refresh: "rt-0"}))
			c.grace = time.Hour
			c.oauth.Transport = &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
					cancel()
					if !connects {
						<-end
						return nil, errors.New("no connection")
					}
					return (&net.Dialer{}).DialContext(context.Background(), network, addr)
				},
			}
			done := make(chan error, 1)
			go func() { _, err := c.accessToken(ctx, ResourceAPI, false); done <- err }()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("err = %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("waits although nothing was sent")
			}
			if sent.Load() {
				t.Error("the token was sent after the cancel")
			}
		})
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A cancel that comes while the token is being sent cuts nothing off: the gateway may have it already. The same goes for
// the body that the HTTP client takes when it repeats a request on a new connection.
func TestCancelWhileTheTokenIsSent(t *testing.T) {
	for name, repeated := range map[string]bool{"first body": false, "repeated body": true} {
		t.Run(name, func(t *testing.T) {
			a := newAS(t)
			a.refresh = "rt-0"
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			store := NewMemoryTokenStore(&Tokens{Refresh: "rt-0"})
			c := newClient(t, a, store)
			c.oauth.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				body := r.Body
				if repeated {
					var err error
					if body, err = r.GetBody(); err != nil {
						return nil, err
					}
				}
				first := make([]byte, 1)
				if _, err := io.ReadFull(body, first); err != nil {
					return nil, err
				}
				cancel()
				time.Sleep(50 * time.Millisecond) // for what the cancel sets off
				rest, err := io.ReadAll(body)
				if err != nil {
					return nil, err
				}
				r = r.Clone(r.Context())
				r.Body = io.NopCloser(bytes.NewReader(append(first, rest...)))
				return a.srv.Client().Transport.RoundTrip(r)
			})
			_, err := c.accessToken(ctx, ResourceAPI, false)
			if got, lerr := store.Load(t.Context()); lerr != nil || got.Refresh != "rt-1" {
				t.Fatalf("stored %+v, %v; the renewal: %v", got, lerr, err)
			}
		})
	}
}

// An answer that only asks for a nonce has used nothing up. So after a cancel meanwhile, the token isn't sent again.
func TestCancelBeforeTheNonceSendsNoToken(t *testing.T) {
	a := newAS(t)
	a.refresh = "rt-0"
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := newClient(t, a, NewMemoryTokenStore(&Tokens{Refresh: "rt-0"}))
	asked := false
	c.oauth.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if asked {
			return a.srv.Client().Transport.RoundTrip(r)
		}
		asked = true
		if _, err := io.ReadAll(r.Body); err != nil {
			return nil, err
		}
		cancel()
		time.Sleep(50 * time.Millisecond) // for what the cancel sets off
		w := httptest.NewRecorder()
		w.Header().Set("DPoP-Nonce", "n-1")
		oauthErr(w, "use_dpop_nonce")
		return w.Result(), nil
	})
	if _, err := c.accessToken(ctx, ResourceAPI, false); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	if n := a.refreshN.Load(); !asked || n != 0 {
		t.Errorf("asked %v, then the token was sent %d times", asked, n)
	}
}

func TestRefusedRefreshMeansSignedOut(t *testing.T) {
	a := newAS(t)
	c := newClient(t, a, NewMemoryTokenStore(&Tokens{Refresh: "rt-unknown"}))
	if _, err := c.accessToken(t.Context(), ResourceAPI, false); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("err = %v", err)
	}
	c2 := newClient(t, a, NewMemoryTokenStore(nil))
	if _, err := c2.accessToken(t.Context(), ResourceAPI, false); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("err = %v", err)
	}
}

// Signing in again is no help to a client whose work session is over, so it learns that apart. Code that knows only
// ErrSignedOut still takes it for that.
func TestEndedSessionIsToldApart(t *testing.T) {
	a := newAS(t)
	c := newClient(t, a, NewMemoryTokenStore(&Tokens{Refresh: "rt-ended"}))
	if _, err := c.accessToken(t.Context(), ResourceAPI, false); !errors.Is(err, ErrSessionEnded) || !errors.Is(err, ErrSignedOut) {
		t.Fatalf("err = %v", err)
	}
	c = newClient(t, a, NewMemoryTokenStore(&Tokens{Refresh: "rt-unknown"}))
	if _, err := c.accessToken(t.Context(), ResourceAPI, false); errors.Is(err, ErrSessionEnded) {
		t.Fatalf("err = %v", err)
	}
}

func TestNewRefusesPlainHTTPToRemoteHosts(t *testing.T) {
	k, _ := dpop.Generate()
	for _, u := range []string{"http://kelso.example.org", "ftp://x", "https://g.example/?q=1", "notaurl"} {
		if _, err := New(Config{BaseURL: u, Key: k}); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	for _, u := range []string{"http://127.0.0.1:8080", "https://g.example/prefix/"} {
		if _, err := New(Config{BaseURL: u, Key: k}); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestClientName(t *testing.T) {
	k, _ := dpop.Generate()
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"", true}, {"cli", true}, {"sdk-go", true}, {"a" + strings.Repeat("b", 31), true},
		{"a" + strings.Repeat("b", 32), false}, {"Cli", false}, {"1cli", false}, {"cli\r\nx: y", false}, {"-", false},
	} {
		_, err := New(Config{BaseURL: "https://g.example", Key: k, ClientName: tc.name})
		if (err == nil) != tc.ok {
			t.Errorf("ClientName %q: err = %v, want ok = %v", tc.name, err, tc.ok)
		}
	}
}

func TestRevoke(t *testing.T) {
	a := newAS(t)
	store := NewMemoryTokenStore(&Tokens{Refresh: "rt-1", Top: map[string]AccessToken{ResourceAPI: {Token: "top-1"}}})
	c := newClient(t, a, store)
	if err := c.Revoke(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(a.revoked, " "); got != "access_token:top-1 refresh_token:rt-1" {
		t.Fatalf("revoked: %s", got)
	}
	if _, err := store.Load(t.Context()); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("store not cleared: %v", err)
	}
	// The families exchanged from this one for other resources end too (a child profile's /mcp family).
	a = newAS(t)
	store = NewMemoryTokenStore(&Tokens{Refresh: "rt-1", Exchanged: map[string]string{ResourceMCP: "mcp-rt-1"}})
	if err := newClient(t, a, store).Revoke(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(a.revoked, " "); got != "refresh_token:mcp-rt-1 refresh_token:rt-1" {
		t.Fatalf("revoked: %s", got)
	}
	// A top token that can't be revoked doesn't keep the device's refresh token from being revoked.
	a = newAS(t)
	a.failRevoke = map[string]bool{"top-a": true}
	store = NewMemoryTokenStore(&Tokens{Refresh: "rt-1", Top: map[string]AccessToken{ResourceAPI: {Token: "top-a"}, ResourceMCP: {Token: "top-b"}}})
	err := newClient(t, a, store).Revoke(t.Context())
	if err == nil || !strings.Contains(err.Error(), "top-level token") {
		t.Fatalf("a failed revocation: %v", err)
	}
	if got := strings.Join(a.revoked, " "); !strings.Contains(got, "access_token:top-b") || !strings.HasSuffix(got, "refresh_token:rt-1") {
		t.Fatalf("revoked after a failure: %s", got)
	}
}

func TestProblemWithoutBody(t *testing.T) {
	for status, code := range map[int]string{400: "invalid_input", 401: "unauthenticated", 404: "not_found", 409: "conflict", 429: "rate_limited", 502: "upstream_error", 503: "transient", 500: "internal"} {
		rec := httptest.NewRecorder()
		rec.Header().Set("Retry-After", "7")
		rec.WriteHeader(status)
		_, _ = rec.WriteString("<html>proxy error</html>")
		p := ParseProblem(rec.Result())
		if p.Code != code || p.Status != status || p.RetryAfter == nil || *p.RetryAfter != 7 {
			t.Errorf("%d: %+v", status, p)
		}
	}
}

func TestDPoPErrorParsing(t *testing.T) {
	for v, want := range map[string]string{
		`DPoP error="use_dpop_nonce", error_description="a, b"`: "use_dpop_nonce",
		`DPoP algs="ES256", error="invalid_token"`:              "invalid_token",
		`Bearer realm="x", error="invalid_token"`:               "invalid_token",
		`Basic realm="x"`: "",
	} {
		h := http.Header{}
		h.Set("WWW-Authenticate", v)
		if got := dpopError(h); got != want {
			t.Errorf("%s: %q", v, got)
		}
	}
}

// TestOAuthDoesNotFollowRedirects: a 307 from the token endpoint must not resend the refresh token elsewhere.
func TestOAuthDoesNotFollowRedirects(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("refresh_token") != "" {
			leaked.Store(true)
		}
	}))
	defer other.Close()
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect) //nolint:gosec // G710: the test's own redirect
	}))
	defer gw.Close()
	k, _ := dpop.Generate()
	c, err := New(Config{BaseURL: gw.URL, Key: k, Tokens: NewMemoryTokenStore(&Tokens{Refresh: "rt-1"})})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.HTTPClient(ResourceAPI).Get(gw.URL + "/v1/me")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("a refresh answered by a redirect succeeded")
	}
	if leaked.Load() {
		t.Fatal("the refresh token followed the redirect")
	}
}

// TestTransportStaysOnTheGateway: the token and proofs are never attached to a request for another origin.
func TestTransportStaysOnTheGateway(t *testing.T) {
	a := newAS(t)
	var got atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got.Store(true) }))
	defer other.Close()
	c := newClient(t, a, NewMemoryTokenStore(&Tokens{Refresh: "rt-1"}))
	resp, err := c.HTTPClient(ResourceAPI).Get(other.URL + "/v1/me")
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrOtherOrigin) || got.Load() {
		t.Fatalf("err %v, reached %v", err, got.Load())
	}
}
