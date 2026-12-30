package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	kelsosdk "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"
	"viakelso.com/kelso/sdk/go/events"
)

// An open event stream ends when the access it was opened with does, and gives nothing after that.
func TestEventStreamEndsWithItsAccess(t *testing.T) {
	home, _, _ := newSides(t)
	bg, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = home.events.Run(bg) }()
	t.Cleanup(func() { stop(); <-done })
	srv := httptest.NewServer(home.handler)
	t.Cleanup(srv.Close)

	pk := newProofKey(t)
	setStatus := func(s string) {
		if err := home.st.WithWorkspace(t.Context(), home.cfg.Workspace, func(q *store.Queries) error {
			_, err := q.TeamSetUserStatus(t.Context(), s, time.Now(), string(home.cfg.Workspace), string(home.ownerID))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		cookie bool
		late   bool // an event is queued right after; without one only the signal ends the stream before the next check
		end    func(p core.Principal)
		code   string
	}{
		"token revoked": {code: "unauthenticated", end: func(p core.Principal) {
			if err := home.tokens.RevokeFamily(t.Context(), p.Workspace, p.Family, "test"); err != nil {
				t.Fatal(err)
			}
		}},
		"signed out": {cookie: true, code: "unauthenticated", end: func(p core.Principal) {
			if err := home.authn.SignOut(t.Context(), p, false); err != nil {
				t.Fatal(err)
			}
		}},
		"user disabled": {code: "user_disabled", end: func(core.Principal) { setStatus("disabled") }},
		"token revoked, then an event": {late: true, code: "unauthenticated", end: func(p core.Principal) {
			if err := home.tokens.RevokeFamily(t.Context(), p.Workspace, p.Family, "test"); err != nil {
				t.Fatal(err)
			}
		}},
		"signed out, then an event": {cookie: true, late: true, code: "unauthenticated", end: func(p core.Principal) {
			if err := home.authn.SignOut(t.Context(), p, false); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			defer setStatus("active")
			var auth func(*http.Request)
			var p core.Principal
			if c.cookie {
				ck := home.cookie()
				auth = func(r *http.Request) { browser(r); r.Header.Set("Cookie", ck) }
				r := httptest.NewRequest(http.MethodGet, gwOrigin+"/v1/me", nil)
				auth(r)
				var err error
				if p, err = home.authn.Authenticate(t.Context(), r); err != nil {
					t.Fatal(err)
				}
			} else {
				tr, err := deviceLogin(t, home, pk)
				if err != nil {
					t.Fatal(err)
				}
				proof := func(method, path string) string {
					nonce, err := home.tokens.DPoPNonce(t.Context(), home.cfg.Workspace)
					if err != nil {
						t.Fatal(err)
					}
					return pk.proof(t, method, gwOrigin+path, nonce, tr.AccessToken)
				}
				auth = func(r *http.Request) {
					r.Header.Set("Authorization", "DPoP "+tr.AccessToken)
					r.Header.Set("DPoP", proof(r.Method, r.URL.Path))
				}
				if p, err = home.tokens.VerifyAccess(t.Context(), core.AccessRequest{Token: tr.AccessToken, Scheme: "DPoP",
					DPoP: proof(http.MethodGet, "/v1/me"), Method: http.MethodGet, URL: gwOrigin + "/v1/me", Resource: "/v1"}); err != nil {
					t.Fatal(err)
				}
			}
			r := httptest.NewRequest(http.MethodPost, gwOrigin+"/v1/subscriptions", strings.NewReader(`{"system_types":["watch.paused"]}`))
			r.Header.Set("Content-Type", "application/json")
			auth(r)
			a := home.serve(r)
			var sub struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(a.body, &sub); err != nil || a.code != http.StatusCreated {
				t.Fatalf("subscription: %d %s", a.code, a.body)
			}
			event := func() string {
				t.Helper()
				id := ids.New(ids.PrefixWatch)
				if err := home.events.System(t.Context(), p.Workspace, core.Audience{Root: p.Root()}, "watch.paused", id, nil); err != nil {
					t.Fatal(err)
				}
				return id
			}
			// Shorter than the interval between two checks: a quiet stream ends in time by the signal only.
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/subscriptions/"+sub.ID+"/stream", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = strings.TrimPrefix(gwOrigin, "https://")
			auth(req)
			res, err := srv.Client().Do(req) // #nosec G704 -- the test's own server
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = res.Body.Close() }()
			if res.StatusCode != http.StatusOK {
				b, _ := io.ReadAll(res.Body)
				t.Fatalf("stream: %d %s", res.StatusCode, b)
			}
			lines := bufio.NewReader(res.Body)
			// until reads up to a line with want; it reports whether one came before the stream ended.
			until := func(want string) (seen string, ok bool) {
				t.Helper()
				for {
					l, err := lines.ReadString('\n')
					seen += l
					switch {
					case strings.Contains(l, want):
						return seen, true
					case errors.Is(err, io.EOF):
						return seen, false
					case err != nil:
						t.Fatalf("the stream didn't end: %v\n%s", err, seen)
					}
				}
			}
			for range 2 {
				if got, ok := until(event()); !ok {
					t.Fatalf("the stream ended before its access: %s", got)
				}
			}
			c.end(p)
			late := "an event"
			if c.late {
				late = event()
			}
			got, ok := until(late)
			if ok {
				t.Fatalf("an event after the access ended: %s", got)
			}
			if !strings.Contains(got, "event: error\n") || !strings.Contains(got, `"code":"`+c.code+`"`) {
				t.Fatalf("the stream ended with %q", got)
			}
		})
	}
}

// A 401 calls a token invalid once the token ended, also in the middle of a long-poll, and not while it is good.
func TestOnlyAnEndedTokenIsCalledInvalid(t *testing.T) {
	home, _, _ := newSides(t)
	bg, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = home.events.Run(bg) }()
	t.Cleanup(func() { stop(); <-done })
	pk := newProofKey(t)
	tr, err := deviceLogin(t, home, pk)
	if err != nil {
		t.Fatal(err)
	}
	proof := func(method, path string) string {
		nonce, err := home.tokens.DPoPNonce(t.Context(), home.cfg.Workspace)
		if err != nil {
			t.Fatal(err)
		}
		return pk.proof(t, method, gwOrigin+path, nonce, tr.AccessToken)
	}
	send := func(method, path, query, body string) answer {
		r := httptest.NewRequest(method, gwOrigin+path+query, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "DPoP "+tr.AccessToken)
		r.Header.Set("DPoP", proof(method, path))
		return home.serve(r)
	}
	p, err := home.tokens.VerifyAccess(t.Context(), core.AccessRequest{Token: tr.AccessToken, Scheme: "DPoP",
		DPoP: proof(http.MethodGet, "/v1/me"), Method: http.MethodGet, URL: gwOrigin + "/v1/me", Resource: "/v1"})
	if err != nil {
		t.Fatal(err)
	}
	check := func(what string, a answer, want bool) {
		t.Helper()
		h := a.header.Get("WWW-Authenticate")
		if a.code != http.StatusUnauthorized || strings.Contains(h, `error="invalid_token"`) != want {
			t.Errorf("%s: %d %q %s, want invalid_token: %v", what, a.code, h, a.body, want)
		}
	}
	check("a web session is needed", send(http.MethodPost, "/v1/me/passkeys/options", "", "{}"), false)
	a := send(http.MethodPost, "/v1/subscriptions", "", `{"system_types":["watch.paused"]}`)
	var sub struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(a.body, &sub); err != nil || a.code != http.StatusCreated {
		t.Fatalf("subscription: %d %s", a.code, a.body)
	}
	revoked := make(chan error, 1)
	time.AfterFunc(500*time.Millisecond, func() {
		revoked <- home.tokens.RevokeFamily(context.WithoutCancel(t.Context()), p.Workspace, p.Family, "test")
	})
	check("revoked during a long-poll", send(http.MethodGet, "/v1/subscriptions/"+sub.ID+"/events", "?wait=20", ""), true)
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
	check("revoked", send(http.MethodGet, "/v1/me", "", ""), true)
}

// deviceLogin signs a device of the side's owner in and returns its tokens.
func deviceLogin(t *testing.T, s *side, pk proofKey) (core.TokenResult, error) {
	t.Helper()
	ctx, wsp := t.Context(), s.cfg.Workspace
	proof := func(path string) string {
		nonce, err := s.tokens.DPoPNonce(ctx, wsp)
		if err != nil {
			t.Fatal(err)
		}
		return pk.proof(t, http.MethodPost, gwOrigin+path, nonce)
	}
	g, err := s.tokens.DeviceAuthorization(ctx, wsp, core.DeviceAuthorizationRequest{ClientID: "kelso-cli", Scope: cliScopes,
		DPoP: proof("/oauth2/device_authorization"), Method: http.MethodPost, URL: gwOrigin + "/oauth2/device_authorization",
		ClientAddr: "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	uid, code := string(s.ownerID), tokens.NormalizeUserCode(g.UserCode)
	if err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error { // what a confirmed approval stores
		_, err := q.DecideDeviceAuthorization(ctx, store.DecideDeviceAuthorizationParams{Status: "approved", UserID: &uid,
			DeviceName: "laptop", WorkspaceID: string(wsp), UserCode: code, Now: time.Now()})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return s.tokens.Token(ctx, wsp, core.TokenRequest{GrantType: tokens.GrantDeviceCode, ClientID: "kelso-cli",
		DeviceCode: g.DeviceCode, DPoP: proof("/oauth2/token"), Method: http.MethodPost, URL: gwOrigin + "/oauth2/token"})
}

// memTokens is the token store of an SDK client.
type memTokens struct {
	mu sync.Mutex
	t  kelsosdk.Tokens
}

func (m *memTokens) Load(context.Context) (*kelsosdk.Tokens, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.t
	return &t, nil
}

func (m *memTokens) Update(_ context.Context, fn func(*kelsosdk.Tokens) (*kelsosdk.Tokens, error)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.t
	next, err := fn(&cur)
	if next != nil {
		m.t = *next
	}
	return err
}

// toServer sends the requests for the gateway's origin to a test server and counts the access tokens they carry.
type toServer struct {
	url *url.URL
	rt  http.RoundTripper

	mu     sync.Mutex
	tokens map[string]bool
}

func (s *toServer) RoundTrip(r *http.Request) (*http.Response, error) {
	if a := r.Header.Get("Authorization"); a != "" {
		s.mu.Lock()
		s.tokens[a] = true
		s.mu.Unlock()
	}
	r = r.Clone(r.Context())
	r.Host = r.URL.Host
	r.URL.Scheme, r.URL.Host = s.url.Scheme, s.url.Host
	return s.rt.RoundTrip(r)
}

// A consumer of the SDK outlives its access tokens: the stream or long-poll ends with each, the client gets a new one, and
// no event is lost or comes twice. So does one whose clock is behind and calls an expired token good.
func TestConsumerOutlivesItsAccessTokens(t *testing.T) {
	const life = 2 * time.Second
	home, _, _ := newSides(t, func(f *serveFlags) { f.accessTTL = life })
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = home.events.Run(ctx) }()
	defer func() { cancel(); <-done }()
	srv := httptest.NewServer(home.handler)
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	type consumer struct {
		name   string
		mode   events.Mode
		behind time.Duration
		rt     *toServer
		got    chan string
		ran    chan error
	}
	consumers := []*consumer{
		{name: "stream", mode: events.Stream},
		{name: "long-poll", mode: events.LongPoll},
		{name: "stream, a clock behind", mode: events.Stream, behind: 40 * time.Second},
		{name: "long-poll, a clock behind", mode: events.LongPoll, behind: 40 * time.Second},
	}
	for _, c := range consumers {
		pk := newProofKey(t)
		key, err := dpop.FromSigner(pk.priv)
		if err != nil {
			t.Fatal(err)
		}
		tr, err := deviceLogin(t, home, pk)
		if err != nil {
			t.Fatal(err)
		}
		c.rt = &toServer{url: target, rt: srv.Client().Transport, tokens: map[string]bool{}}
		cl, err := kelsosdk.New(kelsosdk.Config{BaseURL: gwOrigin, HTTPClient: &http.Client{Transport: c.rt}, Key: key,
			Now:    func() time.Time { return time.Now().Add(-c.behind) },
			Tokens: &memTokens{t: kelsosdk.Tokens{Refresh: tr.RefreshToken}}})
		if err != nil {
			t.Fatal(err)
		}
		created, err := cl.API().CreateSubscriptionWithBodyWithResponse(ctx, nil, "application/json",
			strings.NewReader(`{"system_types":["watch.paused"]}`))
		if err != nil || created.JSON201 == nil {
			t.Fatalf("%s: subscription: %v", c.name, err)
		}
		cons, err := events.NewFromClient(cl, created.JSON201.Id, events.Options{Mode: c.mode, Wait: 30 * time.Second,
			AckInterval: 50 * time.Millisecond, MinBackoff: 10 * time.Millisecond, MaxBackoff: 100 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		c.got, c.ran = make(chan string, 64), make(chan error, 1)
		go func() {
			c.ran <- cons.Run(ctx, func(_ context.Context, e events.Event) error { c.got <- string(e.Raw); return nil })
		}()
	}
	// The first two while a token is good, the others after it expired with nothing else to wake the reader.
	for i, pause := range []time.Duration{0, 0, life + 500*time.Millisecond, life + 500*time.Millisecond} {
		time.Sleep(pause)
		id := ids.New(ids.PrefixWatch)
		if err := home.events.System(ctx, home.cfg.Workspace, core.Audience{Root: core.PrincipalID(home.ownerID)},
			"watch.paused", id, nil); err != nil {
			t.Fatal(err)
		}
		for _, c := range consumers {
			select {
			case e := <-c.got:
				if !strings.Contains(e, id) {
					t.Fatalf("%s: event %d: got %s, want %s", c.name, i, e, id)
				}
			case err := <-c.ran:
				t.Fatalf("%s: event %d: the consumer ended: %v", c.name, i, err)
			case <-ctx.Done():
				t.Fatalf("%s: event %d didn't come", c.name, i)
			}
		}
	}
	cancel()
	for _, c := range consumers {
		if err := <-c.ran; !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: the consumer ended: %v", c.name, err)
		}
		if len(c.got) != 0 {
			t.Fatalf("%s: an event came again: %s", c.name, <-c.got)
		}
		c.rt.mu.Lock()
		n := len(c.rt.tokens)
		c.rt.mu.Unlock()
		if n < 3 {
			t.Fatalf("%s: %d access tokens in more than two lives", c.name, n)
		}
	}
}

// An MCP listen stream ends with the access token it was opened with, and at once when that is revoked.
func TestListenStreamEndsWithItsAccess(t *testing.T) {
	const life = 3 * time.Second
	home, _, _ := newSides(t, func(f *serveFlags) { f.accessTTL = life })
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = home.events.Run(ctx) }()
	defer func() { cancel(); <-done }()
	srv := httptest.NewServer(home.handler)
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	pk := newProofKey(t)
	key, err := dpop.FromSigner(pk.priv)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := deviceLogin(t, home, pk)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := kelsosdk.New(kelsosdk.Config{BaseURL: gwOrigin, Key: key, Tokens: &memTokens{t: kelsosdk.Tokens{Refresh: tr.RefreshToken}},
		HTTPClient: &http.Client{Transport: &toServer{url: target, rt: srv.Client().Transport, tokens: map[string]bool{}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, revoke := range []bool{false, true} { // the second ends the login
		name := map[bool]string{false: "expired", true: "revoked"}[revoke]
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, gwOrigin+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":9,`+
			`"method":"subscriptions/listen","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"`+mcpserver.Revision+`",`+
			`"io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}},`+
			`"notifications":{"toolsListChanged":true}}}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Protocol-Version", mcpserver.Revision)
		req.Header.Set("Mcp-Method", "subscriptions/listen")
		start := time.Now()
		res, err := cl.HTTPClient(kelsosdk.ResourceMCP).Do(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		br := bufio.NewReader(res.Body)
		for l := ""; res.StatusCode == http.StatusOK && !strings.Contains(l, "acknowledged"); {
			if l, err = br.ReadString('\n'); err != nil {
				t.Fatalf("%s: before the acknowledgement: %v", name, err)
			}
		}
		if revoke {
			if err := home.st.WithWorkspace(ctx, home.cfg.Workspace, func(q *store.Queries) error {
				_, err := q.TeamSetUserStatus(ctx, "disabled", time.Now(), string(home.cfg.Workspace), string(home.ownerID))
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		rest, err := io.ReadAll(br)
		_ = res.Body.Close()
		took := time.Since(start)
		if err != nil || res.StatusCode != http.StatusOK || !strings.Contains(string(rest), `"result"`) {
			t.Fatalf("%s: %d after %v: %v %s", name, res.StatusCode, took, err, rest)
		}
		if !revoke && (took < life-2*time.Second || took > life+5*time.Second) || revoke && took > life-time.Second {
			t.Fatalf("%s: the stream took %v, a token lives %v", name, took, life)
		}
	}
}
