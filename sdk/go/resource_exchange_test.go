package kelso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/sdk/go/dpop"
)

// TestResourceExchange (05 Resource exchange): a /v1 login asked for a /mcp token gets invalid_target on refresh, so
// the client exchanges its /v1 token (proof by its key, ath over it, no actor) and keeps the /mcp family's refresh
// token; later /mcp tokens come from that family, and when it ends the client exchanges again.
func TestResourceExchange(t *testing.T) {
	device, _ := dpop.Generate()
	var (
		mu        sync.Mutex
		exchanges int
		mcpRT     = map[string]bool{} // live /mcp refresh tokens
		n         int
		srv       *httptest.Server
	)
	issue := func(w http.ResponseWriter, prefix string) string {
		n++
		rt := fmt.Sprintf("%s-rt-%d", prefix, n)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("%s-at-%d", prefix, n), "token_type": "DPoP", "expires_in": 600, "refresh_token": rt})
		return rt
	}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = r.ParseForm()
		f := r.PostForm
		switch {
		case f.Get("grant_type") == "refresh_token" && f.Get("refresh_token") == "login-rt":
			if f.Get("resource") != srv.URL+"/v1" {
				oauthErr(w, "invalid_target")
				return
			}
			issue(w, "v1")
		case f.Get("grant_type") == "refresh_token" && mcpRT[f.Get("refresh_token")] && f.Get("resource") == srv.URL+"/mcp":
			delete(mcpRT, f.Get("refresh_token"))
			mcpRT[issue(w, "mcp")] = true
		case f.Get("grant_type") == "refresh_token":
			oauthErr(w, "invalid_grant")
		case f.Get("grant_type") == GrantTokenExchange:
			pc := jwtPart(t, r.Header.Get("DPoP"), 1)
			ph := jwtPart(t, r.Header.Get("DPoP"), 0)
			if f.Get("subject_token") != "v1-at" || f.Get("actor_token") != "" || f.Get("resource") != srv.URL+"/mcp" ||
				pc["ath"] != dpop.ATH("v1-at") || jwkThumbprint(t, ph) != device.Thumbprint() {
				t.Errorf("exchange %v %v", f, pc)
				oauthErr(w, "invalid_request")
				return
			}
			exchanges++
			mcpRT[issue(w, "mcp")] = true
		default:
			oauthErr(w, "unsupported_grant_type")
		}
	}))
	defer srv.Close()
	now := time.Now()
	store := NewMemoryTokenStore(&Tokens{Refresh: "login-rt", Access: map[string]AccessToken{
		ResourceAPI: {Token: "v1-at", Type: "DPoP", Expiry: now.Add(time.Hour)}}})
	clock := now
	c, err := New(Config{BaseURL: srv.URL, Key: device, Tokens: store, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	at, err := c.accessToken(ctx, ResourceMCP, false)
	if err != nil || at.Token != "mcp-at-1" || exchanges != 1 {
		t.Fatalf("%+v %v (exchanges %d)", at, err, exchanges)
	}
	tok, _ := store.Load(ctx)
	if tok.Refresh != "login-rt" || tok.Exchanged[ResourceMCP] != "mcp-rt-1" || tok.Access[ResourceMCP].Token != "mcp-at-1" {
		t.Fatalf("stored %+v", tok)
	}
	// Cached, then refreshed from the /mcp family, not exchanged again.
	if at, _ := c.accessToken(ctx, ResourceMCP, false); at.Token != "mcp-at-1" {
		t.Fatal(at)
	}
	if at, err := c.accessToken(ctx, ResourceMCP, true); err != nil || at.Token != "mcp-at-2" || exchanges != 1 {
		t.Fatalf("%+v %v (exchanges %d)", at, err, exchanges)
	}
	if tok, _ := store.Load(ctx); tok.Exchanged[ResourceMCP] != "mcp-rt-2" {
		t.Fatalf("stored %+v", tok)
	}
	// The /mcp family ends: the next refresh is refused and the client exchanges again.
	mu.Lock()
	clear(mcpRT)
	mu.Unlock()
	if at, err := c.accessToken(ctx, ResourceMCP, true); err != nil || at.Token != "mcp-at-3" || exchanges != 2 {
		t.Fatalf("%+v %v (exchanges %d)", at, err, exchanges)
	}
	// The login itself is gone: signed out, whatever the resource.
	if err := store.Update(ctx, func(*Tokens) (*Tokens, error) { return &Tokens{Refresh: "gone"}, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := c.accessToken(ctx, ResourceMCP, true); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("after logout: %v", err)
	}
}

// upkeep is a gateway that renews login-rt and mcp-rt as the test says, and a store with a login of both.
type upkeep struct {
	t       *testing.T
	mu      sync.Mutex
	now     time.Time
	answers []string // to the login's renewals, in order; any other is an error
	mcp     int
	srv     *httptest.Server
	key     *dpop.Key
	store   TokenStore
	told    []error
	hang    chan struct{} // "hang" answers once it is closed
	arrived chan struct{}
}

func newUpkeep(t *testing.T, age time.Duration, answers ...string) *upkeep {
	u := &upkeep{t: t, now: time.Now(), answers: answers, hang: make(chan struct{}), arrived: make(chan struct{}, 1)}
	u.key, _ = dpop.Generate()
	u.srv = httptest.NewServer(http.HandlerFunc(u.serve))
	t.Cleanup(u.srv.Close)
	u.store = NewMemoryTokenStore(&Tokens{Refresh: "login-rt", Exchanged: map[string]string{ResourceMCP: "mcp-rt"},
		Access: map[string]AccessToken{
			ResourceAPI: {Token: "v1-at", Type: "DPoP", Expiry: u.now.Add(-age)},
			ResourceMCP: {Token: "mcp-at", Type: "DPoP", Expiry: u.now.Add(-time.Minute)}}})
	return u
}

func (u *upkeep) serve(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	_ = r.ParseForm()
	if r.URL.Path == "/oauth2/revoke" {
		return
	}
	answer := func(at, rt string) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": at, "token_type": "DPoP", "expires_in": 600, "refresh_token": rt})
	}
	rt := r.PostForm.Get("refresh_token")
	if rt == "mcp-rt" {
		u.mcp++
		answer(fmt.Sprintf("mcp-at-%d", u.mcp), "mcp-rt")
		return
	}
	if len(u.answers) == 0 || rt != "login-rt" {
		u.t.Errorf("a renewal of %q was sent", rt)
		oauthErr(w, "invalid_grant")
		return
	}
	next := u.answers[0]
	u.answers = u.answers[1:]
	switch next {
	case "ok":
		answer("v1-at-2", "login-rt-2")
	case "hang":
		u.mu.Unlock()
		u.arrived <- struct{}{}
		<-u.hang
		u.mu.Lock()
		answer("v1-at-2", "login-rt-2")
	case "lost":
		panic(http.ErrAbortHandler)
	case "502":
		w.WriteHeader(http.StatusBadGateway)
	default:
		oauthErr(w, next)
	}
}

// client is a new process on the same store.
func (u *upkeep) client() *Client {
	u.t.Helper()
	c, err := New(Config{BaseURL: u.srv.URL, Key: u.key, Tokens: u.store, Now: func() time.Time { return u.now }})
	if err != nil {
		u.t.Fatal(err)
	}
	c.KeepLogin(func(err error) { u.told = append(u.told, err) })
	return c
}

// idle waits for the upkeep that is running, and reports whether there was one.
func (c *Client) idle() bool {
	c.mu.Lock()
	running := c.keeping
	c.mu.Unlock()
	if running != nil {
		<-running
	}
	return running != nil
}

// renewMCP lets the /mcp token run out and gets the next, which must always work, and waits for the upkeep.
func (u *upkeep) renewMCP(c *Client) {
	u.t.Helper()
	u.requestMCP(c)
	c.idle()
}

func (u *upkeep) requestMCP(c *Client) {
	u.t.Helper()
	u.now = u.now.Add(10 * time.Minute)
	n := u.mcp
	if at, err := c.accessToken(u.t.Context(), ResourceMCP, false); err != nil || at.Token != fmt.Sprintf("mcp-at-%d", n+1) {
		u.t.Fatalf("%+v %v", at, err)
	}
}

func (u *upkeep) stored() *Tokens {
	u.t.Helper()
	tok, err := u.store.Load(u.t.Context())
	if err != nil {
		u.t.Fatal(err)
	}
	return tok
}

func (u *upkeep) unsent() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.answers)
}

const day = 24 * time.Hour

// A client that uses only an exchanged token renews the login's own refresh token too, once a week: it would run out
// after 30 days, and the login's other scopes with it. What becomes of that never fails the caller's request.
func TestExchangedRenewalKeepsTheLogin(t *testing.T) {
	for name, tc := range map[string]struct {
		age     time.Duration // of the login's last renewal
		answers []string
		want    string // the login's refresh token afterwards
		noted   bool   // the renewal stays noted
	}{
		"renewed this week":          {age: 6 * day, want: "login-rt"},
		"renewed over a week ago":    {age: 8 * day, answers: []string{"ok"}, want: "login-rt-2"},
		"the answer is lost":         {age: 8 * day, answers: []string{"lost"}, want: "login-rt", noted: true},
		"a proxy loses the answer":   {age: 8 * day, answers: []string{"502"}, want: "login-rt", noted: true},
		"the login has run out":      {age: 40 * day, answers: []string{"invalid_grant"}, want: "login-rt", noted: true},
		"refused without a decision": {age: 8 * day, answers: []string{"unauthorized_client"}, want: "login-rt"},
	} {
		t.Run(name, func(t *testing.T) {
			u := newUpkeep(t, tc.age, tc.answers...)
			u.renewMCP(u.client())
			tok := u.stored()
			if tok.Refresh != tc.want || (tok.LoginRenewal != nil) != tc.noted || u.unsent() != 0 || len(u.told) != 0 {
				t.Fatalf("stored %+v, unsent %d, told %v", tok, u.unsent(), u.told)
			}
			if tc.want == "login-rt-2" && tok.Access[ResourceAPI].Token != "v1-at-2" {
				t.Fatalf("stored %+v", tok.Access)
			}
		})
	}
}

// After a lost answer the login's refresh token may be used up. Using it later is reuse and ends the exchanged token
// too, so no client on that store sends it again, before or after a restart. The user is told once.
func TestLostLoginRenewalIsNeverRepeated(t *testing.T) {
	for name, next := range map[string]func(u *upkeep, c *Client) *Client{
		"the same client": func(_ *upkeep, c *Client) *Client { return c },
		"another client on the same store, or a restart": func(u *upkeep, _ *Client) *Client { return u.client() },
	} {
		t.Run(name, func(t *testing.T) {
			u := newUpkeep(t, 8*day, "lost")
			c := u.client()
			u.renewMCP(c)
			for range 3 {
				c = next(u, c)
				u.renewMCP(c)
			}
			if len(u.told) != 1 || !errors.Is(u.told[0], ErrLoginLost) {
				t.Fatalf("told %v, want ErrLoginLost once", u.told)
			}
			if _, err := c.accessToken(t.Context(), ResourceAPI, false); !errors.Is(err, ErrLoginLost) || !errors.Is(err, ErrSignedOut) {
				t.Fatalf("/v1: %v", err)
			}
			u.renewMCP(c)
			// Signing in again replaces the token the note is about.
			if err := u.store.Update(t.Context(), func(tok *Tokens) (*Tokens, error) {
				tok.Refresh = "mcp-rt"
				return tok, nil
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := c.accessToken(t.Context(), ResourceAPI, false); err != nil {
				t.Fatalf("/v1 after a new sign-in: %v", err)
			}
		})
	}
}

// failingStore fails the saves from the given one on, as a full disk does, or a process that is killed.
type failingStore struct {
	TokenStore
	saves, failFrom int
}

func (s *failingStore) Update(ctx context.Context, fn func(*Tokens) (*Tokens, error)) error {
	return s.TokenStore.Update(ctx, func(t *Tokens) (*Tokens, error) {
		nt, err := fn(t)
		if s.saves++; err == nil && s.saves == s.failFrom {
			return nil, errors.New("disk full")
		}
		return nt, err
	})
}

// New tokens that couldn't be saved are lost like an answer that didn't come. A start that couldn't be saved sends nothing.
func TestLoginRenewalThatCantBeSaved(t *testing.T) {
	u := newUpkeep(t, 8*day, "ok")
	saved := u.store
	u.store = &failingStore{TokenStore: saved, failFrom: 2} // 1: the /mcp token, 2: the start
	u.renewMCP(u.client())
	if u.unsent() != 1 || u.stored().LoginRenewal != nil {
		t.Fatalf("sent without a note: %+v", u.stored())
	}
	u.store = &failingStore{TokenStore: saved, failFrom: 3} // 3: the login's new token
	u.renewMCP(u.client())
	if u.unsent() != 0 || u.stored().LoginRenewal == nil {
		t.Fatalf("stored %+v", u.stored())
	}
	u.store = saved
	u.renewMCP(u.client())
	if len(u.told) != 1 {
		t.Fatalf("told %v", u.told)
	}
}

// Without a connection nothing was sent, so an outage of the gateway doesn't cost the login.
func TestLoginRenewalWithoutAConnection(t *testing.T) {
	u := newUpkeep(t, 8*day, "ok")
	dead := httptest.NewServer(nil)
	dead.Close()
	c := u.client()
	base := c.base
	c.base, _ = url.Parse(dead.URL)
	c.keepLogin(t.Context(), nil)
	if u.stored().LoginRenewal != nil {
		t.Fatalf("stored %+v", u.stored())
	}
	c.base = base
	u.renewMCP(c)
	if u.stored().Refresh != "login-rt-2" {
		t.Fatalf("stored %+v", u.stored())
	}
}

// Two clients that renew at once send the login's token once.
func TestTwoClientsRenewTheLoginOnce(t *testing.T) {
	u := newUpkeep(t, 8*day, "ok")
	a, b := u.client(), u.client()
	var wg sync.WaitGroup
	for _, c := range []*Client{a, b} {
		wg.Go(func() { c.keepLogin(t.Context(), nil) })
	}
	wg.Wait()
	if tok := u.stored(); tok.Refresh != "login-rt-2" || tok.LoginRenewal != nil || u.unsent() != 0 {
		t.Fatalf("stored %+v", tok)
	}
}

// A request that needs the login itself may still ask for the lost answer, as long as the gateway repeats it.
func TestRequestRepeatsALostLoginRenewal(t *testing.T) {
	u := newUpkeep(t, 8*day, "lost", "ok")
	c := u.client()
	u.renewMCP(c)
	u.now = u.now.Add(10 * time.Second)
	if at, err := c.accessToken(t.Context(), ResourceAPI, false); err != nil || at.Token != "v1-at-2" {
		t.Fatalf("%+v %v", at, err)
	}
	if tok := u.stored(); tok.Refresh != "login-rt-2" || tok.LoginRenewal != nil {
		t.Fatalf("stored %+v", tok)
	}
}

// Once a noted renewal is over, it stays over: for a clock that is set back, for another client on the store, and when the
// last exchanged token has ended, since agents started with the login may still run.
func TestGivenUpLoginRenewalIsFinal(t *testing.T) {
	lost := func(t *testing.T, u *upkeep, c *Client) {
		t.Helper()
		if _, err := c.accessToken(t.Context(), ResourceAPI, false); !errors.Is(err, ErrLoginLost) {
			t.Fatalf("/v1: %v", err)
		}
		if n := u.stored().LoginRenewal; n == nil || !n.GivenUp {
			t.Fatalf("stored %+v", n)
		}
	}
	for name, find := range map[string]func(t *testing.T, u *upkeep){
		"found by a request": func(t *testing.T, u *upkeep) { lost(t, u, u.client()) },
		"found by upkeep":    func(_ *testing.T, u *upkeep) { u.renewMCP(u.client()) },
		"found by upkeep that tells nobody": func(_ *testing.T, u *upkeep) {
			c := u.client()
			c.KeepLogin(nil)
			u.renewMCP(c)
		},
	} {
		t.Run(name, func(t *testing.T) {
			u := newUpkeep(t, 8*day, "lost")
			u.renewMCP(u.client())
			started := u.now
			u.now = started.Add(time.Minute)
			find(t, u)
			u.now = started.Add(10 * time.Second) // inside the window again
			lost(t, u, u.client())
			u.now = u.now.Add(time.Hour)
			u.renewMCP(u.client())
		})
	}
	t.Run("the clock is before the start", func(t *testing.T) {
		u := newUpkeep(t, 8*day, "lost")
		u.renewMCP(u.client())
		u.now = u.now.Add(-time.Second)
		lost(t, u, u.client())
		u.now = u.now.Add(5 * time.Second)
		lost(t, u, u.client())
	})
	t.Run("this process's own clock", func(t *testing.T) {
		u := newUpkeep(t, 8*day, "lost")
		c := u.client()
		u.renewMCP(c)
		c.noted.Started = c.noted.Started.Add(-time.Minute) // a minute by the monotonic clock, none by the wall clock
		lost(t, u, c)
	})
	t.Run("without an exchanged token", func(t *testing.T) {
		u := newUpkeep(t, 8*day, "lost")
		c := u.client()
		u.renewMCP(c)
		if err := u.store.Update(t.Context(), func(tok *Tokens) (*Tokens, error) {
			tok.Exchanged = nil
			return tok, nil
		}); err != nil {
			t.Fatal(err)
		}
		u.now = u.now.Add(time.Hour)
		lost(t, u, c)
	})
}

// A client that didn't ask for it does no upkeep: a command that ends right away could end in the middle of it.
func TestNoUpkeepUnlessAsked(t *testing.T) {
	u := newUpkeep(t, 8*day)
	c := u.client()
	c.KeepLogin(nil)() // stopped
	u.requestMCP(c)
	if c.idle() || u.stored().LoginRenewal != nil {
		t.Fatalf("stored %+v", u.stored())
	}
}

// A gateway that is slow to renew the login delays no request, and stop waits for it, so its new token is kept.
func TestUpkeepDelaysNoRequest(t *testing.T) {
	u := newUpkeep(t, 8*day, "hang")
	c := u.client()
	stop := c.KeepLogin(nil)
	u.requestMCP(c)
	<-u.arrived // the renewal is on its way, and the request above has its token
	c.startUpkeep(t.Context())
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("stop didn't wait")
	case <-time.After(20 * time.Millisecond):
	}
	close(u.hang)
	<-stopped
	if tok := u.stored(); tok.Refresh != "login-rt-2" || tok.LoginRenewal != nil {
		t.Fatalf("stored %+v", tok)
	}
}

// Signing out while the login is renewed waits for it and ends what it brought.
func TestSignOutDuringUpkeep(t *testing.T) {
	u := newUpkeep(t, 8*day, "hang")
	c := u.client()
	u.requestMCP(c)
	<-u.arrived
	out := make(chan error, 1)
	go func() { out <- c.Revoke(t.Context()) }()
	close(u.hang)
	if err := <-out; err != nil {
		t.Fatal(err)
	}
	c.idle()
	if tok, err := u.store.Load(t.Context()); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("stored after the sign-out: %+v", tok)
	}
}

// hookedStore runs before ahead of the nth update.
type hookedStore struct {
	TokenStore
	mu     sync.Mutex
	n, at  int
	before func(ctx context.Context) error
}

func (s *hookedStore) Update(ctx context.Context, fn func(*Tokens) (*Tokens, error)) error {
	s.mu.Lock()
	s.n++
	hit := s.n == s.at
	s.mu.Unlock()
	if hit {
		if err := s.before(ctx); err != nil {
			return err
		}
	}
	return s.TokenStore.Update(ctx, fn)
}

// A sign-out between the note and the renewal: nothing is sent, and no token comes back.
func TestSignOutBeforeTheNotedRenewal(t *testing.T) {
	u := newUpkeep(t, 8*day)
	saved := u.store
	u.store = &hookedStore{TokenStore: saved, at: 3, before: func(ctx context.Context) error { // 1: /mcp, 2: the note
		return saved.Update(ctx, func(*Tokens) (*Tokens, error) { return nil, nil })
	}}
	u.renewMCP(u.client())
	if tok, err := saved.Load(t.Context()); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("stored after the sign-out: %+v", tok)
	}
}

// Upkeep that doesn't get the store's lock gives up, sends nothing and comes back at the next renewal.
func TestUpkeepWaitsForTheStoreWithALimit(t *testing.T) {
	u := newUpkeep(t, 8*day, "ok")
	saved := u.store
	u.store = &hookedStore{TokenStore: saved, at: 2, before: func(ctx context.Context) error {
		<-ctx.Done() // another process holds the lock
		return ctx.Err()
	}}
	c := u.client()
	c.lockWait = 10 * time.Millisecond
	u.renewMCP(c)
	if u.unsent() != 1 || u.stored().LoginRenewal != nil {
		t.Fatalf("stored %+v", u.stored())
	}
	c.lockWait = 5 * time.Second
	u.renewMCP(c)
	if u.stored().Refresh != "login-rt-2" {
		t.Fatalf("stored %+v", u.stored())
	}
}

// stop doesn't wait for another request that holds the SDK's own memory store during its token request: upkeep gives up
// at its first look, and also when the store is taken between that and the note.
func TestStopWhileTheMemoryStoreIsBusy(t *testing.T) {
	for name, looks := range map[string]int{"at the first look": 0, "at the note": 1} {
		t.Run(name, func(t *testing.T) {
			u := newUpkeep(t, 8*day)
			mem := u.store.(*MemoryTokenStore)
			release, released := make(chan struct{}), make(chan struct{})
			hold := func() {
				held := make(chan struct{})
				go func() {
					defer close(released)
					_ = mem.Update(context.Background(), func(tok *Tokens) (*Tokens, error) {
						close(held)
						<-release
						return tok, nil
					})
				}()
				<-held
			}
			c := u.client()
			c.lockWait = 10 * time.Millisecond
			stop := c.KeepLogin(nil)
			if looks == 0 {
				hold()
			} else {
				c.store = &takenAfterLoad{MemoryTokenStore: mem, take: hold}
			}
			c.startUpkeep(t.Context())
			stop() // hangs until the test's time limit if a wait has no end
			close(release)
			<-released
			if tok := u.stored(); tok.LoginRenewal != nil || tok.Refresh != "login-rt" {
				t.Fatalf("stored %+v", tok)
			}
		})
	}
}

// takenAfterLoad is the memory store, taken by somebody else right after a Load.
type takenAfterLoad struct {
	*MemoryTokenStore
	take func()
}

func (s *takenAfterLoad) Load(ctx context.Context) (*Tokens, error) {
	t, err := s.MemoryTokenStore.Load(ctx)
	s.take()
	return t, err
}

// Waiting for the memory store ends with the context, and an empty one works without its constructor.
func TestMemoryTokenStoreObeysTheContext(t *testing.T) {
	var m MemoryTokenStore
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.Update(t.Context(), func(*Tokens) (*Tokens, error) {
		if _, err := m.Load(ended); !errors.Is(err, context.Canceled) {
			t.Errorf("Load: %v", err)
		}
		if err := m.Update(ended, func(tok *Tokens) (*Tokens, error) { t.Error("ran"); return tok, nil }); !errors.Is(err, context.Canceled) {
			t.Errorf("Update: %v", err)
		}
		return &Tokens{Refresh: "rt"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if tok, err := m.Load(t.Context()); err != nil || tok.Refresh != "rt" {
		t.Fatalf("%+v %v", tok, err)
	}
}
