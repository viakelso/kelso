package kelso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	// An agent can't exchange. When its token is refused, by a gateway that is being updated for example, it keeps the token:
	// without it, it would need a new login, and with it the next try works.
	agent := NewMemoryTokenStore(&Tokens{Refresh: "agent-rt", Exchanged: map[string]string{ResourceMCP: "agent-mcp-rt"}})
	ac, err := New(Config{BaseURL: srv.URL, Key: device, Tokens: agent, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ac.accessToken(ctx, ResourceMCP, true); err == nil {
		t.Fatal("the refused token gave an access token")
	}
	if tok, _ := agent.Load(ctx); tok.Exchanged[ResourceMCP] != "agent-mcp-rt" || tok.Refresh != "agent-rt" {
		t.Fatalf("the agent lost its login: %+v", tok)
	}
	mu.Lock()
	mcpRT["agent-mcp-rt"] = true
	mu.Unlock()
	if at, err := ac.accessToken(ctx, ResourceMCP, true); err != nil || at.Token == "" {
		t.Fatalf("after the update: %+v %v", at, err)
	}
	// The login itself is gone: signed out, whatever the resource.
	if err := store.Update(ctx, func(*Tokens) (*Tokens, error) { return &Tokens{Refresh: "gone"}, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := c.accessToken(ctx, ResourceMCP, true); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("after logout: %v", err)
	}
}

// Whoever waits for the store while another request renews gives up with their own request, and changes nothing.
func TestWaitingForTheMemoryStoreEndsWithTheRequest(t *testing.T) {
	m := NewMemoryTokenStore(&Tokens{Refresh: "rt"})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.Update(t.Context(), func(tok *Tokens) (*Tokens, error) {
		if _, err := m.Load(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("load: %v", err)
		}
		if err := m.Update(ctx, func(*Tokens) (*Tokens, error) { return nil, nil }); !errors.Is(err, context.Canceled) {
			t.Errorf("update: %v", err)
		}
		return tok, nil
	}); err != nil {
		t.Fatal(err)
	}
	if tok, err := m.Load(ctx); err != nil || tok.Refresh != "rt" { // a free lock is taken
		t.Errorf("%+v %v", tok, err)
	}
}
