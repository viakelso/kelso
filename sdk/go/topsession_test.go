package kelso

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/sdk/go/dpop"
)

// A top-level session longer than its access token (kelso login --admin --ttl) comes with a refresh token, kept in
// its own slot: an expired top access token is refreshed with the client's key, a refusal ends the top level (calls
// fall back to the login's token), and Revoke revokes the session's refresh token too.
func TestTopSessionRefresh(t *testing.T) {
	var mu sync.Mutex
	var grants, sent, revoked []string
	refuse := false
	now := time.Now()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/me":
			sent = append(sent, r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		case "/oauth2/revoke":
			_ = r.ParseForm()
			revoked = append(revoked, r.PostForm.Get("token"))
			return
		}
		_ = r.ParseForm()
		if r.Header.Get("DPoP") == "" {
			oauthErr(w, "invalid_dpop_proof")
			return
		}
		g := r.PostForm.Get("grant_type")
		grants = append(grants, g+":"+r.PostForm.Get("refresh_token"))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case g == "authorization_code":
			_, _ = w.Write([]byte(`{"access_token":"top-1","token_type":"DPoP","expires_in":900,"refresh_token":"top-rt-1"}`))
		case refuse:
			oauthErr(w, "invalid_grant")
		default:
			_, _ = w.Write([]byte(`{"access_token":"top-2","token_type":"DPoP","expires_in":900,"refresh_token":"top-rt-2"}`))
		}
	}))
	defer srv.Close()
	k, _ := dpop.Generate()
	store := NewMemoryTokenStore(&Tokens{Refresh: "device-rt", Access: map[string]AccessToken{
		ResourceAPI: {Token: "device-at", Type: "DPoP", Expiry: now.Add(24 * time.Hour)}}})
	clock := now
	c, err := New(Config{BaseURL: srv.URL, Key: k, Tokens: store, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.StartCodeFlow("http://127.0.0.1:5555/callback", ResourceAPI, "admin:policy", LevelTop)
	if err != nil {
		t.Fatal(err)
	}
	f.AddParam("kelso_ttl", "3600")
	u, _ := url.Parse(f.URL)
	if u.Query().Get("kelso_ttl") != "3600" {
		t.Fatalf("request %s", f.URL)
	}
	if err := c.FinishCodeFlow(t.Context(), f, url.Values{"code": {"c"}, "state": {u.Query().Get("state")}, "iss": {srv.URL}}); err != nil {
		t.Fatal(err)
	}
	if tok, _ := store.Load(t.Context()); tok.TopRefresh[ResourceAPI] != "top-rt-1" || tok.Refresh != "device-rt" {
		t.Fatalf("tokens %+v", tok)
	}
	me := func() {
		t.Helper()
		if _, err := c.AdminAPI().GetMeWithResponse(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	me()
	clock = clock.Add(20 * time.Minute) // the first access token expired; the session didn't
	me()
	if tok, _ := store.Load(t.Context()); tok.TopRefresh[ResourceAPI] != "top-rt-2" || tok.Top[ResourceAPI].Token != "top-2" {
		t.Fatalf("after the refresh %+v", tok)
	}
	clock = clock.Add(20 * time.Minute)
	refuse = true // the session ended
	me()
	if tok, _ := store.Load(t.Context()); len(tok.Top) != 0 || len(tok.TopRefresh) != 0 {
		t.Fatalf("an ended session stayed: %+v", tok)
	}
	if want := []string{"DPoP top-1", "DPoP top-2", "DPoP device-at"}; !slices.Equal(sent, want) {
		t.Fatalf("sent %q, want %q", sent, want)
	}
	if want := []string{"authorization_code:", "refresh_token:top-rt-1", "refresh_token:top-rt-2"}; !slices.Equal(grants, want) {
		t.Fatalf("grants %q, want %q", grants, want)
	}

	// Signing out revokes a live session's refresh token with the rest.
	refuse = false
	f, _ = c.StartCodeFlow("http://127.0.0.1:5555/callback", ResourceAPI, "admin:policy", LevelTop)
	u, _ = url.Parse(f.URL)
	if err := c.FinishCodeFlow(t.Context(), f, url.Values{"code": {"c"}, "state": {u.Query().Get("state")}, "iss": {srv.URL}}); err != nil {
		t.Fatal(err)
	}
	if err := c.Revoke(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(revoked, "top-rt-1") || !slices.Contains(revoked, "top-1") || !slices.Contains(revoked, "device-rt") {
		t.Fatalf("revoked %q", revoked)
	}
}

// A new top-level sign-in while a session is live (kelso login --admin again) revokes the session it replaces, so the
// old family doesn't stay usable until it ends; a failed revocation doesn't fail the sign-in.
func TestTopSignInRevokesTheSessionItReplaces(t *testing.T) {
	var mu sync.Mutex
	var revoked []string
	codes, failRevoke := 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = r.ParseForm()
		if r.URL.Path == "/oauth2/revoke" {
			revoked = append(revoked, r.PostForm.Get("token"))
			if failRevoke {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			return
		}
		codes++
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"top-%d","token_type":"DPoP","expires_in":900,"refresh_token":"top-rt-%d"}`, codes, codes)
	}))
	defer srv.Close()
	k, _ := dpop.Generate()
	store := NewMemoryTokenStore(&Tokens{Refresh: "device-rt"})
	c, err := New(Config{BaseURL: srv.URL, Key: k, Tokens: store})
	if err != nil {
		t.Fatal(err)
	}
	signIn := func() {
		t.Helper()
		f, err := c.StartCodeFlow("http://127.0.0.1:5555/callback", ResourceAPI, "admin:policy", LevelTop)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(f.URL)
		if err := c.FinishCodeFlow(t.Context(), f, url.Values{"code": {"c"}, "state": {u.Query().Get("state")}, "iss": {srv.URL}}); err != nil {
			t.Fatal(err)
		}
	}
	signIn()
	if len(revoked) != 0 {
		t.Fatalf("the first sign-in revoked %q", revoked)
	}
	signIn()
	if !slices.Equal(revoked, []string{"top-rt-1"}) {
		t.Fatalf("revoked %q, want the replaced session", revoked)
	}
	failRevoke = true
	signIn()
	if tok, _ := store.Load(t.Context()); tok.TopRefresh[ResourceAPI] != "top-rt-3" || tok.Refresh != "device-rt" {
		t.Fatalf("tokens %+v", tok)
	}
	if !slices.Equal(revoked, []string{"top-rt-1", "top-rt-2"}) {
		t.Fatalf("revoked %q", revoked)
	}
}
