package kelso

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/sdk/go/dpop"
)

// TestCodeFlowTop: the request carries PKCE S256, state, resource and kelso_level=top; the callback's state and iss
// are checked; the code is redeemed with the verifier and bound to the client's key (dpop_jkt); the top access
// token goes to its own slot, so ordinary calls keep using the login's token and only AdminAPI uses the top one,
// falling back to the login's token once the gateway refuses it.
func TestCodeFlowTop(t *testing.T) {
	var challenge string
	var form url.Values
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/me" {
			auth := r.Header.Get("Authorization")
			sent = append(sent, auth)
			if auth == "DPoP top-at" && len(sent) > 2 {
				w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		_ = r.ParseForm()
		form = r.PostForm
		if r.Header.Get("DPoP") == "" {
			oauthErr(w, "invalid_dpop_proof")
			return
		}
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			oauthErr(w, "invalid_grant")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"top-at","token_type":"DPoP","expires_in":900,"scope":"admin:policy"}`))
	}))
	defer srv.Close()
	k, _ := dpop.Generate()
	store := NewMemoryTokenStore(&Tokens{Refresh: "device-rt", Access: map[string]AccessToken{
		ResourceAPI: {Token: "device-at", Type: "DPoP", Expiry: time.Now().Add(time.Hour)},
		ResourceMCP: {Token: "device-mcp", Type: "DPoP", Expiry: time.Now().Add(time.Hour)},
	}})
	c, err := New(Config{BaseURL: srv.URL, Key: k, Tokens: store})
	if err != nil {
		t.Fatal(err)
	}
	const redirect = "http://127.0.0.1:5555/callback"
	f, err := c.StartCodeFlow(redirect, ResourceAPI, "admin:policy", LevelTop)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(f.URL)
	q := u.Query()
	if u.Path != "/oauth2/authorize" || q.Get("response_type") != "code" || q.Get("client_id") != DefaultClientID ||
		q.Get("redirect_uri") != redirect || q.Get("code_challenge_method") != "S256" || len(q.Get("state")) < 43 ||
		q.Get("resource") != srv.URL+"/v1" || q.Get("kelso_level") != "top" || q.Get("scope") != "admin:policy" ||
		q.Get("dpop_jkt") != k.Thumbprint() {
		t.Fatalf("authorization request %s", f.URL)
	}
	challenge = q.Get("code_challenge")
	// Another state, another issuer: refused before any token request.
	for _, cb := range []url.Values{
		{"code": {"c"}, "state": {"other"}, "iss": {srv.URL}},
		{"code": {"c"}, "state": {q.Get("state")}, "iss": {"https://evil.example"}},
		{"code": {"c"}, "state": {q.Get("state")}},
	} {
		if err := c.FinishCodeFlow(t.Context(), f, cb); !errors.Is(err, ErrCodeFlowMismatch) {
			t.Fatalf("callback %v: err = %v", cb, err)
		}
	}
	var oe *OAuthError
	if err := c.FinishCodeFlow(t.Context(), f, url.Values{"error": {"access_denied"}, "state": {q.Get("state")}, "iss": {srv.URL}}); !errors.As(err, &oe) || oe.Code != "access_denied" {
		t.Fatalf("err = %v", err)
	}
	if form != nil {
		t.Fatal("a refused callback reached the token endpoint")
	}
	if err := c.FinishCodeFlow(t.Context(), f, url.Values{"code": {"the-code"}, "state": {q.Get("state")}, "iss": {srv.URL}}); err != nil {
		t.Fatal(err)
	}
	if form.Get("grant_type") != "authorization_code" || form.Get("code") != "the-code" || form.Get("redirect_uri") != redirect ||
		form.Get("resource") != srv.URL+"/v1" {
		t.Fatalf("token request %v", form)
	}
	tok, _ := store.Load(t.Context())
	if tok.Refresh != "device-rt" || tok.Access[ResourceAPI].Token != "device-at" || tok.Access[ResourceMCP].Token != "device-mcp" ||
		tok.Top[ResourceAPI].Token != "top-at" {
		t.Fatalf("tokens %+v", tok)
	}
	// Ordinary calls run as the login, admin calls as the top level; a refused top token is dropped.
	for _, api := range []func() error{
		func() error { _, err := c.API().GetMeWithResponse(t.Context()); return err },
		func() error { _, err := c.AdminAPI().GetMeWithResponse(t.Context()); return err },
		func() error { _, err := c.AdminAPI().GetMeWithResponse(t.Context()); return err },
		func() error { _, err := c.AdminAPI().GetMeWithResponse(t.Context()); return err },
	} {
		if err := api(); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"DPoP device-at", "DPoP top-at", "DPoP top-at", "DPoP device-at", "DPoP device-at"}; !slices.Equal(sent, want) {
		t.Fatalf("sent %q, want %q", sent, want)
	}
	if tok, _ := store.Load(t.Context()); tok.Top[ResourceAPI].Token != "" {
		t.Fatalf("the refused top token stayed: %+v", tok)
	}
}
