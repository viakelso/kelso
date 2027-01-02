//go:build kelso_container

package containers

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/backend/backendtest"
	"viakelso.com/kelso/browser/internal/deadline"
)

// A site that signs people in with a cookie without an end date stays signed in when the profile is opened again, and the
// tabs of the session before don't come back.
func TestProfileKeepsSessionCookies(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	trial := NewSignInTrial(t, root, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/sign-in" {
			http.SetCookie(w, &http.Cookie{Name: "signed_in", Value: "yes", Path: "/", SameSite: http.SameSiteLaxMode}) //nolint:gosec // isolated HTTP page, no real account
		}
		_, _ = io.WriteString(w, "<!doctype html><title>Local test</title><button>"+r.URL.Path+"</button>")
	}))
	for round := range 3 {
		b, err := trial.Start(t.Context(), backend.Spec{Profile: "cookies", Hosts: []string{"site.test:8000"}, Until: deadline.Now() + 5*time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		dial := func(ctx context.Context) (net.Conn, error) { return b.Dial(ctx, backend.CDP) }
		page := backendtest.Open(t, dial)
		if round > 0 {
			time.Sleep(5 * time.Second) // Chromium opens the tabs of the last session after the first one
			if open := pages(t, dial); len(open) != 1 || open[0] != "about:blank" {
				t.Fatalf("round %d: the browser opened with %q", round, open)
			}
		}
		path := "/sign-in"
		if round > 0 {
			path = "/again"
		}
		if !page.Go("http://site.test:8000" + path) {
			t.Fatal("the local page did not open")
		}
		var signedIn bool
		for end := time.Now().Add(10 * time.Second); !signedIn && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			page.JS(&signedIn, `document.cookie.includes('signed_in=yes')`)
		}
		if !signedIn {
			t.Fatalf("round %d: the site's session cookie is gone", round)
		}
		page.Call("Target.createTarget", map[string]any{"url": "http://site.test:8000/second-tab"})
		if err := b.Stop(t.Context()); err != nil || !b.(*session).Saved() {
			t.Fatalf("round %d: the profile wasn't saved: %v", round, err)
		}
	}
}

// pages lists the addresses of the browser's tabs.
func pages(t *testing.T, dial func(context.Context) (net.Conn, error)) []string {
	t.Helper()
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) }}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost/json/list", nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	var all []struct{ Type, URL string }
	if err := json.NewDecoder(r.Body).Decode(&all); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range all {
		if p.Type == "page" {
			out = append(out, p.URL)
		}
	}
	return out
}
