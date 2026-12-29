package webadmin_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"viakelso.com/kelso/gateway/internal/webadmin"
)

var build = fstest.MapFS{
	"index.html":         {Data: []byte("<!doctype html><title>Kelso</title>")},
	"assets/app-1a2b.js": {Data: []byte("console.log(1)")},
	"favicon.svg":        {Data: []byte("<svg/>")},
	".env":               {Data: []byte("SECRET=1")},
	"README.md":          {Data: []byte("placeholder")},
}

func get(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, "https://gw.test"+path, nil))
	return rec
}

func TestEveryResponseCarriesTheSecurityHeaders(t *testing.T) {
	h, err := webadmin.New(build)
	if err != nil {
		t.Fatal(err)
	}
	want, err := webadmin.Headers()
	if err != nil {
		t.Fatal(err)
	}
	csp := want["Content-Security-Policy"]
	for _, d := range []string{"frame-ancestors 'none'", "require-trusted-types-for 'script'", "trusted-types kelso",
		"default-src 'none'", "base-uri 'none'", "object-src 'none'"} {
		if !strings.Contains(csp, d) {
			t.Errorf("CSP lacks %q: %s", d, csp)
		}
	}
	for _, c := range []struct{ method, path string }{
		{"GET", "/"}, {"GET", "/approvals/apr_1"}, {"GET", "/assets/app-1a2b.js"}, {"HEAD", "/favicon.svg"},
		{"POST", "/"}, {"GET", "/.env"},
	} {
		rec := get(t, h, c.method, c.path)
		for k, v := range want {
			if got := rec.Header().Get(k); got != v {
				t.Errorf("%s %s: %s = %q, want %q", c.method, c.path, k, got, v)
			}
		}
	}
}

func TestRoutesFilesAndFallback(t *testing.T) {
	h, err := webadmin.New(build)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		method, path string
		code         int
		body, cache  string
	}{
		{"GET", "/", 200, "<!doctype html>", "no-store"},
		{"GET", "/index.html", 200, "<!doctype html>", "no-store"},
		{"GET", "/device", 200, "<!doctype html>", "no-store"},
		{"GET", "/assets/app-1a2b.js", 200, "console.log", "public, max-age=31536000, immutable"},
		{"GET", "/favicon.svg", 200, "<svg/>", "no-cache"},
		{"GET", "/.env", 200, "<!doctype html>", "no-store"},
		{"GET", "/README.md", 200, "<!doctype html>", "no-store"},
		{"GET", "/assets/../.env", 200, "<!doctype html>", "no-store"},
		{"POST", "/", 405, "method not allowed", ""},
	} {
		rec := get(t, h, c.method, c.path)
		if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.body) || rec.Header().Get("Cache-Control") != c.cache {
			t.Errorf("%s %s: %d %q cache %q", c.method, c.path, rec.Code, rec.Body.String(), rec.Header().Get("Cache-Control"))
		}
		if strings.Contains(rec.Body.String(), "SECRET") {
			t.Errorf("%s %s served a dotfile", c.method, c.path)
		}
	}
	if rec := get(t, h, "GET", "/"); rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("index content type %q", rec.Header().Get("Content-Type"))
	}
}

func TestWithoutABuild(t *testing.T) {
	h, err := webadmin.New(fstest.MapFS{"README.md": {Data: []byte("placeholder")}})
	if err != nil {
		t.Fatal(err)
	}
	rec := get(t, h, "GET", "/")
	if rec.Code != http.StatusNotFound || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
	if _, err := webadmin.Handler(); err != nil {
		t.Fatal(err)
	}
}

// The embedded copy of the headers is the admin's own file (make generate copies it).
func TestHeadersAreTheAdminsFile(t *testing.T) {
	want, err := os.ReadFile("../../../web/apps/admin/security-headers.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("security-headers.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("security-headers.json differs from web/apps/admin/security-headers.json: run make generate")
	}
}
