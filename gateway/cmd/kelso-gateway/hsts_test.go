package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHSTS(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, c := range []struct {
		origin string
		tls    bool
		want   string
	}{
		{"https://kelso.example.org", true, hstsValue},
		{"https://kelso.example.org:8443", true, hstsValue},
		{"https://kelso.example.org", false, ""}, // behind a proxy: the proxy's header
		{"https://localhost:8443", true, ""},
		{"https://127.0.0.1:8443", true, ""},
		{"https://[::1]:8443", true, ""},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if c.tls {
			r.TLS = &tls.ConnectionState{}
		}
		rec := httptest.NewRecorder()
		withHSTS(c.origin, ok).ServeHTTP(rec, r)
		if got := rec.Header().Get("Strict-Transport-Security"); got != c.want {
			t.Errorf("%s tls=%v: Strict-Transport-Security %q, want %q", c.origin, c.tls, got, c.want)
		}
	}
}
