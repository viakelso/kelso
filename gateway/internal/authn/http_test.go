package authn_test

import (
	"net/http"
	stdhttptest "net/http/httptest"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
)

func TestClientHeader(t *testing.T) {
	mk := func(method string, h map[string]string) *http.Request {
		r := stdhttptest.NewRequest(method, origin+"/v1/x", nil)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		return r
	}
	cookie := core.WebSessionCookie + "=x"
	for _, tc := range []struct {
		name string
		r    *http.Request
		ok   bool
	}{
		{"cookie POST with header", mk("POST", map[string]string{"Cookie": cookie, authn.ClientHeader: "web-admin"}), true},
		{"cookie POST without header", mk("POST", map[string]string{"Cookie": cookie}), false},
		{"sign-in POST without cookie or header", mk("POST", nil), false},
		{"cookie GET without header", mk("GET", map[string]string{"Cookie": cookie}), false},
		{"cookie GET with header", mk("GET", map[string]string{"Cookie": cookie, authn.ClientHeader: "web-admin"}), true},
		{"anonymous GET", mk("GET", nil), true},
		{"token POST", mk("POST", map[string]string{"Authorization": "DPoP x"}), true},
		{"empty value", mk("DELETE", map[string]string{"Cookie": cookie, authn.ClientHeader: ""}), false},
		{"odd value", mk("PUT", map[string]string{"Cookie": cookie, authn.ClientHeader: "Web Admin"}), false},
	} {
		err := authn.CheckClientHeader(tc.r)
		if tc.ok != (err == nil) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if err != nil {
			code(t, err, problem.Unauthenticated)
		}
	}
	twice := mk("POST", map[string]string{"Cookie": cookie})
	twice.Header.Add(authn.ClientHeader, "web-admin")
	twice.Header.Add(authn.ClientHeader, "web-admin")
	if authn.CheckClientHeader(twice) == nil {
		t.Error("two values accepted")
	}

	called, refused := false, false
	h := authn.RequireClientHeader(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }),
		func(w http.ResponseWriter, _ *http.Request, _ error) {
			refused = true
			w.WriteHeader(http.StatusUnauthorized)
		})
	h.ServeHTTP(stdhttptest.NewRecorder(), mk("POST", map[string]string{"Cookie": cookie}))
	if called || !refused {
		t.Fatal("middleware let a request without the header through")
	}
	refused = false
	h.ServeHTTP(stdhttptest.NewRecorder(), mk("POST", map[string]string{"Cookie": cookie, authn.ClientHeader: "web-admin"}))
	if !called || refused {
		t.Fatal("middleware refused a good request")
	}
}

func TestSessionCookie(t *testing.T) {
	exp := time.Date(2026, 12, 6, 22, 0, 0, 0, time.UTC)
	c := authn.SessionCookie(core.SignedIn{Cookie: "secret", ExpiresAt: exp})
	if err := c.Valid(); err != nil {
		t.Fatal(err)
	}
	if c.Name != "__Host-kelso_session" || c.Value != "secret" || c.Path != "/" || c.Domain != "" || !c.Secure ||
		!c.HttpOnly || c.SameSite != http.SameSiteStrictMode || !c.Expires.Equal(exp) {
		t.Fatalf("cookie %+v", c)
	}
	if d := authn.ClearSessionCookie(); d.Name != c.Name || d.MaxAge >= 0 || !d.Secure || d.Path != "/" {
		t.Fatalf("clear cookie %+v", d)
	}
}
