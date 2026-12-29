package fakes

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The control handler drives a provider in another process as a test drives one in its own (the compose install
// test's provider in a container).
func TestOIDCControlHandler(t *testing.T) {
	o, err := NewOIDC(OIDCOptions{Name: "idp.test", Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if !strings.HasPrefix(o.Issuer, "https://idp.test:") {
		t.Fatalf("issuer %s", o.Issuer)
	}
	srv := httptest.NewServer(o.ControlHandler())
	defer srv.Close()
	get := func(path string) string {
		t.Helper()
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	post := func(path, body string) int {
		t.Helper()
		res, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	if get("/issuer") != o.Issuer || get("/ca") != string(o.CA.PEM) {
		t.Fatal("issuer or CA")
	}
	if post("/register", `{"id":"rp","secret":"s","redirect_uris":["https://rp.test/cb"]}`) != http.StatusNoContent ||
		post("/signin", `{"Subject":"alice","AMR":["mfa"]}`) != http.StatusNoContent ||
		post("/register", `{}`) != http.StatusBadRequest || post("/signin", `{}`) != http.StatusBadRequest {
		t.Fatal("register or signin")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if c := o.clients["rp"]; c.Secret != "s" || len(c.RedirectURIs) != 1 || o.next == nil || o.next.Subject != "alice" {
		t.Fatalf("client %+v, next %+v", c, o.next)
	}
}
