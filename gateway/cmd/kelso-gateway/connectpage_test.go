package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/routes"
)

// The page has an address of its own beside the web admin's page /connect, and whatever answers there, the guard of the
// request bodies included, sends the page's headers.
func TestConnectPageIsServed(t *testing.T) {
	home, _, _ := newSides(t)
	h := home.apiServer(requestLimits{}).Handler
	get := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, gwOrigin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	page := "/connect/" + string(home.cfg.Workspace) + "/" + ids.New(ids.PrefixConnectSession)
	for what, w := range map[string]*httptest.ResponseRecorder{
		"a page":           get(http.MethodGet, page, ""),
		"a link":           get(http.MethodGet, page+"/abc", ""),
		"a form":           get(http.MethodPost, page+"/abc", "do=start"),
		"a wrong method":   get(http.MethodPut, page, ""),
		"a large body":     get(http.MethodPost, page, strings.Repeat("x", 64<<20)),
		"an address below": get(http.MethodGet, page+"/abc/def", ""),
	} {
		head, referrer := w.Header(), "same-origin"
		if what == "an address below" { // the web admin's 404
			referrer = "no-referrer"
		}
		if !strings.Contains(head.Get("Content-Security-Policy"), "frame-ancestors 'none'") || head.Get("Referrer-Policy") != referrer || head.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d with headers %v", what, w.Code, head)
		}
		if what != "an address below" && what != "a large body" && what != "a wrong method" && !strings.Contains(w.Body.String(), "Secured by kelso") {
			t.Errorf("%s: %d isn't answered by the page: %.200s", what, w.Code, w.Body)
		}
	}
	if pattern := home.handler.(*routes.Handler).Pattern(httptest.NewRequest(http.MethodGet, "/connect", nil)); pattern != "/" {
		t.Errorf("the web admin's page /connect is served by %s", pattern)
	}
}
