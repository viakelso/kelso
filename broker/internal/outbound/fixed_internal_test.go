package outbound

import (
	"net/http"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

// TestSetFixed: a fixed header replaces every value the gateway sent under its name (any case), a manifest without
// fixed headers changes nothing, and a value lint refuses is never set (a manifest that skipped lint can't split a
// header line).
func TestSetFixed(t *testing.T) {
	h := http.Header{"X-Api-Version": {"1999", "2000"}, "Accept": {"application/json"}}
	setFixed(h, &manifest.Headers{Fixed: map[string]string{"x-api-version": "2022-06-28", "X-Bad": "a\r\nX-Evil: 1"}})
	if got := h.Values("X-Api-Version"); len(got) != 1 || got[0] != "2022-06-28" {
		t.Errorf("X-Api-Version %q", got)
	}
	if h.Get("X-Bad") != "" || h.Get("X-Evil") != "" || h.Get("Accept") != "application/json" {
		t.Errorf("headers %v", h)
	}
	// Names lint refuses are re-checked here: a manifest installed without lint can't fix a cookie, a forwarding or
	// proxy header or a path rewrite, and a name fixed twice in different cases sends neither value.
	h2 := http.Header{}
	setFixed(h2, &manifest.Headers{Fixed: map[string]string{
		"Cookie": "a=b", "X-Forwarded-For": "10.0.0.1", "Proxy-Foo": "x", "X-Original-URL": "/admin", "User-Agent": "u",
		"Notion-Version": "a", "notion-version": "b", "X-Ok": "1",
	}})
	if len(h2) != 1 || h2.Get("X-Ok") != "1" {
		t.Errorf("unlinted names were set: %v", h2)
	}
	before := h.Clone()
	setFixed(h, nil)
	setFixed(h, &manifest.Headers{})
	if len(h) != len(before) {
		t.Errorf("changed without fixed headers: %v", h)
	}
}
