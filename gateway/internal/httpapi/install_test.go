package httpapi_test

import (
	"net/http"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// TestMeSaysHowTheGatewayIsInstalled: the pages need it for their commands. A device, an agent or an app learns
// nothing about the host.
func TestMeSaysHowTheGatewayIsInstalled(t *testing.T) {
	private := true
	w := newWorld(t, func(c *httpapi.Config) { c.Compose, c.PrivateCA = true, func() bool { return private } })
	web := w.principal()
	web.WebSession = "wss_1"
	me := func() gen.Me {
		t.Helper()
		var me gen.Me
		r := w.send(web, http.MethodGet, "/v1/me", nil)
		if r.json(&me); r.code != http.StatusOK || me.Install == nil {
			t.Fatalf("me: %d %s", r.code, r.body)
		}
		return me
	}
	if in := me().Install; !in.Compose || !in.PrivateCa || in.Cli != nil {
		t.Errorf("install: %+v", in)
	}
	private = false // a new certificate was loaded
	if in := me().Install; in.PrivateCa {
		t.Errorf("with another certificate: %+v", in)
	}
	cli := "/home/me/kelso/kelso"
	withCLI := newWorld(t, func(c *httpapi.Config) { c.CLI = cli })
	p := withCLI.principal()
	p.WebSession = "wss_1"
	var shown gen.Me
	if r := withCLI.send(p, http.MethodGet, "/v1/me", nil); r.code != http.StatusOK {
		t.Fatalf("me: %d %s", r.code, r.body)
	} else if r.json(&shown); shown.Install == nil || shown.Install.Cli == nil || *shown.Install.Cli != cli {
		t.Errorf("install: %+v", shown.Install)
	}
	app := web
	app.App = "app_1"
	for name, p := range map[string]core.Principal{"a device": w.principal(), "an app": app} {
		var me gen.Me
		r := w.send(p, http.MethodGet, "/v1/me", nil)
		if r.json(&me); r.code != http.StatusOK || me.Install != nil {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
}
