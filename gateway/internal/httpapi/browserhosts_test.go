package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// hostAdmin counts the calls of the browser hosts' routes that change something; every other Admin method is unimplemented.
type hostAdmin struct {
	httpapi.Admin
	calls int
}

func (a *hostAdmin) CreateBrowserHostToken(context.Context, gen.CreateBrowserHostTokenRequestObject) (gen.CreateBrowserHostTokenResponseObject, error) {
	a.calls++
	return gen.CreateBrowserHostToken201JSONResponse{}, nil
}

func (a *hostAdmin) ApproveBrowserHost(context.Context, gen.ApproveBrowserHostRequestObject) (gen.ApproveBrowserHostResponseObject, error) {
	a.calls++
	return gen.ApproveBrowserHost200JSONResponse{}, nil
}

func (a *hostAdmin) PauseBrowserHost(context.Context, gen.PauseBrowserHostRequestObject) (gen.PauseBrowserHostResponseObject, error) {
	a.calls++
	return gen.PauseBrowserHost200JSONResponse{}, nil
}

func (a *hostAdmin) ResumeBrowserHost(context.Context, gen.ResumeBrowserHostRequestObject) (gen.ResumeBrowserHostResponseObject, error) {
	a.calls++
	return gen.ResumeBrowserHost200JSONResponse{}, nil
}

func (a *hostAdmin) WithdrawBrowserHost(context.Context, gen.WithdrawBrowserHostRequestObject) (gen.WithdrawBrowserHostResponseObject, error) {
	a.calls++
	return gen.WithdrawBrowserHost200JSONResponse{}, nil
}

// Every change of a browser host takes a step-up: a copied web session enrols no machine, approves none and cuts none off.
func TestBrowserHostChangesTakeAStepUp(t *testing.T) {
	adm := &hostAdmin{}
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.Admin = adm })
	p := w.principal(core.ScopeAdminBrokers)
	for _, c := range []struct {
		path string
		body any
	}{
		{"/v1/admin/browser-hosts/join-tokens", map[string]any{"name": "den", "scope": "shared"}},
		{"/v1/admin/browser-hosts/brh_x/approve", map[string]any{"code": "ABCDE"}},
		{"/v1/admin/browser-hosts/brh_x/pause", nil},
		{"/v1/admin/browser-hosts/brh_x/resume", nil},
		{"/v1/admin/browser-hosts/brh_x/withdraw", nil},
	} {
		if r := w.send(p, http.MethodPost, c.path, c.body); r.code < 400 {
			t.Errorf("%s without a step-up: %d %s", c.path, r.code, r.body)
		}
	}
	if adm.calls != 0 {
		t.Errorf("%d calls reached Admin", adm.calls)
	}
}
