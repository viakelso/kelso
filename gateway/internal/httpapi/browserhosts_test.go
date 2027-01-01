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
	// others is the list of other people's profiles that a give-up finds now, gone whether it was given up.
	others []string
	gone   bool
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

// GiveUpBrowserHost compares what it finds with what the step-up showed, as admin does under the host's lock.
func (a *hostAdmin) GiveUpBrowserHost(ctx context.Context, _ gen.GiveUpBrowserHostRequestObject) (gen.GiveUpBrowserHostResponseObject, error) {
	a.calls++
	if err := core.ShownMatches(ctx, a.others); err != nil {
		return nil, err
	}
	a.gone = true
	return gen.GiveUpBrowserHost200JSONResponse{}, nil
}

// Every change of a browser host takes a step-up: a copied web session enrols no machine, approves none, cuts none off
// and lets none in again.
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
		{"/v1/admin/browser-hosts/brh_x/give-up", nil},
	} {
		if r := w.send(p, http.MethodPost, c.path, c.body); r.code < 400 {
			t.Errorf("%s without a step-up: %d %s", c.path, r.code, r.body)
		}
	}
	if adm.calls != 0 {
		t.Errorf("%d calls reached Admin", adm.calls)
	}
}

// What the step-up showed reaches the give-up through the route: a profile of somebody else attached since makes it a
// conflict, and the host stays as it was.
func TestAGiveUpThroughTheRouteComparesWhatWasShown(t *testing.T) {
	shown := []string{"The personal profile con_bob of bob is on it; its data may stay on that machine."}
	adm := &hostAdmin{others: append(shown, "The personal profile con_carl of carl is on it; its data may stay on that machine.")}
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.Admin = adm })
	w.authn.Shown = func([32]byte) []string { return shown }
	p := w.principal(core.ScopeAdminBrokers)
	if r := w.send(p, http.MethodPost, "/v1/admin/browser-hosts/brh_x/give-up", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusConflict || adm.gone {
		t.Errorf("a give-up over a list that changed: %d %s, gone %v", r.code, r.body, adm.gone)
	}
	adm.others = shown
	if r := w.send(p, http.MethodPost, "/v1/admin/browser-hosts/brh_x/give-up", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK || !adm.gone {
		t.Errorf("a give-up over the list it showed: %d %s", r.code, r.body)
	}
}
