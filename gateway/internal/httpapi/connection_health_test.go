package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// healthAdmin answers the health view with the locale it was asked for as the label; the rest of Admin is unused.
type healthAdmin struct {
	httpapi.Admin
}

func localeOf(p *gen.LocaleQuery) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func (healthAdmin) ListConnectionHealth(_ context.Context, req gen.ListConnectionHealthRequestObject) (gen.ListConnectionHealthResponseObject, error) {
	return gen.ListConnectionHealth200JSONResponse{Items: []gen.ConnectionHealthReport{{Label: localeOf(req.Params.Locale)}}}, nil
}

func (healthAdmin) GetConnectionHealth(_ context.Context, req gen.GetConnectionHealthRequestObject) (gen.GetConnectionHealthResponseObject, error) {
	return gen.GetConnectionHealth200JSONResponse{Label: localeOf(req.Params.Locale)}, nil
}

// TestConnectionHealthLocale: the health view's words follow the locale parameter, else Accept-Language's first
// language, as the permission settings' do.
func TestConnectionHealthLocale(t *testing.T) {
	w := newWorld(t, func(c *httpapi.Config) { c.Admin = healthAdmin{} })
	admin := w.principal(core.ScopeAdminConnections)
	for _, tc := range []struct {
		path    string
		headers []string
		want    string
	}{
		{"/v1/admin/connection-health", nil, ""},
		{"/v1/admin/connection-health?locale=de", nil, "de"},
		{"/v1/admin/connection-health", []string{"Accept-Language", "de-DE,en;q=0.5"}, "de-DE"},
		{"/v1/admin/connection-health?locale=en", []string{"Accept-Language", "de"}, "en"},
		{"/v1/admin/connections/work/health", []string{"Accept-Language", "de"}, "de"},
		{"/v1/admin/connections/work/health?locale=de", nil, "de"},
	} {
		r := w.send(admin, http.MethodGet, tc.path, nil, tc.headers...)
		var got string
		if strings.HasPrefix(tc.path, "/v1/admin/connections/") {
			var v gen.ConnectionHealthReport
			r.json(&v)
			got = v.Label
		} else {
			var v gen.ConnectionHealthReportList
			r.json(&v)
			if len(v.Items) == 1 {
				got = v.Items[0].Label
			}
		}
		if r.code != http.StatusOK || got != tc.want {
			t.Errorf("%s %v: %d locale %q, want %q (%s)", tc.path, tc.headers, r.code, got, tc.want, r.body)
		}
	}
}
