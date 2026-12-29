package httpapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// Kelso-Workspace: naming the principal's own workspace by id or slug passes; another name is workspace_mismatch for a
// token and workspace_unknown for a web session; no header changes nothing.
func TestWorkspaceHeader(t *testing.T) {
	w := newWorld(t, func(c *httpapi.Config) {
		c.WorkspaceSlugs = func(_ context.Context, wsp core.WorkspaceID) (string, error) {
			if wsp == c.Workspace {
				return "acme", nil
			}
			return "", nil
		}
	})
	tok := w.token(w.principal())
	other := ids.New(ids.PrefixWorkspace)
	cases := []struct {
		name, header string
		web          bool
		code         int
		problem      string
	}{
		{"none", "", false, http.StatusOK, ""},
		{"own id", string(w.wsp), false, http.StatusOK, ""},
		{"own slug", "acme", false, http.StatusOK, ""},
		{"other id, token", other, false, http.StatusForbidden, "workspace_mismatch"},
		{"other slug, token", "globex", false, http.StatusForbidden, "workspace_mismatch"},
		{"own slug, web", "acme", true, http.StatusOK, ""},
		{"other id, web", other, true, http.StatusNotFound, "workspace_unknown"},
		{"empty, web", "", true, http.StatusOK, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := w.principal()
			if c.web {
				p.WebSession = "wss_x"
			}
			w.authn.Principal = p
			var h []string
			if !c.web {
				h = append(h, "Authorization", "Bearer "+tok)
			}
			if c.header != "" {
				h = append(h, "Kelso-Workspace", c.header)
			}
			r := w.do("GET", "/v1/me", nil, h...)
			if r.code != c.code {
				t.Fatalf("status %d, want %d: %s", r.code, c.code, r.body)
			}
			if c.problem != "" && r.problem()["code"] != c.problem {
				t.Fatalf("problem %v, want %s", r.problem()["code"], c.problem)
			}
		})
	}
	// Two values are refused.
	w.authn.Principal = w.principal()
	req := httptest.NewRequest("GET", "https://gw.test/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Add("Kelso-Workspace", "acme")
	req.Header.Add("Kelso-Workspace", "acme")
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("two values: %d", rec.Code)
	}
}
