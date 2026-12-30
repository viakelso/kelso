package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/apitest"
)

// A caller of another workspace reaches the operations of class any and no other, with a token or a web session, and can't
// name the configured workspace on them. The ports here answer for whatever principal they are given, so only the server's
// own checks refuse: without them a handler that uses the configured workspace would act on it for a stranger. The
// operations come from the OpenAPI document, so a new one is covered when it is added.
func TestCallerOfAnotherWorkspaceReachesOnlyAny(t *testing.T) {
	w := newWorld(t)
	home := w.principal()
	foreign := home
	foreign.Workspace = core.WorkspaceID(ids.New(ids.PrefixWorkspace))

	send := func(op apitest.Op, p *core.Principal, web bool, header string) resp {
		t.Helper()
		r := op.Request(t, "https://gw.test")
		r.Header.Set("Kelso-Client", "web-admin")
		r.Header.Set("Kelso-Request", "1")
		if header != "" {
			r.Header.Set("Kelso-Workspace", header)
		}
		switch {
		case p == nil:
			r.Header.Set("X-Fake-Unauthenticated", "1")
		case web:
			q := *p
			q.WebSession = "wss_x"
			w.authn.Principal = q
		default:
			r.Header.Set("Authorization", "Bearer "+w.token(*p))
		}
		rec := httptest.NewRecorder()
		w.h.ServeHTTP(rec, r)
		return resp{code: rec.Code, h: rec.Header(), body: rec.Body.Bytes()}
	}
	for _, op := range apitest.Operations(t) {
		t.Run(op.ID, func(t *testing.T) {
			for _, web := range []bool{false, true} {
				// The same request from home gets past the check, so the refusals below are the check's.
				own := send(op, &home, web, "")
				if op.NeedsCaller() && own.problem()["code"] == "unauthenticated" {
					t.Fatalf("web %v, home caller: %d %s", web, own.code, own.body)
				}
				for _, header := range []string{"", string(foreign.Workspace), string(home.Workspace)} {
					r := send(op, &foreign, web, header)
					if op.NeedsCaller() && op.Workspace == openapi.WorkspaceAny {
						want := own
						if header == string(home.Workspace) {
							want = resp{code: http.StatusForbidden, body: []byte(`{"code":"workspace_mismatch"}`)}
							if web {
								want = resp{code: http.StatusNotFound, body: []byte(`{"code":"workspace_unknown"}`)}
							}
						}
						if r.code != want.code || r.problem()["code"] != want.problem()["code"] {
							t.Errorf("web %v, Kelso-Workspace %q: %d %s, want %d %s", web, header, r.code, r.body, want.code, want.body)
						}
						continue
					}
					if op.NeedsCaller() {
						if r.code != http.StatusUnauthorized || r.problem()["code"] != "unauthenticated" {
							t.Errorf("web %v, Kelso-Workspace %q: %d %s", web, header, r.code, r.body)
						}
						continue
					}
					// An operation open to anyone treats the stranger as anyone.
					if anon := send(op, nil, false, header); r.code != anon.code || r.h.Get("Location") != anon.h.Get("Location") {
						t.Errorf("web %v, Kelso-Workspace %q: %d %q, without credentials %d %q", web, header,
							r.code, r.h.Get("Location"), anon.code, anon.h.Get("Location"))
					}
				}
			}
		})
	}
}
