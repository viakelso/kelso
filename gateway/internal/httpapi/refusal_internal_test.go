package httpapi

import (
	"regexp"
	"strings"
	"testing"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/routes"
)

// A management route added later writes no name of the product's either: its path is under one that logPath knows, and a parameter
// is filled in only if it is listed as an id of kelso's own. Every other route keeps its path, so that an operator sees which one
// failed.
func TestLogPathOfEveryManagementRoute(t *testing.T) {
	s, set := &Server{}, routes.New()
	classes, err := routeClasses()
	if err != nil {
		t.Fatal(err)
	}
	s.register(set, classes)
	if s.mux, err = set.Handler(); err != nil {
		t.Fatal(err)
	}
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		t.Fatal(err)
	}
	param, wsp, seen := regexp.MustCompile(`\{[^}]+\}`), ids.New(ids.PrefixWorkspace), 0
	for _, op := range ops {
		named := param.ReplaceAllString(op.Route, "max-mustermann")
		if !forManagingApps(op.Scopes) {
			if got := s.logPath(named); got != named {
				t.Errorf("%s %s: logged as %s", op.Method, named, got)
			}
			continue
		}
		seen++
		if got := s.logPath(named); got != op.Route {
			t.Errorf("%s %s: logged as %s", op.Method, named, got)
		}
		known := strings.ReplaceAll(op.Route, "{ws}", wsp)
		if got := s.logPath(param.ReplaceAllString(known, "max-mustermann")); got != known {
			t.Errorf("%s %s: logged as %s", op.Method, known, got)
		}
	}
	if seen == 0 {
		t.Fatal("no management route in the document")
	}
	for path, want := range map[string]string{
		"/v1/managed-workspaces/" + wsp + "/users/max/mustermann": "/v1/managed-workspaces/…",
		"/v1/managed-workspaces/" + wsp + "/users/max?":           "/v1/managed-workspaces/…",
		"/v1//managed-workspaces/" + wsp + "/users/max":           "/v1/managed-workspaces/" + wsp + "/users/{external_id}",
		"/v1/me/../managed-workspaces/" + wsp + "/people/max":     "/v1/managed-workspaces/…",
		"/v1/managing-app/max":                                    "/v1/managing-app/…",
		"/v1/managed-workspace/" + wsp + "/users/max":             "/v1/…",
		"/v1/Managed-Workspaces/" + wsp + "/users/max":            "/v1/…",
		"/V1/managed-workspaces/" + wsp + "/users/max":            "/…",
		"/api/v1/managed-workspaces/" + wsp + "/users/max":        "/…",
		"/v1/connections/con_1":                                   "/v1/connections/con_1",
		"/oauth2/token":                                           "/oauth2/token",
		"/.well-known/oauth-protected-resource/mcp":               "/.well-known/oauth-protected-resource/mcp",
	} {
		if got := s.logPath(path); got != want {
			t.Errorf("%s: logged as %s, want %s", path, got, want)
		}
	}
}
