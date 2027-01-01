package httpapi

import (
	"maps"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/routes"
)

// A route the generated code registers, one of the managed workspaces, and one written by hand beside it, each stop the start without a class: New
// gives no server when the set gives no handler.
func TestUnclassifiedAPIRouteYieldsNoHandler(t *testing.T) {
	classes, err := routeClasses()
	if err != nil {
		t.Fatal(err)
	}
	set := routes.New()
	(&Server{}).register(set, classes)
	if _, err := set.Handler(); err != nil {
		t.Fatalf("the API as it is: %v", err)
	}
	for name, route := range map[string]string{"generated": "GET /v1/me", "managed": "GET /v1/managed-workspaces"} {
		missing := maps.Clone(classes)
		delete(missing, route)
		set = routes.New()
		(&Server{}).register(set, missing)
		if _, err := set.Handler(); err == nil || !strings.Contains(err.Error(), `"`+route+`"`) {
			t.Fatalf("a %s route without a class: %v", name, err)
		}
	}
	set = routes.New()
	(&Server{}).register(set, classes)
	set.Handle("POST /v1/new", "", http.NotFoundHandler())
	if _, err := set.Handler(); err == nil || !strings.Contains(err.Error(), `"POST /v1/new"`) {
		t.Fatalf("a route written by hand without a class: %v", err)
	}
}

// New refuses to start on an operation without a class, and on one that takes a caller but says its workspace comes from
// a credential: admitWorkspace couldn't tell that it has to check that caller.
func TestClassesOfRefusesAnUnclassifiedOperation(t *testing.T) {
	op := func(id, ext string) []byte {
		return []byte("paths:\n  /v1/x:\n    get:\n      operationId: " + id + "\n" + ext)
	}
	for name, spec := range map[string][]byte{
		"missing":                            op("getMe", ""),
		"missing on a public operation":      op("getHealth", ""),
		"unknown":                            op("getMe", "      x-kelso-workspace: every\n"),
		"credential where a caller is taken": op("getMe", "      x-kelso-workspace: credential\n"),
		"credential where one is optional":   op("oauthAuthorize", "      x-kelso-workspace: credential\n"),
	} {
		if _, err := classesOf(spec); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	got, err := classesOf(op("oauthToken", "      x-kelso-workspace: credential\n"))
	if err != nil || got["OauthToken"] != "credential" {
		t.Fatalf("a credential on a public operation: %v %v", got, err)
	}
}
