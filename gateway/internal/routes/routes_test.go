package routes_test

import (
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/gateway/internal/routes"
)

// One route without a class, or with one that doesn't exist, refuses the whole set, also when others come after it.
func TestRouteWithoutClassYieldsNoHandler(t *testing.T) {
	for _, class := range []openapi.WorkspaceClass{"", "every"} {
		s := routes.New()
		s.Handle("/old", openapi.WorkspaceHome, http.NotFoundHandler())
		if h, err := s.Handler(); err != nil || h == nil {
			t.Fatalf("classed: %v %v", h, err)
		}
		s.Handle("/new", class, http.NotFoundHandler())
		s.Handle("/", openapi.WorkspaceAny, http.NotFoundHandler())
		if h, err := s.Handler(); err == nil || h != nil || !strings.Contains(err.Error(), `"/new"`) {
			t.Fatalf("class %q: handler %v, err %v", class, h, err)
		}
	}
}
