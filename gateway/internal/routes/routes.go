// Package routes is the gateway's one way to register an HTTP route. A route is added together with its workspace class
// (29 How a request names its workspace), and a set with a route that has none yields no handler, so a gateway with a
// route nobody decided about doesn't start. The linter refuses net/http's own mux elsewhere in the gateway.
package routes

import (
	"fmt"
	"net/http"

	"viakelso.com/kelso/api/openapi"
)

// Set collects routes.
type Set struct {
	mux *http.ServeMux
	err error
}

// New returns an empty Set.
func New() *Set { return &Set{mux: http.NewServeMux()} }

// Handle adds the route with this http.ServeMux pattern. Without a class it is refused, and with it the whole Set.
func (s *Set) Handle(pattern string, class openapi.WorkspaceClass, h http.Handler) {
	if !class.Valid() {
		if s.err == nil {
			s.err = fmt.Errorf("route %q has no workspace class (home, any or credential)", pattern)
		}
		return
	}
	s.mux.Handle(pattern, h)
}

// Handler returns what serves the routes, or the error of the first one without a class.
func (s *Set) Handler() (*Handler, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &Handler{mux: s.mux}, nil
}

// Handler serves the routes of a Set. It doesn't give out its mux, which would take a route without a class.
type Handler struct{ mux *http.ServeMux }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.mux.ServeHTTP(w, r) }

// Pattern is the pattern of the route that serves r, or "".
func (h *Handler) Pattern(r *http.Request) string {
	_, p := h.mux.Handler(r)
	return p
}
