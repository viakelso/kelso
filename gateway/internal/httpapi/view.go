package httpapi

import (
	"net/http"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/view"
)

// viewMiddleware decodes the Kelso-View header once per /v1 request and puts the view in the request context
// (gateway/internal/view); handlers only read it from there. A request without the header gets no narrowing. A
// header that doesn't decode (not canonical JCS, over 4 KiB, two headers, an unknown member) is refused with
// invalid_input: ignoring it would widen what the caller asked for. The view is never authority: it only narrows
// what the token allows, and nothing logs it as such.
func (s *Server) viewMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/") {
			next.ServeHTTP(w, r)
			return
		}
		s.serveWithView(next, w, r)
	})
}

// WithView is viewMiddleware for a handler mounted outside Handler: the MCP endpoint (/mcp), which reads the same
// header.
func (s *Server) WithView(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveWithView(next, w, r) })
}

func (s *Server) serveWithView(next http.Handler, w http.ResponseWriter, r *http.Request) {
	v, ok, err := view.Parse(r.Header.Values(view.Header))
	if err != nil {
		// The decoder's reason names the rule the header broke, never its content.
		s.writeError(w, r, kelso.New(problem.InvalidInput, "Kelso-View: "+strings.TrimPrefix(err.Error(), "kelso-view: ")))
		return
	}
	if ok {
		r = r.WithContext(view.NewContext(r.Context(), v))
	}
	next.ServeHTTP(w, r)
}
