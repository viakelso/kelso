package httpapi

import (
	"net/http"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// refuseNotBuilt answers every operation the document marks x-kelso-not-built with not_implemented, without
// signing anybody in, looking anything up or interpreting the body, so that a client can tell "not here yet" from a wrong path.
// What Handler checks on every request, such as the form of Kelso-View and the size of the body, still comes first. No handler is generated for
// them; registering one too would panic here (two handlers for a pattern) rather than serve a half-built operation. They go
// through the generated routes' router, so that one without a workspace class stops the start as well.
func (s *Server) refuseNotBuilt(mux documented) {
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		return // New has read the same document and refused to start
	}
	for _, o := range ops {
		if o.NotBuilt {
			mux.HandleFunc(o.Method+" "+o.Route, func(w http.ResponseWriter, r *http.Request) {
				s.writeError(w, r, kelso.New(problem.NotImplemented, ""))
			})
		}
	}
}
