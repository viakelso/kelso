package httpapi

import (
	"fmt"
	"net/http"
	"sync"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/routes"
)

// classOf is each operation's workspace class by handler name: the x-kelso-workspace of the embedded OpenAPI document.
var classOf = sync.OnceValues(func() (map[string]openapi.WorkspaceClass, error) { return classesOf(openapi.Spec) })

// classesOf reads the x-kelso-workspace of spec, by handler name. A missing one is an error, so that New refuses to
// start rather than serve a route nobody decided about. An operation that needs a principal takes its workspace from
// that caller, so the class credential, which admitWorkspace has no caller to check for, is refused on it.
func classesOf(spec []byte) (map[string]openapi.WorkspaceClass, error) {
	ops, err := openapi.Operations(spec)
	if err != nil {
		return nil, fmt.Errorf("httpapi: %w", err)
	}
	out := make(map[string]openapi.WorkspaceClass, len(ops))
	for _, o := range ops {
		name := handlerName(o.ID)
		switch {
		case !o.Workspace.Valid():
			return nil, fmt.Errorf("httpapi: openapi: %s %s (%s) has no x-kelso-workspace", o.Method, o.Route, o.ID)
		case o.Workspace == openapi.WorkspaceCredential && authOf[name] != authNone:
			return nil, fmt.Errorf("httpapi: openapi: %s %s (%s) takes a caller, so its x-kelso-workspace can't be credential",
				o.Method, o.Route, o.ID)
		}
		out[name] = o.Workspace
	}
	return out, nil
}

// routeClasses is each operation's workspace class by its route's pattern ("GET /v1/me").
func routeClasses() (map[string]openapi.WorkspaceClass, error) {
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		return nil, fmt.Errorf("httpapi: %w", err)
	}
	out := make(map[string]openapi.WorkspaceClass, len(ops))
	for _, o := range ops {
		out[o.Method+" "+o.Route] = o.Workspace
	}
	return out, nil
}

// documented is the router the generated code registers its routes on. It adds each to the set with its operation's
// class; a route that isn't in the document has none.
type documented struct {
	set     *routes.Set
	classes map[string]openapi.WorkspaceClass
}

func (d documented) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	d.set.Handle(pattern, d.classes[pattern], http.HandlerFunc(h))
}

// ServeHTTP is there for the generated code's interface: the set serves its routes.
func (documented) ServeHTTP(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }

// admitWorkspace refuses a caller of another workspace on every operation not of class any, however the caller
// authenticated: those handlers use the configured workspace and would act on it for a stranger. The refusal is the
// one an unknown credential gets, so it doesn't tell that the other workspace exists.
func (s *Server) admitWorkspace(op string, p core.Principal) error {
	if p.Workspace == s.cfg.Workspace {
		return nil
	}
	classes, err := classOf()
	if err != nil {
		return err
	}
	if classes[op] == openapi.WorkspaceAny {
		return nil
	}
	return kelso.New(problem.Unauthenticated, "")
}
