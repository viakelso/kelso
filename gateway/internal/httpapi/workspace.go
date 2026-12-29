package httpapi

import (
	"context"
	"net/http"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// WorkspaceHeader is the request header naming the workspace a request is meant for (29 How a request names its
// workspace): a workspace id or slug, optional on every /v1 request.
const WorkspaceHeader = "Kelso-Workspace"

// WorkspaceSlugs returns a workspace's slug, for the Kelso-Workspace check.
type WorkspaceSlugs func(ctx context.Context, wsp core.WorkspaceID) (string, error)

// checkWorkspace checks the Kelso-Workspace header against the authenticated principal: with the header present, it
// must name the principal's workspace by id or slug. A token names its workspace by its claim, so another name is
// workspace_mismatch; a web session holds a grant for one workspace while an instance serves one, so another name is
// workspace_unknown, the same answer whether or not a workspace of that name exists (membership isn't disclosed).
func (s *Server) checkWorkspace(ctx context.Context, r *http.Request, p core.Principal) error {
	vals := r.Header.Values(WorkspaceHeader)
	if len(vals) == 0 {
		return nil
	}
	refuse := problem.WorkspaceMismatch
	if p.WebSession != "" {
		refuse = problem.WorkspaceUnknown
	}
	if len(vals) > 1 {
		return kelso.New(problem.InvalidInput, WorkspaceHeader+": one value")
	}
	name := vals[0]
	if name == string(p.Workspace) {
		return nil
	}
	if s.cfg.WorkspaceSlugs != nil && name != "" {
		slug, err := s.cfg.WorkspaceSlugs(ctx, p.Workspace)
		if err != nil {
			return err
		}
		if slug != "" && name == slug {
			return nil
		}
	}
	return kelso.New(refuse, "")
}
