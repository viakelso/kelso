package httpapi

import (
	"context"
	"net/http"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// ManagingTokens verifies management tokens (*tokens.Service).
type ManagingTokens interface {
	VerifyManaging(ctx context.Context, home core.WorkspaceID, req core.AccessRequest) (core.ManagingCaller, error)
}

// ManagingApps is what a managing app does about itself (*managed.Registry).
type ManagingApps interface {
	OwnKeys(ctx context.Context, by core.ManagingCaller) ([]managed.Key, error)
	RetireOwnKey(ctx context.Context, by core.ManagingCaller, kid string) (managed.Key, error)
}

// ManagedWorkspaces is what a managing app does with its workspaces (*managed.Workspaces).
type ManagedWorkspaces interface {
	Create(ctx context.Context, by core.ManagingCaller, external string, c managed.Choice) (w managed.Workspace, created bool, history string, err error)
	Get(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID) (managed.Workspace, string, error)
	List(ctx context.Context, by core.ManagingCaller, f managed.Filter) (list []managed.Workspace, more bool, history string, err error)
	SetPolicy(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, c managed.Choice) (managed.Workspace, string, error)
	Suspend(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID) (managed.Workspace, string, error)
	Resume(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID) (managed.Workspace, string, error)
	Delete(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, noGrace bool) (managed.Workspace, string, error)
	Restore(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID) (managed.Workspace, string, error)
	AddUser(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, external string) (u core.ExternalUser, created bool, err error)
	User(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, external string) (core.ExternalUser, error)
	RemoveUser(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, external string) (core.ExternalUser, error)
	ListConnections(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, f core.ManagedConnectionFilter) (list []core.ManagedConnection, more bool, err error)
	Disconnect(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID, con core.ConnectionID, now bool) (core.ManagedConnection, error)
	MayReadOutcome(ctx context.Context, by core.ManagingCaller, id core.WorkspaceID) (history string, err error)
}

// forManagingApps reports whether an operation with these scopes is a management route (37 API).
func forManagingApps(scopes []string) bool {
	return slices.Contains(scopes, core.ScopeWorkspacesManage)
}

// managingToken is the request's management token, unverified, if it has one.
func (s *Server) managingToken(ctx context.Context, r *http.Request) (core.AccessRequest, bool) {
	if s.cfg.Managing == nil {
		return core.AccessRequest{}, false
	}
	req, err := s.accessRequest(ctx, r)
	return req, err == nil && tokens.IsManaging(req.Token)
}

// verifyManaging verifies a management token and keeps whose it is for the log (auditRefusal), once that is proven.
func (s *Server) verifyManaging(ctx context.Context, token core.AccessRequest) (core.ManagingCaller, error) {
	by, err := s.cfg.Managing.VerifyManaging(ctx, s.cfg.Workspace, token)
	if by.App != "" {
		info(ctx).managing = &by
	}
	return by, err
}

// asManagingApp admits a managing app to a management route. It gets no principal, so nothing that asks for one runs for
// an app. Everybody else meets the checks of any other route, and has no such scope.
func (s *Server) asManagingApp(ctx context.Context, r *http.Request, token core.AccessRequest) (context.Context, error) {
	by, err := s.verifyManaging(ctx, token)
	info(ctx).tokenRefused = problem.TokenRefused(kelso.CodeOf(err))
	if err == nil {
		err = s.checkWorkspace(ctx, r, core.Principal{Workspace: s.cfg.Workspace})
	}
	if err != nil {
		s.auditRefusal(r, nil, err)
		return nil, err
	}
	reqbody.Authenticated(ctx)
	return core.WithManagingCaller(ctx, by), nil
}

// managingCaller returns the app that calls a management route, and the port that serves it.
func (s *Server) managingCaller(ctx context.Context) (core.ManagingCaller, ManagingApps, error) {
	by, ok := core.ManagingCallerFrom(ctx)
	if !ok {
		return by, nil, kelso.New(problem.Unauthenticated, "")
	}
	if s.cfg.ManagingApps == nil {
		return by, nil, notWired("managing apps")
	}
	return by, s.cfg.ManagingApps, nil
}

// ListManagingAppKeys lists the calling app's keys, retired ones too.
func (s *Server) ListManagingAppKeys(ctx context.Context, _ gen.ListManagingAppKeysRequestObject) (gen.ListManagingAppKeysResponseObject, error) {
	by, apps, err := s.managingCaller(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := apps.OwnKeys(ctx, by)
	if err != nil {
		return nil, err
	}
	out := gen.ListManagingAppKeys200JSONResponse{Items: make([]gen.ManagingAppKey, 0, len(keys))}
	for _, k := range keys {
		out.Items = append(out.Items, managingAppKey(k))
	}
	return out, nil
}

// RetireManagingAppKey retires a key of the calling app.
func (s *Server) RetireManagingAppKey(ctx context.Context, req gen.RetireManagingAppKeyRequestObject) (gen.RetireManagingAppKeyResponseObject, error) {
	by, apps, err := s.managingCaller(ctx)
	if err != nil {
		return nil, err
	}
	k, err := apps.RetireOwnKey(ctx, by, req.Kid)
	if err != nil {
		return nil, err
	}
	return gen.RetireManagingAppKey200JSONResponse(managingAppKey(k)), nil
}

func managingAppKey(k managed.Key) gen.ManagingAppKey {
	return gen.ManagingAppKey{Kid: k.Kid, Set: gen.ManagingAppKeySet(k.Set), AddedAt: k.Added, RetiredAt: k.Retired}
}
