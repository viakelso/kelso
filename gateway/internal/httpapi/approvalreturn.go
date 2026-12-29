package httpapi

import (
	"context"

	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// ApprovalReturns checks the return_to URL of the approval page and of the add-account link (27) (*apps.Registry).
// Config.ReturnTo is optional: without it checkApprovalReturn and checkAppReturn answer internal ("not available in
// this build").
type ApprovalReturns interface {
	ReturnTo(ctx context.Context, wsp core.WorkspaceID, approval core.ApprovalID, to string) (apps.ApprovalReturn, error)
	ReturnToApp(ctx context.Context, p core.Principal, app core.AppID, to string) (apps.ApprovalReturn, error)
}

// CheckAppReturn accepts a return_to URL of the add-account link for an app the caller consented to: only on the
// origin of a redirect URI registered for it.
func (s *Server) CheckAppReturn(ctx context.Context, req gen.CheckAppReturnRequestObject) (gen.CheckAppReturnResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if s.cfg.ReturnTo == nil {
		return nil, unavailable("the add-account link's return_to")
	}
	r, err := s.cfg.ReturnTo.ReturnToApp(ctx, p, core.AppID(req.App), req.Params.To)
	if err != nil {
		return nil, err
	}
	return gen.CheckAppReturn200JSONResponse(gen.AppReturn{Url: r.URL, Origin: r.Origin, App: string(r.App),
		AppName: r.AppName}), nil
}

// CheckApprovalReturn accepts a return_to URL for an approval the caller may view: only on the origin of a redirect
// URI registered for the app its requester acts with. Viewing comes first, so an approval the caller may not see
// is not_found whatever the URL.
func (s *Server) CheckApprovalReturn(ctx context.Context, req gen.CheckApprovalReturnRequestObject) (gen.CheckApprovalReturnResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if s.cfg.ReturnTo == nil {
		return nil, unavailable("the approval page's return_to")
	}
	id := core.ApprovalID(req.Approval)
	if _, err := s.cfg.Approvals.View(ctx, p, id); err != nil {
		return nil, err
	}
	r, err := s.cfg.ReturnTo.ReturnTo(ctx, p.Workspace, id, req.Params.To)
	if err != nil {
		return nil, err
	}
	return gen.CheckApprovalReturn200JSONResponse(gen.ApprovalReturn{Url: r.URL, Origin: r.Origin, App: string(r.App),
		AppName: r.AppName}), nil
}
