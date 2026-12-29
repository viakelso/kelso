package httpapi

// Content release.

import (
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// ContentReleases asks for the release of withheld values (08 Withheld-content release); *content.Service
// implements it. Request holds an approval of kelso.content.release@1 for p; the value comes back once, through the
// approval's wait (ApprovalWait.internal).
type ContentReleases interface {
	Request(ctx context.Context, p core.Principal, id core.WithheldID) (core.Approval, error)
}

// ContentReleaseUnavailable is the detail of a release request when the gateway has no content release.
const ContentReleaseUnavailable = "content release is not available in this build: withheld values are not stored"

// RequestContentRelease holds an approval for the release of a withheld value: 202 with the approval and its wait
// URL (also in Location). An id the caller may not have, that was released or that was denied is not_found; one
// past its ttl is withheld_expired.
func (s *Server) RequestContentRelease(ctx context.Context, req gen.RequestContentReleaseRequestObject) (gen.RequestContentReleaseResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.WithheldId == "" {
		return nil, kelso.New(problem.InvalidInput, "withheld_id: required")
	}
	if s.cfg.Content == nil {
		return nil, kelso.New(problem.NotFound, ContentReleaseUnavailable)
	}
	a, err := s.cfg.Content.Request(ctx, p, core.WithheldID(req.Body.WithheldId))
	if err != nil {
		return nil, err
	}
	out := gen.ApprovalRequired{Status: gen.ApprovalRequiredStatusApprovalRequired, Call: nonEmpty(string(a.Call))}
	out.Approval.Id, out.Approval.Summary, out.Approval.ExpiresAt = string(a.ID), a.Summary, a.ExpiresAt
	out.Approval.WaitUrl = s.waitURL(a.ID)
	info(ctx).header.Set("Location", out.Approval.WaitUrl)
	return gen.RequestContentRelease202JSONResponse(out), nil
}
