package httpapi

import (
	"context"

	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// HeldMail is the owner's view of an intake connection's held mail (32 Held mail). Every route takes a step-up:
// the view shows mail the never-pass lock withholds from agents (sign-in codes and links), and a release lets mail
// the forwarder check held through to them.
type HeldMail interface {
	ListHeldMail(ctx context.Context, req gen.ListHeldMailRequestObject) (gen.ListHeldMailResponseObject, error)
	OpenHeldMail(ctx context.Context, req gen.OpenHeldMailRequestObject) (gen.OpenHeldMailResponseObject, error)
	ReleaseHeldMail(ctx context.Context, req gen.ReleaseHeldMailRequestObject) (gen.ReleaseHeldMailResponseObject, error)
	DropHeldMail(ctx context.Context, req gen.DropHeldMailRequestObject) (gen.DropHeldMailResponseObject, error)
}

// stepUp checks the request's step-up before an Admin call.
func (s *Server) stepUp(ctx context.Context, header *string) error {
	if s.cfg.Admin == nil {
		return unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return err
	}
	return s.verifyStepUp(ctx, p, header)
}

// ListHeldMail delegates to Admin after the step-up.
func (s *Server) ListHeldMail(ctx context.Context, req gen.ListHeldMailRequestObject) (gen.ListHeldMailResponseObject, error) {
	if err := s.stepUp(ctx, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.ListHeldMail(ctx, req)
}

// OpenHeldMail delegates to Admin after the step-up.
func (s *Server) OpenHeldMail(ctx context.Context, req gen.OpenHeldMailRequestObject) (gen.OpenHeldMailResponseObject, error) {
	if err := s.stepUp(ctx, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.OpenHeldMail(ctx, req)
}

// ReleaseHeldMail delegates to Admin after the step-up.
func (s *Server) ReleaseHeldMail(ctx context.Context, req gen.ReleaseHeldMailRequestObject) (gen.ReleaseHeldMailResponseObject, error) {
	if err := s.stepUp(ctx, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.ReleaseHeldMail(ctx, req)
}

// DropHeldMail delegates to Admin after the step-up.
func (s *Server) DropHeldMail(ctx context.Context, req gen.DropHeldMailRequestObject) (gen.DropHeldMailResponseObject, error) {
	if err := s.stepUp(ctx, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	return s.cfg.Admin.DropHeldMail(ctx, req)
}
