package httpapi

import (
	"context"

	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// The browser hosts' routes delegate to Admin. Each one that changes a host takes a step-up: a copied web session must not
// cut a machine off, or let one in again.

// stepped returns the caller's Admin once the request's step-up is verified.
func (s *Server) stepped(ctx context.Context, header *gen.StepUpHeader) (Admin, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, header); err != nil {
		return nil, err
	}
	return s.cfg.Admin, nil
}

// ListBrowserHosts delegates to Admin.
func (s *Server) ListBrowserHosts(ctx context.Context, req gen.ListBrowserHostsRequestObject) (gen.ListBrowserHostsResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.ListBrowserHosts(ctx, req)
}

// GetBrowserHost delegates to Admin.
func (s *Server) GetBrowserHost(ctx context.Context, req gen.GetBrowserHostRequestObject) (gen.GetBrowserHostResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	return s.cfg.Admin.GetBrowserHost(ctx, req)
}

// PauseBrowserHost delegates to Admin after the step-up.
func (s *Server) PauseBrowserHost(ctx context.Context, req gen.PauseBrowserHostRequestObject) (gen.PauseBrowserHostResponseObject, error) {
	a, err := s.stepped(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return a.PauseBrowserHost(ctx, req)
}

// ResumeBrowserHost delegates to Admin after the step-up.
func (s *Server) ResumeBrowserHost(ctx context.Context, req gen.ResumeBrowserHostRequestObject) (gen.ResumeBrowserHostResponseObject, error) {
	a, err := s.stepped(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return a.ResumeBrowserHost(ctx, req)
}

// WithdrawBrowserHost delegates to Admin after the step-up.
func (s *Server) WithdrawBrowserHost(ctx context.Context, req gen.WithdrawBrowserHostRequestObject) (gen.WithdrawBrowserHostResponseObject, error) {
	a, err := s.stepped(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return a.WithdrawBrowserHost(ctx, req)
}

// GiveUpBrowserHost delegates to Admin after the step-up, which showed the other people's profiles on the host.
func (s *Server) GiveUpBrowserHost(ctx context.Context, req gen.GiveUpBrowserHostRequestObject) (gen.GiveUpBrowserHostResponseObject, error) {
	a, err := s.stepped(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return a.GiveUpBrowserHost(ctx, req)
}
