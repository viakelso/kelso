package httpapi

import (
	"context"

	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// The browser hosts' routes delegate to Admin. Each one that changes a host takes a step-up: a copied web session must not
// enrol a machine, approve one, or cut one off.

// stepped returns the caller's Admin once the request's step-up is verified, and the context to call it with: it holds
// what the step-up showed (steppedUp), which a change compares under its lock. Without it the comparison finds nothing
// and passes.
func (s *Server) stepped(ctx context.Context, header *gen.StepUpHeader) (context.Context, Admin, error) {
	if s.cfg.Admin == nil {
		return ctx, nil, unavailable("administration")
	}
	p, err := principal(ctx)
	if err != nil {
		return ctx, nil, err
	}
	ctx, err = s.steppedUp(ctx, p, header)
	if err != nil {
		return ctx, nil, err
	}
	return ctx, s.cfg.Admin, nil
}

// CreateBrowserHostToken delegates to Admin after the step-up.
func (s *Server) CreateBrowserHostToken(ctx context.Context, req gen.CreateBrowserHostTokenRequestObject) (gen.CreateBrowserHostTokenResponseObject, error) {
	ctx, a, err := s.stepped(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return a.CreateBrowserHostToken(ctx, req)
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

// ApproveBrowserHost delegates to Admin after the step-up.
func (s *Server) ApproveBrowserHost(ctx context.Context, req gen.ApproveBrowserHostRequestObject) (gen.ApproveBrowserHostResponseObject, error) {
	ctx, a, err := s.stepped(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return a.ApproveBrowserHost(ctx, req)
}

// PauseBrowserHost delegates to Admin after the step-up.
func (s *Server) PauseBrowserHost(ctx context.Context, req gen.PauseBrowserHostRequestObject) (gen.PauseBrowserHostResponseObject, error) {
	ctx, a, err := s.stepped(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return a.PauseBrowserHost(ctx, req)
}

// ResumeBrowserHost delegates to Admin after the step-up.
func (s *Server) ResumeBrowserHost(ctx context.Context, req gen.ResumeBrowserHostRequestObject) (gen.ResumeBrowserHostResponseObject, error) {
	ctx, a, err := s.stepped(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return a.ResumeBrowserHost(ctx, req)
}

// WithdrawBrowserHost delegates to Admin after the step-up.
func (s *Server) WithdrawBrowserHost(ctx context.Context, req gen.WithdrawBrowserHostRequestObject) (gen.WithdrawBrowserHostResponseObject, error) {
	ctx, a, err := s.stepped(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return a.WithdrawBrowserHost(ctx, req)
}

// GiveUpBrowserHost delegates to Admin after the step-up, which showed the other people's profiles on the host.
func (s *Server) GiveUpBrowserHost(ctx context.Context, req gen.GiveUpBrowserHostRequestObject) (gen.GiveUpBrowserHostResponseObject, error) {
	ctx, a, err := s.stepped(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return a.GiveUpBrowserHost(ctx, req)
}
