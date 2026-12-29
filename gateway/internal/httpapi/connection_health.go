package httpapi

import (
	"context"

	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// ConnectionHealth is the connections' health view (22 Screens: Connections, Health): what Admin reports per
// visible connection, with a fix per issue. It reads only; admin:connections (scopeOf).
type ConnectionHealth interface {
	ListConnectionHealth(ctx context.Context, req gen.ListConnectionHealthRequestObject) (gen.ListConnectionHealthResponseObject, error)
	GetConnectionHealth(ctx context.Context, req gen.GetConnectionHealthRequestObject) (gen.GetConnectionHealthResponseObject, error)
}

// ListConnectionHealth delegates to Admin, with the locale the request asks for (the parameter, else
// Accept-Language).
func (s *Server) ListConnectionHealth(ctx context.Context, req gen.ListConnectionHealthRequestObject) (gen.ListConnectionHealthResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	loc := requestLocale(ctx, req.Params.Locale)
	req.Params.Locale = &loc
	return s.cfg.Admin.ListConnectionHealth(ctx, req)
}

// GetConnectionHealth delegates to Admin, with the request's locale as ListConnectionHealth.
func (s *Server) GetConnectionHealth(ctx context.Context, req gen.GetConnectionHealthRequestObject) (gen.GetConnectionHealthResponseObject, error) {
	if s.cfg.Admin == nil {
		return nil, unavailable("administration")
	}
	loc := requestLocale(ctx, req.Params.Locale)
	req.Params.Locale = &loc
	return s.cfg.Admin.GetConnectionHealth(ctx, req)
}
