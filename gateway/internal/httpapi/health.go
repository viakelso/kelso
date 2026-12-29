package httpapi

import (
	"context"

	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// /healthz and /readyz, outside /v1. They answer a status only, never a message, a value or workspace data.

// GetHealth answers that the process is up.
func (s *Server) GetHealth(context.Context, gen.GetHealthRequestObject) (gen.GetHealthResponseObject, error) {
	return gen.GetHealth200JSONResponse{Status: gen.HealthStatusOk}, nil
}

// GetReadiness answers whether the gateway can serve. Without Config.Ready it answers ok: a server that could be
// built has its required ports.
func (s *Server) GetReadiness(ctx context.Context, _ gen.GetReadinessRequestObject) (gen.GetReadinessResponseObject, error) {
	if s.cfg.Ready == nil {
		return gen.GetReadiness200JSONResponse{Status: gen.HealthStatusOk}, nil
	}
	checks := map[string]gen.HealthChecks{}
	ready := true
	for name, err := range s.cfg.Ready(ctx) {
		if err != nil {
			ready = ready && s.cfg.AdvisoryChecks[name]
			checks[name] = gen.HealthChecksFailing
			continue
		}
		checks[name] = gen.HealthChecksOk
	}
	if !ready {
		return gen.GetReadiness503JSONResponse{Status: gen.HealthStatusUnavailable, Checks: &checks}, nil
	}
	return gen.GetReadiness200JSONResponse{Status: gen.HealthStatusOk, Checks: &checks}, nil
}
