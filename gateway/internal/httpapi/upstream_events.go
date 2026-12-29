package httpapi

import (
	"context"
	"io"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// UpstreamEvent takes a provider's signed deprovisioning event (ADR-0027 §8). The provider calls it, not a browser:
// no session and no Kelso-Client header; the event's own signature is its authentication (upstream.Service.Event
// checks it, its time and replay, and ends what the person's link admitted).
func (s *Server) UpstreamEvent(ctx context.Context, req gen.UpstreamEventRequestObject) (gen.UpstreamEventResponseObject, error) {
	up, err := s.providers()
	if err != nil {
		return nil, err
	}
	id, err := idpID(req.Idp)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(req.Body) // read and bounded already (capture)
	if err != nil {
		return nil, kelso.Wrap(problem.InvalidInput, err, "event body")
	}
	if err := up.Event(ctx, id, info(ctx).r.Header, body); err != nil {
		return nil, err
	}
	return gen.UpstreamEvent202Response{}, nil
}
