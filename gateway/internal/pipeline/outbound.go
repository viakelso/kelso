package pipeline

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/reach"
)

// checkOutbound runs step 4 on a call's stored input. A raw request's body is stored in base64, where no check finds
// anything: it is checked as the bytes that are sent, and a JSON body also as the values it stands for, since JSON may
// escape any character.
func (p *Pipeline) checkOutbound(ctx context.Context, d core.Descriptor, input json.RawMessage) error {
	if p.cfg.Outbound == nil {
		return nil
	}
	if err := p.cfg.Outbound.CheckOutbound(ctx, d, input); err != nil || !isRaw(d.Tier) {
		return err
	}
	var in reach.Input
	if err := decodeNumbers(input, &in); err != nil {
		return kelso.New(problem.InvalidInput, "input")
	}
	if len(in.Body) == 0 {
		return nil
	}
	forms := []any{string(in.Body)}
	if json.Valid(in.Body) {
		forms = append(forms, json.RawMessage(in.Body))
	}
	for _, body := range forms {
		b, err := json.Marshal(map[string]any{"body": body})
		if err != nil {
			return kelso.New(problem.InvalidInput, "body")
		}
		if err := p.cfg.Outbound.CheckOutbound(ctx, d, b); err != nil {
			return err
		}
	}
	return nil
}
