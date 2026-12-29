package fakegw

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
)

// Approval notification settings (ADR-0054): the top level only, like signed-in devices; PUT takes a step-up.

func notifyTop(ctx context.Context) bool { top, _ := ctx.Value(topKey{}).(bool); return top }

// GetNotificationSettings answers Notify.
func (g *Gateway) GetNotificationSettings(ctx context.Context, _ gen.GetNotificationSettingsRequestObject) (gen.GetNotificationSettingsResponseObject, error) {
	if !notifyTop(ctx) {
		return gen.GetNotificationSettingsdefaultApplicationProblemPlusJSONResponse{Body: Prob("insufficient_scope", 403, ""), StatusCode: 403}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.GetNotificationSettings200JSONResponse(g.Notify), nil
}

// PutNotificationSettings records the body and answers a configured Notify; a webhook gets a secret.
func (g *Gateway) PutNotificationSettings(ctx context.Context, req gen.PutNotificationSettingsRequestObject) (gen.PutNotificationSettingsResponseObject, error) {
	if !notifyTop(ctx) {
		return gen.PutNotificationSettingsdefaultApplicationProblemPlusJSONResponse{Body: Prob("insufficient_scope", 403, ""), StatusCode: 403}, nil
	}
	raw, _ := json.Marshal(req.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "PUT", Route: "/v1/me/notifications", Body: body}) {
		return gen.PutNotificationSettingsdefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.NotifyPuts = append(g.NotifyPuts, body)
	out := g.Notify
	out.Configured = true
	if id := req.Body.Destination; id != nil {
		d, ok := g.NotifyStaged[*id]
		if !ok {
			return gen.PutNotificationSettingsdefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, "staged"), StatusCode: 400}, nil
		}
		delete(g.NotifyStaged, *id)
		k := gen.NotificationSettingsKind(d.Kind)
		hint := string(k) + " …"
		out.Kind, out.Hint = &k, &hint
	}
	g.Notify = out
	return gen.PutNotificationSettings200JSONResponse(out), nil
}

// StageNotificationDestination records the destination under a new id; a webhook gets a secret.
func (g *Gateway) StageNotificationDestination(ctx context.Context, req gen.StageNotificationDestinationRequestObject) (gen.StageNotificationDestinationResponseObject, error) {
	if !notifyTop(ctx) {
		return gen.StageNotificationDestinationdefaultApplicationProblemPlusJSONResponse{Body: Prob("insufficient_scope", 403, ""), StatusCode: 403}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.NotifyStaged == nil {
		g.NotifyStaged = map[string]gen.NotificationDestination{}
	}
	id := fmt.Sprintf("nds_%026d", len(g.NotifyStaged)+len(g.NotifyPuts)+1)
	g.NotifyStaged[id] = *req.Body
	out := gen.StagedNotificationDestination{Id: id, Kind: gen.StagedNotificationDestinationKind(req.Body.Kind),
		Hint: string(req.Body.Kind) + " …", ExpiresAt: time.Now().Add(15 * time.Minute)}
	if req.Body.Webhook != nil {
		sec := "whsec_c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"
		out.WebhookSecret = &sec
	}
	return gen.StageNotificationDestination201JSONResponse(out), nil
}

// DeleteNotificationSettings forgets Notify.
func (g *Gateway) DeleteNotificationSettings(ctx context.Context, _ gen.DeleteNotificationSettingsRequestObject) (gen.DeleteNotificationSettingsResponseObject, error) {
	if !notifyTop(ctx) {
		return gen.DeleteNotificationSettingsdefaultApplicationProblemPlusJSONResponse{Body: Prob("insufficient_scope", 403, ""), StatusCode: 403}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Notify = gen.NotificationSettings{}
	return gen.DeleteNotificationSettings204Response{}, nil
}

// TestNotification counts the test.
func (g *Gateway) TestNotification(ctx context.Context, _ gen.TestNotificationRequestObject) (gen.TestNotificationResponseObject, error) {
	if !notifyTop(ctx) {
		return gen.TestNotificationdefaultApplicationProblemPlusJSONResponse{Body: Prob("insufficient_scope", 403, ""), StatusCode: 403}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.NotifyTests++
	return gen.TestNotification204Response{}, nil
}
