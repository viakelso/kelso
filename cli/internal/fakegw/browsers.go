package fakegw

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/conformance/testkit/canary"
	kelso "viakelso.com/kelso/sdk/go"
)

// BrowserHostJoin is the secret of every browser host's join token the fake makes: a canary, so that the harness
// finds it in any output.
var BrowserHostJoin = "kelso_join_bht1_" + canary.New("browser-join")

// CreateBrowserHostToken makes a browser host's join token after a step-up. A token with a key is local.
func (g *Gateway) CreateBrowserHostToken(_ context.Context, req gen.CreateBrowserHostTokenRequestObject) (gen.CreateBrowserHostTokenResponseObject, error) {
	if req.Body == nil {
		return gen.CreateBrowserHostTokendefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, ""), StatusCode: 400}, nil
	}
	body := map[string]any{"name": req.Body.Name, "scope": string(req.Body.Scope)}
	if req.Body.Machine != nil {
		body["machine"] = *req.Body.Machine
	}
	if req.Body.Key != nil {
		body["key"] = *req.Body.Key
	}
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/browser-hosts/join-tokens", Body: body}) {
		return gen.CreateBrowserHostTokendefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	g.BrowserHostTokens = append(g.BrowserHostTokens, *req.Body)
	g.mu.Unlock()
	b64 := base64.RawURLEncoding.EncodeToString
	tb := sha256.Sum256([]byte("trust-bundle"))
	return gen.CreateBrowserHostToken201JSONResponse{
		Id: "join_bht1", Token: BrowserHostJoin, GatewayUrl: g.URL(), GatewayIdentity: b64(g.joinTokenGID()),
		TrustBundleHash: b64(tb[:]), ExpiresAt: g.now().Add(10 * time.Minute).UTC().Truncate(time.Second), Local: req.Body.Key != nil,
	}, nil
}
