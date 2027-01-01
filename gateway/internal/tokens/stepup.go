package tokens

import (
	"encoding/json"

	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
)

// DeviceDecisionRoute is the OpenAPI route of the device decision, as it enters the step-up request hash.
const DeviceDecisionRoute = "/v1/device-authorizations/{user_code}/decision"

// StepUpHash computes the request hash a passkey step-up is bound to (05 Step-up):
// SHA-256(JCS({workspace, method, route, params, body, expected_version})), as authn.StepUpRequestHash does (a
// write-only value bound by its digest). workspace is the request's workspace, route the OpenAPI route template, params
// the path and query parameters as sent, body the JSON body as sent (nil: null), expectedVersion the If-Match value
// (nil: null).
func StepUpHash(workspace, method, route string, params map[string]string, body json.RawMessage, expectedVersion *string) ([32]byte, error) {
	return authn.StepUpRequestHash(core.StepUpRequest{Workspace: workspace, Method: method, Route: route, Params: params,
		Body: body, ExpectedVersion: expectedVersion})
}

// DeviceDecisionHash is the step-up request hash of a device decision. The token service computes it itself, so the
// assertion is bound to this user code, verdict and device name whatever the caller claims. The confirm page must
// request its challenge for exactly this request: POST DeviceDecisionRoute with params {"user_code": the code as in the
// path} and body {"verdict": verdict, "device_name": name} (device_name left out when empty), without If-Match, in the
// deciding user's workspace.
func DeviceDecisionHash(workspace, userCode, verdict, deviceName string, scopes ...string) ([32]byte, error) {
	return deviceDecisionHash(workspace, userCode, core.DeviceDecision{Verdict: verdict, DeviceName: deviceName, Scopes: scopes})
}

func deviceDecisionHash(workspace, userCode string, d core.DeviceDecision) ([32]byte, error) {
	verdict, deviceName, scopes := d.Verdict, d.DeviceName, d.Scopes
	body := map[string]any{"verdict": verdict}
	if deviceName != "" {
		body["device_name"] = deviceName
	}
	if scopes != nil {
		body["scopes"] = scopes
	}
	if d.Pairing != nil {
		body["pairing"] = d.Pairing
	}
	b, err := json.Marshal(body)
	if err != nil {
		return [32]byte{}, err
	}
	return StepUpHash(workspace, "POST", DeviceDecisionRoute, map[string]string{"user_code": userCode}, b, nil)
}
