package admin

import (
	"encoding/json"

	"viakelso.com/kelso/gateway/internal/core"
)

// ConnectionScopeStepUpDetails is what a passkey signs, beyond the summary, when it adopts or creates a connection: who
// may use the connection, shared or personal, as the request's body says. The step-up screen shows it under what the
// passkey signs and the logged summary ends with it. Any other route gets none.
func ConnectionScopeStepUpDetails(p core.Principal, req core.StepUpRequest) []string {
	if req.Method != "POST" || (req.Route != "/v1/admin/connections" && req.Route != "/v1/admin/connections/{connection}/adopt") {
		return nil
	}
	var b struct {
		Scope string  `json:"scope"`
		Owner *string `json:"owner"`
	}
	if json.Unmarshal(req.Body, &b) != nil {
		return nil
	}
	switch {
	case b.Scope == "personal" && b.Owner != nil && core.PrincipalID(*b.Owner) != p.Root():
		return []string{"Personal: only user " + *b.Owner + ", and agents acting for them, may use it."}
	case b.Scope == "personal":
		return []string{"Personal: only you, and agents acting for you, may use it."}
	case b.Scope == "shared" || req.Route == "/v1/admin/connections": // create makes any scope but personal shared
		return []string{"Shared: the workspace's members may use it, as the policy allows."}
	}
	return nil
}
