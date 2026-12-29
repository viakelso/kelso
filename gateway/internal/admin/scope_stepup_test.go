package admin_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
)

// What a passkey signs when it adopts or creates a connection names who may use it, shared or personal: the choice the
// passkey confirms. Other routes get no line.
func TestConnectionScopeStepUpDetails(t *testing.T) {
	me := core.Principal{Chain: core.Chain{IDs: []core.PrincipalID{"usr_me"}}}
	const adopt, create = "/v1/admin/connections/{connection}/adopt", "/v1/admin/connections"
	shared := []string{"Shared: the workspace's members may use it, as the policy allows."}
	mine := []string{"Personal: only you, and agents acting for you, may use it."}
	for _, c := range []struct {
		method, route, body string
		want                []string
	}{
		{"POST", adopt, `{"label":"x","scope":"shared"}`, shared},
		{"POST", adopt, `{"label":"x","scope":"personal"}`, mine},
		{"POST", adopt, `{"label":"x","scope":"personal","owner":"usr_me"}`, mine},
		{"POST", adopt, `{"label":"x","scope":"personal","owner":"usr_bob"}`, []string{"Personal: only user usr_bob, and agents acting for them, may use it."}},
		{"POST", create, `{"label":"x","connector":"github"}`, shared},
		{"POST", create, `{"label":"x","connector":"github","scope":"personal"}`, mine},
		// Create treats any scope but personal as shared, so its line says shared.
		{"POST", create, `{"label":"x","connector":"github","scope":"team"}`, shared},
		{"POST", adopt, `{"label":"x","scope":"team"}`, nil}, // refused by the adopt handler
		{"POST", "/v1/admin/connections/{connection}/rename", `{"label":"x","scope":"shared"}`, nil},
		{"POST", adopt, `not json`, nil},
	} {
		got := admin.ConnectionScopeStepUpDetails(me, core.StepUpRequest{Method: c.method, Route: c.route, Body: json.RawMessage(c.body)})
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s: %q, want %q", c.route, c.body, got, c.want)
		}
	}
}
