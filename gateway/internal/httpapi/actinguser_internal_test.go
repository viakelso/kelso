package httpapi

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/pipeline"
)

// A product-stated user must remain distinct from a kelso sign-in in calls and approval requesters.
func TestActingUserIsNamedInCallsAndApprovals(t *testing.T) {
	for _, stated := range []bool{false, true} {
		var user *core.ActingUser
		if stated {
			user = &core.ActingUser{ID: "usr_customer", ExternalID: "customer-42", StatedBy: "app_product"}
		}
		call, err := callResult(pipeline.CallResponse{ActingUser: user, Status: pipeline.StatusOK})
		if err != nil {
			t.Fatal(err)
		}
		approval := genApproval(core.Approval{ActingUser: user, Requester: core.Chain{IDs: []core.PrincipalID{"usr_customer"}}}, nil)
		for name, value := range map[string]any{"call": call, "approval requester": approval.Requester} {
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			got, ok := fields["acting_user"]
			if ok != stated {
				t.Fatalf("%s: acting_user present %v, want %v", name, ok, stated)
			}
			if !stated {
				continue
			}
			var named core.ActingUser
			if err := json.Unmarshal(got, &named); err != nil {
				t.Fatal(err)
			}
			if named != *user {
				t.Fatalf("%s lost the product's statement", name)
			}
		}
	}
}
