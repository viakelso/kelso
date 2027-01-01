package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// brokerAdmin answers the broker routes this test reaches; every other Admin method is unimplemented.
type brokerAdmin struct {
	httpapi.Admin
	calls []string
}

func (a *brokerAdmin) MoveBroker(context.Context, gen.MoveBrokerRequestObject) (gen.MoveBrokerResponseObject, error) {
	a.calls = append(a.calls, "move")
	return gen.MoveBroker200JSONResponse{Connections: []string{}}, nil
}

func (a *brokerAdmin) CreateBrokerGroup(context.Context, gen.CreateBrokerGroupRequestObject) (gen.CreateBrokerGroupResponseObject, error) {
	a.calls = append(a.calls, "create")
	return gen.CreateBrokerGroup201JSONResponse{}, nil
}

func (a *brokerAdmin) UpdateBrokerGroup(context.Context, gen.UpdateBrokerGroupRequestObject) (gen.UpdateBrokerGroupResponseObject, error) {
	a.calls = append(a.calls, "group")
	return gen.UpdateBrokerGroup200JSONResponse{}, nil
}

// What policy sees (a group's labels and required assurance, which group a broker's connections are in) needs
// admin:policy as well as admin:brokers; renaming a group needs admin:brokers only. The scope check comes before the
// step-up, so a missing scope is refused without a passkey prompt.
func TestPolicyRelevantBrokerEditsNeedAdminPolicy(t *testing.T) {
	adm := &brokerAdmin{}
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.Admin = adm })
	corp := ids.New(ids.PrefixBrokerGroup)
	brokersOnly := w.principal(core.ScopeAdminBrokers)
	for _, c := range []struct {
		path string
		body any
	}{
		{"/v1/admin/brokers/brk_x/move", map[string]any{"group": corp}},
		{"/v1/admin/broker-groups/" + corp + "/settings", map[string]any{"labels": map[string]string{"env": "dev"}}},
		{"/v1/admin/broker-groups/" + corp + "/settings", map[string]any{"required_assurance": "none"}},
		{"/v1/admin/broker-groups", map[string]any{"name": "dev", "labels": map[string]string{"env": "dev"}}},
	} {
		r := w.send(brokersOnly, http.MethodPost, c.path, c.body)
		if r.code != http.StatusForbidden || r.problem()["code"] != string(problem.InsufficientScope) {
			t.Fatalf("%s %v: %d %s", c.path, c.body, r.code, r.body)
		}
	}
	// A rename with admin:brokers alone passes the scope check and reaches the step-up.
	r := w.send(brokersOnly, http.MethodPost, "/v1/admin/broker-groups/"+corp+"/settings", map[string]any{"name": "corp2"})
	if r.problem()["code"] == string(problem.InsufficientScope) {
		t.Fatalf("rename refused for scope: %d %s", r.code, r.body)
	}
	if len(adm.calls) != 0 {
		t.Fatalf("reached Admin without a step-up: %v", adm.calls)
	}
	// Creating a group with labels takes a step-up even with admin:policy; a name only needs neither.
	both := w.principal(core.ScopeAdminBrokers, core.ScopeAdminPolicy)
	r = w.send(both, http.MethodPost, "/v1/admin/broker-groups", map[string]any{"name": "dev", "labels": map[string]string{"env": "dev"}})
	if r.code == http.StatusCreated || len(adm.calls) != 0 {
		t.Fatalf("labelled group created without a step-up: %d %s %v", r.code, r.body, adm.calls)
	}
	r = w.send(brokersOnly, http.MethodPost, "/v1/admin/broker-groups", map[string]any{"name": "plain"})
	if r.code != http.StatusCreated || len(adm.calls) != 1 {
		t.Fatalf("plain group: %d %s %v", r.code, r.body, adm.calls)
	}
}
