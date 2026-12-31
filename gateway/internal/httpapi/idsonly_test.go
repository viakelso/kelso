package httpapi_test

import (
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

const testGroup = "bgr_aaaaaaaaaaaaaaaaaaaaaaaaaa"

// A route added later that changes a connection or a broker group must take its id too. Every route of the API with one of
// them in its path is asked with a name, sent and as the request of a step-up.
func TestChangesTakeNoNames(t *testing.T) {
	w := newWorld(t)
	p := w.principal(core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeCatalogRead, core.ScopeAdminPolicy, core.ScopeAdminConnections,
		core.ScopeAdminPersonalConnections, core.ScopeAdminBrokers, core.ScopeAdminUsers, core.ScopeAdminApps)
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		t.Fatal(err)
	}
	values := strings.NewReplacer("{connection}", "work", "{group}", "corp", "{app}", ids.New(ids.PrefixApp), "{ws}", ids.New(ids.PrefixWorkspace))
	refused := func(name string, r resp, field string) {
		t.Helper()
		if d, _ := r.problem()["detail"].(string); r.code != http.StatusBadRequest || r.problem()["code"] != string(problem.InvalidInput) ||
			!strings.HasPrefix(d, field+": a change names the ") {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	n := 0
	for _, o := range ops {
		method := o.Method
		field := "connection"
		if strings.Contains(o.Route, "{group}") {
			field = "group"
		} else if !strings.Contains(o.Route, "{connection}") {
			continue
		}
		if method == http.MethodGet || strings.HasPrefix(o.Route, "/v1/managed-workspaces/") { // the second with a platform key only
			continue
		}
		called := false
		for _, tier := range []string{"/ops/{op}", "/http", "/graphql", "/mcp"} {
			called = called || o.Route == "/v1/connections/{connection}"+tier
		}
		if called {
			continue
		}
		n++
		refused(method+" "+o.Route, w.send(p, method, values.Replace(o.Route), map[string]any{}), field)
		refused("a step-up for "+method+" "+o.Route, w.send(p, http.MethodPost, "/v1/auth/step-up/options", map[string]any{
			"request_hash": "x", "request": map[string]any{"workspace": string(w.wsp), "method": method, "route": o.Route,
				"params": map[string]string{"connection": "work", "group": "corp"}}}), field)
	}
	if n < 15 {
		t.Fatalf("only %d routes asked", n)
	}
	for path, field := range map[string]string{"/v1/admin/connections": "broker_group", "/v1/admin/connections/confirmation": "broker_group",
		"/v1/admin/brokers/" + ids.New(ids.PrefixBroker) + "/move": "group"} {
		refused(path, w.send(p, http.MethodPost, path, map[string]any{"connector": "github", "label": "gh", field: "corp"}), field)
	}
}

// A held change never keeps a name: by the time somebody confirms the set it could lead to another connection or group.
func TestAProposalTakesNoNames(t *testing.T) {
	c := newCSWorld(t)
	c.activate("rules: []")
	con := "con_" + strings.Repeat("a", 26)
	watch := func(connection string) map[string]any {
		return map[string]any{"connection": connection, "kind": "github.issue.changed", "events": []string{"issue.created"},
			"subscription": ids.New(ids.PrefixSubscription)}
	}
	for _, tc := range []struct {
		named, byID map[string]any
	}{
		{item("POST", "/v1/admin/connections/work/disable", nil), item("POST", "/v1/admin/connections/"+con+"/disable", nil)},
		{item("POST", "/v1/admin/broker-groups/corp/join-tokens", map[string]any{}), item("POST", "/v1/admin/broker-groups/"+testGroup+"/join-tokens", map[string]any{})},
		{item("POST", "/v1/admin/broker-groups/corp/settings", map[string]any{"name": "lab"}), item("POST", "/v1/admin/broker-groups/"+testGroup+"/settings", map[string]any{"name": "lab"})},
		{item("POST", "/v1/admin/connections", map[string]any{"connector": "github", "label": "gh", "broker_group": "corp"}),
			item("POST", "/v1/admin/connections", map[string]any{"connector": "github", "label": "gh", "broker_group": testGroup})},
		{item("POST", "/v1/watches", watch("work")), item("POST", "/v1/watches", watch(con))},
	} {
		r := c.propose(c.agentP(c.agent), tc.named)
		if d, _ := r.problem()["detail"].(string); r.code != http.StatusBadRequest || !strings.HasPrefix(d, "item 1: ") || !strings.Contains(d, "by its id") {
			t.Errorf("%v: %d %s", tc.named, r.code, r.body)
		}
		if r := c.propose(c.agentP(c.agent), tc.byID); r.code != http.StatusCreated {
			t.Errorf("%v: %d %s", tc.byID, r.code, r.body)
		}
	}
	var list gen.ChangeSetList
	c.send(c.web(), http.MethodGet, "/v1/admin/change-sets", nil).json(&list)
	if len(list.ChangeSets) != 5 {
		t.Errorf("%d sets kept, want the five by id", len(list.ChangeSets))
	}
}
