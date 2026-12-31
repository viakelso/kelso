package httpapi_test

import (
	"context"
	"net/http"
	"slices"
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

// A set kept by a gateway that still took names is refused as a whole, before the owner's touch is used up: the items before
// the one with a name would otherwise be made.
func TestAKeptSetWithANameChangesNothing(t *testing.T) {
	c, adm := newRenameWorld(t)
	touches, check := 0, c.authn.StepUp
	c.authn.StepUp = func(p core.Principal, h [32]byte, a core.StepUpAssertion) error { touches++; return check(p, h, a) }
	for name, tc := range map[string]struct {
		later map[string]any
		old   string // what makes the later item one from before
	}{
		"a connection in the path": {item("POST", "/v1/admin/connections/"+adm.id+"/disable", nil),
			`UPDATE change_set_items SET path = '/v1/admin/connections/work/disable' WHERE change_set_id = $1 AND idx = 1`},
		"a connection in the body": {item("POST", "/v1/watches", map[string]any{"connection": adm.id, "kind": "github.issue.changed",
			"events": []string{"issue.created"}, "subscription": ids.New(ids.PrefixSubscription)}),
			`UPDATE change_set_items SET body = jsonb_set(body, '{connection}', '"work"') WHERE change_set_id = $1 AND idx = 1`},
	} {
		v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/connections/"+adm.id+"/rename", map[string]any{"label": "home"}), tc.later)
		if tag, err := c.db.Admin.Exec(context.Background(), tc.old, v.Id); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("%s: %v %v", name, tag, err)
		}
		r := c.confirm(c.web(), v.Id, v.Digest, true)
		wantProblem(t, r, http.StatusConflict, problem.Conflict)
		if !strings.Contains(string(r.body), "item 2 names a connection") || !strings.Contains(string(r.body), "propose the set again") {
			t.Errorf("%s: %s", name, r.body)
		}
		var got gen.ChangeSet
		c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+v.Id, nil).json(&got)
		if adm.label != "work" || touches != 0 || got.Status != "proposed" || got.Items[0].Status != "pending" {
			t.Errorf("%s: label %q, %d touches used, set %s, item 1 %s", name, adm.label, touches, got.Status, got.Items[0].Status)
		}
	}
}

// A body field that names a connection or a broker group isn't found by its route's path. One that this list doesn't know
// needs a decision: an id only (bodyGroups, heldIDs), or a name too because the request changes neither.
func TestBodyFieldsThatNameAConnectionOrAGroup(t *testing.T) {
	known := []string{
		"POST /v1/admin/brokers/{broker}/move group",                   // id only
		"POST /v1/admin/connections broker_group",                      // id only
		"POST /v1/admin/connections/confirmation broker_group",         // id only
		"POST /v1/admin/policies/coverage connection",                  // a read
		"POST /v1/admin/policies/draft-rule connection",                // a read
		"POST /v1/agents/{agent}/login connections",                    // looked up once; the login keeps ids
		"POST /v1/auth/authorize/decision connections",                 // id only, by its own check
		"POST /v1/managed-workspaces/{ws}/connect-sessions connection", // id only, by its own check
		"POST /v1/ops/{op} connection",                                 // a call
		"POST /v1/policy/explain connection",                           // a read
		"POST /v1/watches connection",                                  // id only in a change set
	}
	bodies, err := openapi.BodyProperties(openapi.Spec)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for route, b := range bodies {
		for _, f := range b.Names {
			if strings.Contains(f, "connection") || strings.Contains(f, "group") {
				found = append(found, route+" "+f)
			}
		}
	}
	slices.Sort(found)
	if !slices.Equal(found, known) {
		t.Errorf("body fields:\n%s\nknown:\n%s", strings.Join(found, "\n"), strings.Join(known, "\n"))
	}
}
