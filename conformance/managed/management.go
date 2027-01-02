package managed

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
)

// Management checks the management part of design 37 without requiring user assertions or connect sessions. Gateway
// and Product still require the whole contract; passing this suite alone is no claim to customer-account support.
func Management(ctx context.Context, t Target) ([]Failure, error) {
	return management(ctx, t, []Case{{"management discovery", managementDiscovery}, {"client authentication", caseClient}, {"proof", caseProof}, {"workspace management", managementWorkspaces}})
}

// Assertions checks the assertion grant and its work keys independently of account-connection support.
func Assertions(ctx context.Context, t Target) ([]Failure, error) {
	return management(ctx, t, []Case{{"assertion discovery", func(r *run) {
		managementDiscovery(r)
		a := r.is(r.send("discovery", "getDiscovery", get, r.url("/.well-known/kelso"), func(string) (http.Header, []byte) { return nil, nil }), http.StatusOK)
		features, _ := a.body["features"].([]any)
		r.check(slices.Contains(features, any("user_assertion_v1")), "discovery does not advertise user_assertion_v1")
	}}, {"key sets", caseKeySets}, {"assertion", caseAssertion}, {"stop", caseStop}, {"work keys", caseWork}})
}

func management(ctx context.Context, t Target, cases []Case) ([]Failure, error) {
	contract, err := LoadContract()
	if err != nil {
		return nil, err
	}
	if t.URL == "" || t.HTTP == nil || t.Operator == nil || t.App.Manage == nil || t.Other.Manage == nil {
		return nil, errors.New("a management target needs URL, HTTP, Operator and two apps' manage keys")
	}
	dpop, err := NewKey("", "ES256")
	if err != nil {
		return nil, err
	}
	return runCases(ctx, cases, func(r *run) {
		r.Target, r.contract, r.dpop, r.nonces = t, contract, dpop, map[string]string{}
		for _, app := range []Credentials{t.App, t.Other} {
			r.order(Order{Do: Start, App: app.ClientID})
			r.order(Order{Do: SetCeiling, App: app.ClientID, Ceiling: ceiling()})
		}
	}), nil
}

func managementDiscovery(r *run) {
	a := r.is(r.send("discovery", "getDiscovery", get, r.url("/.well-known/kelso"), func(string) (http.Header, []byte) { return nil, nil }), http.StatusOK)
	features, _ := a.body["features"].([]any)
	r.check(slices.Contains(features, any("managed_workspaces")), "discovery does not advertise managed_workspaces")
	list := r.is(r.manage(get, "", nil), http.StatusOK)
	r.check(a.text("history") != "" && a.text("history") == list.text("history"), "discovery and management have different histories")
}

func managementWorkspaces(r *run) {
	ws := r.workspace()
	path := "/" + ws
	first := r.is(r.manage(get, path, nil), http.StatusOK)
	repeated := r.is(r.manage(post, "", object{"external_id": first.text("external_id"), "policy": object{"read": "deny"}}), http.StatusOK)
	r.check(repeated.text("id") == ws && repeated.object("policy")["read"] == first.object("policy")["read"], "a repeated create changed the workspace")
	foreign := r.managing(r.Other)
	for _, method := range []string{get, del} {
		r.refused(r.api(foreign, method, "/v1/managed-workspaces"+path, nil), "workspace_unknown", "")
	}
	r.is(r.manage("PATCH", path, object{"policy": object{"read": "deny"}}), http.StatusOK)
	r.check(r.is(r.manage(get, path, nil), http.StatusOK).object("policy")["read"] == "deny", "the policy did not change")
	r.refused(r.manage("PATCH", path, object{"policy": object{"outward": "allow"}}), "ceiling_denied", "outward")
	user := path + "/users/u1"
	before := r.is(r.manage(get, user, nil), http.StatusOK)
	r.is(r.manage(del, user, nil), http.StatusOK)
	r.refused(r.manage(get, user, nil), "user_unknown", "")
	after := r.is(r.manage(put, user, nil), http.StatusCreated)
	r.check(before.text("id") != after.text("id"), "a removed user came back with its old id")
	r.is(r.manage(post, path+"/suspend", nil), http.StatusOK)
	r.check(r.is(r.manage(get, path, nil), http.StatusOK).text("state") == "suspended", "the workspace did not suspend")
	r.is(r.manage(post, path+"/resume", nil), http.StatusOK)
	r.is(r.manage(del, path, nil), http.StatusAccepted)
	r.check(r.is(r.manage(get, path, nil), http.StatusOK).text("state") == "deleting", "the workspace did not enter deletion")
	r.is(r.manage(post, path+"/restore", nil), http.StatusOK)
	r.check(r.is(r.manage(get, path, nil), http.StatusOK).text("state") == "active", "restoring did not return the workspace")
	token := r.managing(r.App)
	r.order(Order{Do: Stop, App: r.App.ClientID})
	r.refused(r.api(token, get, "/v1/managed-workspaces"+path, nil), "app_stopped", "")
	r.order(Order{Do: Start, App: r.App.ClientID})
	r.is(r.api(token, get, "/v1/managed-workspaces"+path, nil), http.StatusOK)
}

// Restart checks the state a restart must preserve, with one workspace rather than repeating the profile and lifecycle cases.
func Restart(ctx context.Context, t Target, restart func() error) ([]Failure, error) {
	return management(ctx, t, []Case{{"restart", func(r *run) {
		r.workCeiling()
		ws := r.workspace()
		chat := "chat-" + Random(20)
		access, _ := r.working(ws, "u1", chat, "new")
		h := r.helper(access)
		agents := r.agents(access, h)
		once := r.assertion(r.App, r.App.Act, ws, "u1", "catalog:read", nil)
		form := func() url.Values { return r.userForm(r.App, r.App.Act, once) }
		before := r.is(r.token("assertion before restart", form), http.StatusOK)
		act, manage := before.text("access_token"), r.managing(r.App)
		r.is(r.api(act, get, "/v1/catalog", nil), http.StatusOK)
		r.must(restart(), "restart")
		r.is(r.api(manage, get, "/v1/managed-workspaces/"+ws, nil), http.StatusOK)
		r.is(r.api(act, get, "/v1/catalog", nil), http.StatusOK)
		r.refused(r.token("assertion replay after restart", form), "assertion_invalid", "jti")
		after := r.is(r.exchange(r.App, ws, "u1", "catalog:read"), http.StatusOK)
		r.check(after.text("history") == before.text("history"), "restart changed the history")
		r.check(after.text("kelso_session") == before.text("kelso_session"), "restart changed the user's work session")
		access, _ = r.working(ws, "u1", chat, "continued")
		r.check(r.agents(access, h) == agents, "restart changed the session of a work key")
	}}})
}
