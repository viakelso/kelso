package main

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/changeset"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// A connection's create, adoption and refresh get their step-up details from the admin service; the admin service is
// read when the step-up is asked for, not when authn is made.
func TestPolicyStepUpDetailsRefresh(t *testing.T) {
	asked := false
	details := policyStepUpDetails(nil, nil, nil, nil, func() *admin.Admin { asked = true; return nil })
	p := core.Principal{Workspace: "wsp_test", ID: "usr_test"}
	for _, route := range []string{"/v1/admin/connections", "/v1/admin/connections/{connection}/adopt",
		"/v1/admin/connections/{connection}/refresh"} {
		asked = false
		_, err := details(context.Background(), p, core.StepUpRequest{Method: "POST", Route: route,
			Params: map[string]string{"connection": "con_x"}, Body: []byte(`{"plan":"x"}`)})
		if !asked || kelso.CodeOf(err) != problem.Internal {
			t.Fatalf("%s: the details didn't go to the admin service: asked %v, %v", route, asked, err)
		}
	}
	asked = false
	if _, err := details(context.Background(), p, core.StepUpRequest{Method: "POST",
		Route: "/v1/admin/connections/{connection}/remove", Params: map[string]string{"connection": "con_x"}}); err != nil || asked {
		t.Fatalf("another route: asked %v, %v", asked, err)
	}
}

// An app's change gets its step-up details (what it widens) from the registry, read from the body as the route reads
// it: a body that isn't an app's patch is refused before the registry is asked.
func TestPolicyStepUpDetailsAppChange(t *testing.T) {
	details := policyStepUpDetails(nil, nil, nil, nil, func() *admin.Admin { return nil })
	p := core.Principal{Workspace: "wsp_test", ID: "usr_test"}
	_, err := details(context.Background(), p, core.StepUpRequest{Method: "PATCH", Route: "/v1/admin/apps/{app}",
		Params: map[string]string{"app": "app_x"}, Body: []byte(`{"scopes":"not a list"}`)})
	if kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("the app change's details weren't read: %v", err)
	}
}

// The touch over a change set signs each item whole, not its summary alone: the item's request,
// every field of its body, and for a new or adopted connection what the gateway derives for it (its fence).
func TestChangeSetStepUpLines(t *testing.T) {
	v := changeset.View{Summary: "Widens what agents may do: 2 changes", ProposedBy: changeset.Actor{Name: "setup-agent"},
		Items: []changeset.Item{
			{Method: "POST", Path: "/v1/admin/connections", Route: "POST /v1/admin/connections",
				Body: json.RawMessage(`{"ceiling":{"write":"allow"},"connector":"github","label":"gh"}`),
				Diff: changeset.Diff{Summary: "Create connection gh"}},
			{Method: "POST", Path: "/v1/admin/connections/con_a/adopt", Route: "POST /v1/admin/connections/{connection}/adopt",
				Body: json.RawMessage(`{"shortcut":"read"}`), Diff: changeset.Diff{Summary: "Adopt connection con_a"}},
			{Method: "POST", Path: "/v1/admin/policies", Route: "POST /v1/admin/policies", Kind: changeset.KindPolicy,
				Body: json.RawMessage(`{"source":"` + strings.Repeat("# unchanged\n", 8000) + `rules: [allow]"}`),
				Diff: changeset.Diff{Summary: "Store a policy", Reasons: []string{"allows writes"},
					Lines:  []changeset.Line{{Op: " ", Text: "# unchanged"}, {Op: "-", Text: "rules: []"}, {Op: "+", Text: "rules: [allow]"}},
					Fields: []changeset.Field{{Name: "Writes", Value: "allow"}}}},
			{Method: "PUT", Path: "/v1/admin/permissions", Route: "PUT /v1/admin/permissions", Kind: changeset.KindPermissions,
				Body: json.RawMessage(`{"write":"allow"}`), Diff: changeset.Diff{Summary: "Writes: allow",
					Fields: []changeset.Field{{Name: "Writes", Value: "allow"}}, Reasons: []string{"allows writes"}}},
			{Method: "POST", Path: "/v1/admin/policies/3/activate", Route: "POST /v1/admin/policies/{version}/activate",
				Kind: changeset.KindPolicyActivate, Diff: changeset.Diff{Summary: "Activate policy version 3",
					Lines: []changeset.Line{{Op: "+", Text: "more: true"}}}},
		}}
	var asked []core.StepUpRequest
	derive := func(_ context.Context, _ core.Principal, r core.StepUpRequest) ([]string, error) {
		asked = append(asked, r)
		if !strings.HasPrefix(r.Route, "/v1/admin/connections") {
			return nil, nil
		}
		return []string{"fence of " + r.Route}, nil
	}
	lines, err := changeSetStepUpLines(context.Background(), core.Principal{Workspace: "wsp_test"}, v, derive)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Proposed by setup-agent: Widens what agents may do: 2 changes",
		"- Create connection gh", "  POST /v1/admin/connections", `  ceiling: {"write":"allow"}`, "  connector: github",
		"  label: gh", "  fence of /v1/admin/connections",
		"- Adopt connection con_a", "  POST /v1/admin/connections/con_a/adopt", "  shortcut: read",
		"  fence of /v1/admin/connections/{connection}/adopt",
		// A policy, an activation or the permission settings is signed by what it changes, as the gateway's diff states
		// it: the changed lines with their line numbers, the settings and why it widens, not the document whole.
		"- Store a policy", "  POST /v1/admin/policies", "  - line 2: rules: []", "  + line 2: rules: [allow]", "  Writes: allow",
		"  widens: allows writes",
		"- Writes: allow", "  PUT /v1/admin/permissions", "  Writes: allow", "  widens: allows writes",
		"- Activate policy version 3", "  POST /v1/admin/policies/3/activate", "  + line 1: more: true",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("lines\n%q\nwant\n%q", lines, want)
	}
	if len(asked) != 2 || asked[1].Params["connection"] != "con_a" || asked[0].Method != "POST" {
		t.Fatalf("derived for %+v", asked)
	}
}

type agentLoginsFunc func(core.AgentID, core.AgentLoginRequest) ([]string, error)

func (f agentLoginsFunc) AgentLoginStepUpDetails(_ context.Context, _ core.Principal, a core.AgentID, r core.AgentLoginRequest) ([]string, error) {
	return f(a, r)
}

func (f agentLoginsFunc) AgentResetStepUpDetails(_ context.Context, _ core.Principal, a core.AgentID) ([]string, error) {
	return []string{"a new key for " + string(a)}, nil
}

func (f agentLoginsFunc) AgentOfferStepUpDetails(_ context.Context, _ core.Principal, a core.AgentID, r core.AgentOfferRequest) ([]string, error) {
	return []string{fmt.Sprint("offer ", a, " ", r.Choice.Connections, r.Choice.EveryShared, r.Accept, r.Name)}, nil
}

func (f agentLoginsFunc) AgentAcceptStepUpDetails(_ context.Context, _ core.Principal, a core.AgentID, r core.AgentOfferAnswer) ([]string, error) {
	return []string{fmt.Sprint("accept ", a, " ", r.Offer, r.Name)}, nil
}

func (agentLoginsFunc) BundleStepUpDetails(context.Context, core.Principal, string, core.BundleWrite) ([]string, error) {
	return nil, nil
}

func (f agentLoginsFunc) AgentLimitsStepUpDetails(_ context.Context, _ core.Principal, a core.AgentID, version string, want core.LimitsOfAgent) ([]string, error) {
	return []string{fmt.Sprintf("%s at %s: %v %v %v", a, version, want.Connections, want.May, want.ReadOnly)}, nil
}

func (f agentLoginsFunc) WorkspaceAgentStepUpDetails(_ context.Context, _ core.Principal, act core.WorkspaceAgentAct, a core.AgentID,
	r core.WorkspaceAgentRequest) ([]string, error) {
	return []string{fmt.Sprint(act, " ", a, " ", r.Name, r.Choice.Connections, r.Choice.EveryShared)}, nil
}

// Whoever offers an agent, or accepts one, confirms what they sent, and a body that can't be read is refused.
func TestPolicyStepUpDetailsAgentOffer(t *testing.T) {
	details := policyStepUpDetails(nil, nil, nil, agentLoginsFunc(nil), func() *admin.Admin { return nil })
	for _, c := range []struct{ route, body, want string }{
		{"/v1/agents/{agent}/offer", `{"connections":["a"],"accept":true,"name":"n"}`, "offer agt_x [a] false truen"},
		{"/v1/admin/agent-offers/{agent}/accept", `{"offer":"aof_x","name":"n"}`, "accept agt_x aof_xn"},
	} {
		ask := func(body string) ([]string, error) {
			return details(context.Background(), core.Principal{}, core.StepUpRequest{Method: "POST", Route: c.route, Params: map[string]string{"agent": "agt_x"}, Body: []byte(body)})
		}
		if got, err := ask(c.body); err != nil || len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %q, %v", c.route, got, err)
		}
		if _, err := ask(`[]`); err == nil {
			t.Errorf("%s: a body of another kind is confirmed", c.route)
		}
	}
}

// Each route about an agent of the workspace is confirmed with the words for what it does, and not with those of another one.
func TestPolicyStepUpDetailsWorkspaceAgent(t *testing.T) {
	details := policyStepUpDetails(nil, nil, nil, agentLoginsFunc(nil), func() *admin.Admin { return nil })
	ask := func(method, route, body string) ([]string, error) {
		return details(context.Background(), core.Principal{}, core.StepUpRequest{Method: method, Route: route, Params: map[string]string{"agent": "agt_x"}, Body: []byte(body)})
	}
	for _, c := range []struct {
		method, route, body string
		act                 core.WorkspaceAgentAct
		rest                string
	}{
		{"POST", "/v1/admin/agents", `{"name":"n","jkt":"k","connections":["a"]}`, core.MakeWorkspaceAgent, "n[a] false"},
		{"PUT", "/v1/admin/agents/{agent}/connections", `{"every_shared":true}`, core.ChooseForWorkspaceAgent, "[] true"},
		{"POST", "/v1/admin/agents/{agent}/reset", "", core.ResetWorkspaceAgent, "[] false"},
	} {
		lines, err := ask(c.method, c.route, c.body)
		if want := fmt.Sprint(c.act, " agt_x ", c.rest); err != nil || len(lines) != 1 || lines[0] != want {
			t.Errorf("%s %s: %q, %v, want %q", c.method, c.route, lines, err, want)
		}
	}
	if _, _, err := httpapi.WorkspaceAgentActOf("DELETE /v1/admin/agents/{agent}", nil); err == nil {
		t.Error("an end is confirmed as something else")
	}
	if _, err := ask("POST", "/v1/admin/agents", `{"ttl":"soon"}`); err == nil {
		t.Error("a body that the route refuses")
	}
}

// The confirmation of an agent's login says what the token service says of the same request that the route carries out.
func TestPolicyStepUpDetailsAgentLogin(t *testing.T) {
	var agent core.AgentID
	var got core.AgentLoginRequest
	details := policyStepUpDetails(nil, nil, nil, agentLoginsFunc(func(a core.AgentID, r core.AgentLoginRequest) ([]string, error) {
		agent, got = a, r
		return []string{"a line"}, nil
	}), func() *admin.Admin { return nil })
	ask := func(body string) ([]string, error) {
		return details(context.Background(), core.Principal{Workspace: "wsp_test", ID: "dev_test"}, core.StepUpRequest{Method: "POST",
			Route: "/v1/agents/{agent}/login", Params: map[string]string{"agent": "agt_x"}, Body: []byte(body)})
	}
	lines, err := ask(`{"connections":["mail"],"ops":["mail.*"],"ttl":"48h"}`)
	if err != nil || len(lines) != 1 || agent != "agt_x" || got.TTL != 48*time.Hour || len(got.Connections) != 1 || len(got.Ops) != 1 {
		t.Errorf("%q, %v, asked for %s %+v", lines, err, agent, got)
	}
	agent = ""
	if _, err := ask(`{"ttl":"soon"}`); err == nil || agent != "" {
		t.Errorf("a body that the route refuses: %v", err)
	}
	lines, err = details(context.Background(), core.Principal{Workspace: "wsp_test", ID: "usr_test"}, core.StepUpRequest{Method: "POST",
		Route: "/v1/agents/{agent}/reset", Params: map[string]string{"agent": "agt_x"}})
	if err != nil || !slices.Equal(lines, []string{"a new key for agt_x"}) {
		t.Errorf("for a new key: %q, %v", lines, err)
	}
	// The state that the change was made from comes along: what it loosens depends on it.
	version := `"v1"`
	limits := func(version *string, body string) ([]string, error) {
		return details(context.Background(), core.Principal{Workspace: "wsp_test", ID: "usr_test"}, core.StepUpRequest{Method: "PUT",
			Route: "/v1/agents/{agent}/limits", Params: map[string]string{"agent": "agt_x"}, Body: []byte(body), ExpectedVersion: version})
	}
	lines, err = limits(&version, `{"connections":["mail"],"may":{"mail":["read"]},"read_only":true}`)
	if err != nil || !slices.Equal(lines, []string{"agt_x at v1: [mail] map[mail:[read]] true"}) {
		t.Errorf("for other limits: %q, %v", lines, err)
	}
	if lines, err = limits(nil, `{"read_only":false}`); err == nil {
		t.Errorf("for other limits without the state they are made from: %q", lines)
	}
}

type pairingLogins struct {
	agentLoginsFunc
	got  *core.DeviceDecision
	code *string
}

func (f pairingLogins) AgentPairingStepUpDetails(_ context.Context, _ core.Principal, code string, d core.DeviceDecision) ([]string, error) {
	*f.got = d
	*f.code = code
	return []string{"the pending machine and key"}, nil
}

// The device decision's dynamic review must receive the exact pairing choice, including an explicit false lifetime.
func TestPolicyStepUpDetailsAgentPairing(t *testing.T) {
	var got core.DeviceDecision
	var code string
	details := policyStepUpDetails(nil, nil, nil, pairingLogins{got: &got, code: &code}, func() *admin.Admin { return nil })
	lines, err := details(context.Background(), core.Principal{Workspace: "wsp_test", ID: "usr_test"}, core.StepUpRequest{Method: "POST", Route: "/v1/device-authorizations/{user_code}/decision", Params: map[string]string{"user_code": "PAIR-CODE"}, Body: []byte(`{"verdict":"approve","scopes":["ops:read"],"pairing":{"reach":"personal","until_ended":false}}`)})
	if err != nil || !slices.Equal(lines, []string{"the pending machine and key"}) || code != "PAIR-CODE" || got.Pairing == nil || got.Pairing.Reach != "personal" || got.Pairing.UntilEnded == nil || *got.Pairing.UntilEnded || !slices.Equal(got.Scopes, []string{"ops:read"}) {
		t.Fatalf("pairing review lost the decision: %v", err)
	}
}
