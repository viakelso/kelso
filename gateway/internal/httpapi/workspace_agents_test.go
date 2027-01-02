package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// workspaceAgents notes what it was asked to do.
type workspaceAgents struct {
	core.WorkspaceAgentAdmin
	did     []string
	list    []core.WorkspaceAgent
	request core.WorkspaceAgentRequest
}

func (a *workspaceAgents) ListWorkspaceAgents(context.Context, core.Principal) ([]core.WorkspaceAgent, error) {
	return a.list, nil
}

func (a *workspaceAgents) CreateWorkspaceAgent(_ context.Context, _ core.Principal, r core.WorkspaceAgentRequest) (core.AgentLogin, error) {
	a.did, a.request = append(a.did, "make"), r
	return core.AgentLogin{RefreshTokens: map[string]string{"/v1": "first"}}, nil
}

func (a *workspaceAgents) SetWorkspaceAgentChoice(_ context.Context, _ core.Principal, _ core.AgentID, c core.ConnectionChoice, stepped bool) (core.WorkspaceAgent, error) {
	if !stepped && c.EveryShared {
		return core.WorkspaceAgent{}, kelso.New(problem.StepUpRequired, "")
	}
	a.did, a.request = append(a.did, "choose"), core.WorkspaceAgentRequest{Choice: c}
	return core.WorkspaceAgent{}, nil
}

func (a *workspaceAgents) ResetWorkspaceAgentKey(context.Context, core.Principal, core.AgentID) (core.AgentKeyCode, error) {
	a.did = append(a.did, "reset")
	return core.AgentKeyCode{Code: "BCDF-GHJK", ExpiresAt: time.Now()}, nil
}

func (a *workspaceAgents) EndWorkspaceAgent(context.Context, core.Principal, core.AgentID) error {
	a.did = append(a.did, "end")
	return nil
}

func (a *workspaceAgents) ListAgentOffers(context.Context, core.Principal) ([]core.AgentOffer, error) {
	return []core.AgentOffer{{ID: "aof_x", Agent: "agt_x", Name: "nightly\u202e", By: "usr_x", Given: []core.GivenConnection{{ID: "con_a", Label: "a", Connector: "github", May: []string{"read"}}}}}, nil
}

func (a *workspaceAgents) AcceptAgentOffer(_ context.Context, _ core.Principal, _ core.AgentID, r core.AgentOfferAnswer) (core.AgentKeyCode, error) {
	a.did = append(a.did, "accept "+r.Offer+" "+r.Name)
	return core.AgentKeyCode{Code: "BCDF-GHJK", ExpiresAt: time.Now()}, nil
}

func (a *workspaceAgents) DeclineAgentOffer(_ context.Context, _ core.Principal, _ core.AgentID, offer string) error {
	a.did = append(a.did, "decline "+offer)
	return nil
}

func (a *workspaceAgents) SetAgentResponsible(_ context.Context, _ core.Principal, _ core.AgentID, user core.UserID) (core.WorkspaceAgent, error) {
	a.did = append(a.did, "ask "+string(user))
	return core.WorkspaceAgent{}, nil
}

// offering is a person's side of a hand-over.
type offering struct {
	core.DeviceAdmin
	did []string
}

func (o *offering) OfferAgent(_ context.Context, _ core.Principal, a core.AgentID, r core.AgentOfferRequest) (core.AgentOffered, error) {
	o.did = append(o.did, fmt.Sprint("offer ", a, " ", r.Choice.Connections, r.Choice.EveryShared, r.Accept, r.Name))
	if r.Accept {
		return core.AgentOffered{Code: &core.AgentKeyCode{Code: "BCDF-GHJK"}}, nil
	}
	return core.AgentOffered{Offer: &core.AgentOffer{ID: "aof_x"}}, nil
}

func (o *offering) WithdrawAgentOffer(context.Context, core.Principal, core.AgentID) error {
	o.did = append(o.did, "withdraw")
	return nil
}

// Offering and accepting each take a fresh confirmation of their own; an offer that is refused, taken back or read needs none. A member
// has no say about the workspace's side, and the code for the new key stays in no cache.
func TestHandOverRoutes(t *testing.T) {
	a, d := &workspaceAgents{}, &offering{}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.WorkspaceAgents, c.Devices = a, d })
	admin, member := w.principal(core.ScopeAdminUsers, core.ScopeAdminConnections), w.principal(core.ScopeOpsRead)
	const mine, offers = "/v1/agents/agt_x/offer", "/v1/admin/agent-offers"
	for _, c := range []struct {
		did, method, path string
		body              any
		want              int
		person, step      bool
		once              bool
	}{
		{"offer agt_x [a] false false", http.MethodPost, mine, map[string]any{"connections": []string{"a"}}, http.StatusCreated, true, true, false},
		{"offer agt_x [] true truen", http.MethodPost, mine, map[string]any{"every_shared": true, "accept": true, "name": "n"}, http.StatusCreated, true, true, true},
		{"withdraw", http.MethodDelete, mine, nil, http.StatusNoContent, true, false, false},
		{"", http.MethodGet, offers, nil, http.StatusOK, false, false, false},
		{"accept aof_x n", http.MethodPost, offers + "/agt_x/accept", map[string]any{"offer": "aof_x", "name": "n"}, http.StatusCreated, false, true, true},
		{"decline aof_x", http.MethodPost, offers + "/agt_x/decline", map[string]any{"offer": "aof_x"}, http.StatusNoContent, false, false, false},
		{"ask usr_x", http.MethodPut, "/v1/admin/agents/agt_x/responsible", map[string]any{"user": "usr_x"}, http.StatusOK, false, false, false},
	} {
		name := c.method + " " + c.path
		did := func() string { return strings.Join(append(a.did, d.did...), ", ") }
		a.did, d.did = nil, nil
		if !c.person {
			if r := w.send(member, c.method, c.path, c.body, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden || did() != "" {
				t.Errorf("%s as a member: %d %s, did %s", name, r.code, r.body, did())
			}
		}
		if c.step {
			if r := w.send(admin, c.method, c.path, c.body); r.code != http.StatusUnauthorized || r.problem()["code"] != string(problem.StepUpRequired) || did() != "" {
				t.Errorf("%s without a step-up: %d %s, did %s", name, r.code, r.body, did())
			}
		}
		r := w.send(admin, c.method, c.path, c.body, "Kelso-Step-Up", stepUpHeader())
		if r.code != c.want || did() != c.did || c.once && r.h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %v %s, did %s", name, r.code, r.h, r.body, did())
		}
		if strings.Contains(string(r.body), "\u202e") {
			t.Errorf("%s: a name goes out as it came: %s", name, r.body)
		}
	}
}

// The list says whom to ask about an agent by name, made safe to show, and that they are no longer here.
func TestWhomToAskInTheList(t *testing.T) {
	a := &workspaceAgents{list: []core.WorkspaceAgent{{Responsible: "usr_x", ResponsibleName: "Ada\x1b[31m", ResponsibleInactive: true}, {Responsible: "usr_y", ResponsibleName: "Bo"}}}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.WorkspaceAgents = a })
	var got struct {
		Items []struct {
			Name     string `json:"responsible_name"`
			Inactive bool   `json:"responsible_inactive"`
		} `json:"items"`
	}
	r := w.send(w.principal(core.ScopeAdminUsers, core.ScopeAdminConnections), http.MethodGet, "/v1/admin/agents", nil)
	if json.Unmarshal(r.body, &got) != nil || len(got.Items) != 2 || !strings.HasPrefix(got.Items[0].Name, "Ada") || strings.Contains(got.Items[0].Name, "\x1b") ||
		!got.Items[0].Inactive || got.Items[1].Name != "Bo" || got.Items[1].Inactive {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

// Each change of an agent of the workspace needs the right, and what gives it more a fresh confirmation too; without them it does
// nothing. What is shown once stays in no cache.
func TestWorkspaceAgentRoutes(t *testing.T) {
	a := &workspaceAgents{}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.WorkspaceAgents = a })
	admin, member := w.principal(core.ScopeAdminUsers, core.ScopeAdminConnections), w.principal(core.ScopeOpsRead)
	const all = "/v1/admin/agents"
	one := all + "/agt_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, c := range []struct {
		did, method, path string
		body              any
		want              int
		once              bool
	}{
		{"make", http.MethodPost, all, map[string]any{"name": "n", "jkt": "k", "connections": []string{"a"}, "may": map[string]any{"a": []string{"read"}}, "ttl": "48h", "ops": []string{"github.*"}}, http.StatusCreated, true},
		{"choose", http.MethodPut, one + "/connections", map[string]any{"every_shared": true}, http.StatusOK, false},
		{"reset", http.MethodPost, one + "/reset", nil, http.StatusCreated, true},
		{"end", http.MethodDelete, one, nil, http.StatusNoContent, false},
	} {
		a.did = nil
		if r := w.send(member, c.method, c.path, c.body, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden || len(a.did) != 0 {
			t.Errorf("%s as a member: %d %s, did %v", c.did, r.code, r.body, a.did)
		}
		if c.did == "end" { // stopping one mustn't wait for a passkey
		} else if r := w.send(admin, c.method, c.path, c.body); r.code != http.StatusUnauthorized || r.problem()["code"] != string(problem.StepUpRequired) || len(a.did) != 0 {
			t.Errorf("%s without a step-up: %d %s, did %v", c.did, r.code, r.body, a.did)
		}
		r := w.send(admin, c.method, c.path, c.body, "Kelso-Step-Up", stepUpHeader())
		if r.code != c.want || strings.Join(a.did, " ") != c.did || c.once && r.h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %v %s, did %v", c.did, r.code, r.h, r.body, a.did)
		}
		switch q := a.request; c.did {
		case "make":
			if q.Name != "n" || q.JKT != "k" || len(q.Choice.Connections) != 1 || q.Choice.EveryShared || q.Login.TTL != 48*time.Hour ||
				len(q.Login.Ops) != 1 || len(q.Choice.May["a"]) != 1 || q.Login.May != nil || q.Login.Connections != nil {
				t.Errorf("asked for %+v", q)
			}
		case "choose":
			if !q.Choice.EveryShared || q.Choice.Connections != nil {
				t.Errorf("asked for %+v", q)
			}
		}
	}
	a.did = nil
	for _, r := range []resp{w.send(admin, http.MethodPut, one+"/connections", map[string]any{"every_shared": false, "connections": []string{"a"}}),
		w.send(admin, http.MethodDelete, one, nil)} {
		if r.code >= 300 {
			t.Errorf("taking away without a step-up: %d %s", r.code, r.body)
		}
	}
	if strings.Join(a.did, " ") != "choose end" {
		t.Errorf("did %v", a.did)
	}
}

// Before an agent is made or a policy is saved, the rules about roles that will hold for these agents are named with the connections and
// the agents they meet. A personal connection is never one of them, and isn't told apart from one that doesn't exist.
func TestRulesThatHoldForAgentsOfTheWorkspace(t *testing.T) {
	con := func(id, label, scope string) catalog.Connection {
		return catalog.Connection{Ref: core.ConnectionRef{ID: core.ConnectionID(id), Label: label, Scope: scope}}
	}
	a := &workspaceAgents{list: []core.WorkspaceAgent{
		{SignedInDevice: core.SignedInDevice{Name: "nightly"}, Given: []core.GivenConnection{{ID: "con_a"}}},
		{SignedInDevice: core.SignedInDevice{Name: "digest"}, EveryShared: true},
		{SignedInDevice: core.SignedInDevice{Name: "listed-nowhere"}, EveryShared: true, LeftOut: []core.GivenConnection{{ID: "con_a"}, {ID: "con_b"}}},
	}}
	var source string
	w, _ := appsWorld(t, func(c *httpapi.Config) {
		c.WorkspaceAgents = a
		c.Connections = func(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
			return []catalog.Connection{con("con_a", "github", "shared"), con("con_b", "jira", "shared"), con("con_p", "mail", "personal")}, nil
		}
		c.PolicyStore.(*fakes.PolicyStore).RulesAboutRoles = func(src string, cons []core.ConnectionRef) []core.RoleRule {
			source = src
			all, jira := core.RoleRule{Rule: "guests", Outcome: "deny"}, core.RoleRule{Rule: "jira-only", Outcome: "ask"}
			for _, c := range cons {
				all.Connections = append(all.Connections, c.ID)
				if c.ID == "con_b" {
					jira.Connections = append(jira.Connections, c.ID)
				}
			}
			if jira.Connections == nil {
				return []core.RoleRule{all}
			}
			return []core.RoleRule{all, jira}
		}
	})
	admin := w.principal(core.ScopeAdminPolicy, core.ScopeAdminUsers, core.ScopeAdminConnections)
	const path = "/v1/admin/agents/rules"
	for _, c := range []struct {
		name string
		body map[string]any
		want string
	}{
		{"the agents there are", map[string]any{"source": "draft"}, "guests deny [github jira] [nightly digest]; jira-only ask [jira] [digest]"},
		{"a choice", map[string]any{"connections": []string{"github"}}, "guests deny [github] []"},
		{"a choice that isn't every one", map[string]any{"connections": []string{"github"}, "every_shared": false}, "guests deny [github] []"},
		{"every shared one", map[string]any{"every_shared": true}, "guests deny [github jira] []; jira-only ask [jira] []"},
	} {
		source = "unset"
		r := w.send(admin, http.MethodPost, path, c.body)
		var out struct {
			Rules []struct {
				Rule, Outcome       string
				Connections, Agents []string
			}
		}
		if err := json.Unmarshal(r.body, &out); err != nil {
			t.Fatalf("%s: %d %s", c.name, r.code, r.body)
		}
		var got []string
		for _, x := range out.Rules {
			got = append(got, fmt.Sprintf("%s %s %v %v", x.Rule, x.Outcome, x.Connections, x.Agents))
		}
		want, _ := c.body["source"].(string)
		if strings.Join(got, "; ") != c.want || source != want {
			t.Errorf("%s: %q of source %q, want %q", c.name, got, source, c.want)
		}
	}
	personal := w.send(admin, http.MethodPost, path, map[string]any{"connections": []string{"mail"}})
	nowhere := w.send(admin, http.MethodPost, path, map[string]any{"connections": []string{"nowhere"}})
	if personal.code != http.StatusUnprocessableEntity && personal.code != http.StatusBadRequest || personal.problem()["detail"] != nowhere.problem()["detail"] {
		t.Errorf("personal: %d %s, unknown: %d %s", personal.code, personal.body, nowhere.code, nowhere.body)
	}
	if r := w.send(w.principal(core.ScopeOpsRead), http.MethodPost, path, map[string]any{}); r.code != http.StatusForbidden {
		t.Errorf("as a member: %d %s", r.code, r.body)
	}
}

// The page's policy preview names only the connections being offered and returns no warnings for an ordinary creation.
func TestHandoverPolicyPreview(t *testing.T) {
	const person = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	const agent = "agt_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	w, _ := appsWorld(t, func(c *httpapi.Config) {
		c.WorkspaceAgents = &workspaceAgents{}
		c.Connections = func(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
			return []catalog.Connection{{Ref: core.ConnectionRef{ID: "con_a", Label: "github", Scope: "shared"}}, {Ref: core.ConnectionRef{ID: "con_b", Label: "jira", Scope: "shared"}}}, nil
		}
		c.PolicyStore.(*fakes.PolicyStore).WarningsForHandover = func(p, a string, cons []core.ConnectionRef) []string {
			if p != person || a != agent || len(cons) != 1 || cons[0].ID != "con_a" {
				t.Error("preview asked about the wrong offer")
			}
			return []string{"person-deny: use of: workspace or the agent's id"}
		}
	})
	admin := w.principal(core.ScopeAdminPolicy, core.ScopeAdminUsers, core.ScopeAdminConnections)
	path := "/v1/admin/agents/rules"
	r := w.send(admin, http.MethodPost, path, map[string]any{"connections": []string{"github"}, "handover_from": person, "handover_agent": agent})
	if r.code != 200 || !strings.Contains(string(r.body), "person-deny") {
		t.Fatalf("handover preview: %d %s", r.code, string(r.body))
	}
	r = w.send(admin, http.MethodPost, path, map[string]any{"connections": []string{"github"}})
	if r.code != 200 || strings.Contains(string(r.body), "handover_warnings") {
		t.Fatal("ordinary creation received handover warnings")
	}
}
