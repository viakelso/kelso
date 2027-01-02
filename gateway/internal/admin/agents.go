package admin

import (
	"context"
	"time"

	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// What a rule of a service's provider about AI agents means for a connection (09 A provider's rule), for people and before it
// stands in their way: what agents lose, which way their calls take, and the sign-in that is missing.

// withAgents fills each connection's abilities.agents.
func (a *Admin) withAgents(ctx context.Context, wsp core.WorkspaceID, items []gen.Connection, cons []core.ConnectionID, managed bool) error {
	if a.cfg.AgentRules == nil {
		return nil
	}
	rules, err := a.cfg.AgentRules(ctx, wsp, cons...)
	if err != nil {
		return err
	}
	for i := range items {
		item := &items[i]
		r, ok := rules[core.ConnectionID(item.Id)]
		if !ok {
			continue
		}
		if item.Abilities == nil {
			item.Abilities = &gen.ConnectionAbilities{}
		}
		item.Abilities.Agents = connectionAgents(r, item.Label, configIn(item), managed)
	}
	return nil
}

// agentRules is Config.AgentRules for rows, outside of any transaction.
func (a *Admin) agentRules(ctx context.Context, rows ...store.Connection) (map[core.ConnectionID]catalog.AgentRule, error) {
	if a.cfg.AgentRules == nil || len(rows) == 0 {
		return nil, nil
	}
	cons := make([]core.ConnectionID, len(rows))
	for i, c := range rows {
		cons[i] = core.ConnectionID(c.ID)
	}
	return a.cfg.AgentRules(ctx, a.cfg.Workspace, cons...)
}

func configIn(c *gen.Connection) map[string]string {
	if c.Config == nil {
		return nil
	}
	return *c.Config
}

func connectionAgents(r catalog.AgentRule, label string, config map[string]string, managed bool) *gen.ConnectionAgents {
	out := &gen.ConnectionAgents{Provider: r.Rule.Provider, Url: r.Rule.URL, From: r.Rule.Since(), InForce: r.InForce,
		Way: gen.ConnectionAgentsWayApi, RawRequests: r.Raw, Watches: r.Watches, Detail: agentRuleText(r)}
	if r.ByTool {
		out.Way = gen.ConnectionAgentsWayTool
	}
	if r.Known {
		out.SignedIn = ptr(r.SignedIn)
	}
	if out.Watches == nil {
		out.Watches = []string{}
	}
	out.ApiOnly = make([]struct {
		Op    string `json:"op"`
		Title string `json:"title"`
	}, len(r.APIOnly))
	for i, d := range r.APIOnly {
		out.ApiOnly[i].Op, out.ApiOnly[i].Title = d.Op.ID, d.Title
	}
	if lacksAgentSignIn(r) {
		out.NextStep = ptr(agentNextStep(r, label, config, managed))
	}
	return out
}

func lacksAgentSignIn(r catalog.AgentRule) bool { return r.Server != nil && r.Known && !r.SignedIn }

func agentRuleText(r catalog.AgentRule) string {
	who, since := r.Rule.Provider, r.Rule.Since().UTC().Format(time.DateOnly)
	s := "From " + since + " on, " + who + " lets"
	if r.InForce {
		s = "Since " + since + ", " + who + " lets"
	}
	s += " AI agents in only by its MCP servers, not by its API. This is " + who + "'s rule (" + r.Rule.URL + "), not a setting of kelso. " +
		"Every login and app counts as an agent unless somebody stated that no AI agent or model is behind it; kelso can't check such a statement."
	switch {
	case r.InForce:
	case r.ByTool:
		s += " The sign-in for these servers is here, so agents' calls go there already wherever kelso has both ways."
	default:
		s += " Until then agents' calls go by the API."
	}
	return s
}

// agentNextStep is what has to be done so that agents can work on the connection.
func agentNextStep(r catalog.AgentRule, label string, config map[string]string, managed bool) string {
	who := r.Rule.Provider
	switch {
	case managed && r.Server.OneClientFor(config):
		return "The account has to be connected again."
	case managed:
		return "The host of kelso has to state that its OAuth app is marked for AI agents at " + who + " (kelso-broker pool oauth-app for-agents). " +
			"After that, the account's person has to connect it again in the product; the connection stays the same one. Nobody in this workspace can do the first part."
	}
	slot := r.Server.SlotFor(config)
	signIn := "sign in (kelso connections oauth " + label
	if slot != brokerlocal.SlotDefault {
		signIn += " --slot " + slot
	}
	signIn += ")"
	if r.Server.Client != manifest.MCPClientOwn || r.Server.OneClientFor(config) {
		return "An admin has to " + signIn + "."
	}
	return "An admin makes an OAuth app at " + who + " that is marked for AI agents, sets it for the MCP servers (kelso connections credential " +
		label + " --slot " + brokerlocal.SlotMCPApp + " --client-id CLIENT_ID) and has to " + signIn + " with the same account. Both can be done on the " +
		"connection's page. A connection that doesn't have these slots yet gets them with kelso connections refresh " + label + "."
}
