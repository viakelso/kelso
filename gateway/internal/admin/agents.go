package admin

import (
	"context"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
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
	if lacksAgentSignIn(r) || len(r.Lacks) > 0 {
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
	s += " outside AI agents in only by its MCP servers, not by its API. This is " + who + "'s rule (" + r.Rule.URL + "), not a setting of kelso. " +
		"If " + who + " exempts agents that an organization uses only itself, kelso doesn't support that yet and applies the rule to every agent. " +
		"Every login and app counts as an agent unless somebody stated that no AI agent or model is behind it; kelso can't check such a statement."
	switch {
	case r.InForce:
	case r.ByTool:
		s += " The sign-in for these servers is here, so agents' calls go there already wherever kelso has both ways."
	default:
		s += " Until then agents' calls go by the API."
	}
	if len(r.Lacks) > 0 {
		titles := make([]string, len(r.Lacks))
		for i, d := range r.Lacks {
			titles[i] = d.Title
		}
		s += " That sign-in lacks permissions, so these are refused to agents: " + strings.Join(titles, ", ") + "."
	}
	return s
}

// agentNextStep is what has to be done so that agents can work on the connection.
func agentNextStep(r catalog.AgentRule, label string, config map[string]string, managed bool) string {
	who := r.Rule.Provider
	if managed {
		return "Nothing can be done here: an account that is connected through an app has no sign-in for " + who + "'s MCP servers yet."
	}
	with := core.ToolSignIn{Label: label, Slot: r.Server.SlotFor(config)}
	if r.SignedIn {
		return "An admin signs in again (" + with.SignInCommand() + ") and ticks every permission."
	}
	signIn := "sign in (" + with.SignInCommand() + ")"
	if r.Server.Client != manifest.MCPClientOwn || r.Server.OneClientFor(config) {
		return "An admin has to " + signIn + "."
	}
	return "An admin makes an OAuth app at " + who + " that is marked for AI agents, sets it for the MCP servers (" + with.AppCommand() +
		") and has to " + signIn + " with the same account. Both can be done on the connection's page. If the connection doesn't have these slots yet, " +
		"kelso connections refresh " + label + " comes first."
}
