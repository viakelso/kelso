package opruntime

import (
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A provider's rule (09 A provider's rule): a service may let AI agents in by its MCP server only. A call that has no way
// left is refused before it is decided, so nobody is asked to approve what can't run; an op that has both ways takes its
// tool. Each grant is checked again as it is signed, because a rule can begin while a call waits, and the broker decides by its
// own manifest and clock.

var (
	_ kit.WayChooser = (*runCtx)(nil)
	_ kit.WayChooser = (*planCtx)(nil)
	_ kit.WayChooser = (*describeCtx)(nil)
)

// ByTool implements kit.WayChooser.
func (c *describeCtx) ByTool() bool { return c.byTool }

// way returns whether p's call of op goes by its tool now, or the refusal when a provider's rule leaves it no way.
func way(m *manifest.Manifest, op manifest.Op, p core.Principal, now time.Time) (byTool bool, err error) {
	byTool, rule := m.ByTool(op, string(p.Use()), now)
	return byTool, ruleRefusal(rule, p)
}

// ruleRefusal is the caller's error for a rule that stands in the way of p's call; nil without one.
func ruleRefusal(rule *manifest.ProviderRule, p core.Principal) error {
	if rule == nil {
		return nil
	}
	how := " doesn't let AI agents use its API since " + rule.Since().UTC().Format(time.DateOnly) + ", only its MCP server, which has nothing for this call. "
	if rule.Way != manifest.WayTool {
		how = " doesn't let AI agents in this way since " + rule.Since().UTC().Format(time.DateOnly) + ". "
	}
	d := nothingWasSent + rule.Provider + how + "This is " + rule.Provider + "'s rule (" + rule.URL + "), not a setting of kelso"
	if !hasAgent(p) {
		d += "; if no AI agent or model is behind this program, its person or an admin can state that in kelso"
	}
	return &kelso.Error{Code: problem.ProviderRule, Detail: d}
}

func hasAgent(p core.Principal) bool {
	for _, id := range p.Chain.IDs {
		if id.Kind() == ids.KindAgent {
			return true
		}
	}
	return false
}

// name writes into an action for whom it is and what for, as brk takes it, and refuses it if a provider's rule in m keeps such
// calls off its way.
func (r *Runtime) name(act *grant.Action, m *manifest.Manifest, p core.Principal, wsp core.WorkspaceID, brk core.BrokerID) error {
	act.Consumer, act.Use = core.GrantCaller(r.cfg.Router, p, wsp, brk)
	if m == nil {
		return nil
	}
	return ruleRefusal(m.Forbids(string(p.Use()), wayOf(act.K), r.cfg.Clock.Now()), p)
}

// wayOf is the way an action of kind k takes to the service.
func wayOf(k string) string {
	if k == grant.ActionMCP {
		return manifest.WayTool
	}
	return manifest.WayAPI
}
