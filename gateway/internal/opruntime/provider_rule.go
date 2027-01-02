package opruntime

import (
	"context"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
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
	_ kit.WayChooser = (*opReadCtx)(nil)
)

// ByTool implements kit.WayChooser.
func (c *describeCtx) ByTool() bool { return c.byTool }

// ByTool implements kit.WayChooser.
func (c *opReadCtx) ByTool() bool { return c.byTool }

// HoldsBack implements kit.FilterAware.
func (c *describeCtx) HoldsBack() bool { return c.rd.holdsBack(c.Context) }

// HoldsBack implements kit.FilterAware.
func (c *opReadCtx) HoldsBack() bool { return c.rd.holdsBack(c.Context) }

// holdsBack is kit.HoldsBack for a call on rd's connection. It only saves requests: the filter decides by the policy of its own
// moment, so an answer that can't be had is yes.
func (rd *reader) holdsBack(ctx context.Context) bool {
	f := rd.rt.cfg.Sensitive
	if f == nil {
		return true
	}
	holds, err := f.HoldsSensitive(ctx, rd.p.Workspace, rd.conn.Ref, false)
	return err != nil || holds
}

// way returns whether p's call of op on conn goes by its tool now, or the refusal when a provider's rule leaves it no way or the
// connection lacks the sign-in for the way that is left. Which sign-ins a connection has is what its broker reported, never how a
// request ended, so a failure doesn't change the way.
func (r *Runtime) way(ctx context.Context, m *manifest.Manifest, op manifest.Op, conn catalog.Connection, p core.Principal, now time.Time) (byTool bool, err error) {
	use := string(p.Use())
	if m.WillForbid(use, manifest.WayAPI) == nil || !manifest.UsesTools(op) {
		byTool, rule := m.ByTool(op, use, now, false)
		return byTool, ruleRefusal(rule, p)
	}
	signedIn, known, lacks := false, false, false
	if r.cfg.SignIns != nil {
		of, err := r.cfg.SignIns(ctx, p.Workspace, conn.Ref.ID)
		if err != nil {
			return false, err
		}
		slots := m.ToolSlots(op, conn.Config)
		signedIn, known = of.Holds(conn.Ref.ID, slots)
		lacks = !op.HeldBy(of.Scopes(conn.Ref.ID, slots))
	}
	byTool, rule := m.ByTool(op, use, now, signedIn)
	if rule != nil {
		return byTool, ruleRefusal(rule, p)
	}
	if byTool && known && !signedIn {
		return true, r.toolSignInMissing(ctx, p.Workspace, conn, m, op)
	}
	if srv := m.ToolServer(op); byTool && lacks && srv != nil {
		return true, &kelso.Error{Code: problem.ActorMismatch, Detail: nothingWasSent + r.toolSignIn(ctx, p.Workspace, m, srv, conn).Lacks(op)}
	}
	return byTool, nil
}

// way is Runtime.way for a declared read of ro. An operation that has only the API reads by the API too while that is open to the
// caller, whatever sign-ins there are: a tool's answer can lack what the operation goes on with, such as an attachment's id, or
// leave unsaid what its preview tells.
func (rd *reader) way(ctx context.Context, ro manifest.Op, now time.Time) (byTool bool, err error) {
	if !manifest.UsesTools(rd.op) {
		if tool, rule := rd.m.ByTool(ro, string(rd.p.Use()), now, false); !tool && rule == nil {
			return false, nil
		}
	}
	return rd.rt.way(ctx, rd.m, ro, rd.conn, rd.p, now)
}

type viaToolKey struct{}

// viaTool marks ctx as that of a declared read which goes by its tool, so that its entry names the sign-in of the way taken and
// not of one that is worked out again.
func viaTool(ctx context.Context) context.Context { return context.WithValue(ctx, viaToolKey{}, true) }

func goesByTool(ctx context.Context) bool { return ctx.Value(viaToolKey{}) != nil }

// toolSignInMissing is the refusal of a call whose tool needs a sign-in that the connection lacks. It says what an admin does.
func (r *Runtime) toolSignInMissing(ctx context.Context, wsp core.WorkspaceID, conn catalog.Connection, m *manifest.Manifest, op manifest.Op) error {
	err := refusal(grant.RefusalCredentialMissing)
	if srv := m.ToolServer(op); srv != nil {
		err = r.mcpRefused(ctx, wsp, conn, m, srv, err)
	}
	return err
}

// ruleRefusal is the caller's error for a rule that stands in the way of p's call; nil without one.
func ruleRefusal(rule *manifest.ProviderRule, p core.Principal) error {
	if rule == nil {
		return nil
	}
	return &kelso.Error{Code: problem.ProviderRule, Detail: nothingWasSent + core.SaysTo(rule, p)}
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
