package policy

import (
	"context"
	"slices"

	"github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/operators"
	"github.com/google/cel-go/common/types"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/screen"
)

// noRoleReason is why a rule about roles holds for an agent of the workspace (07 An agent of the workspace has no role).
const noRoleReason = "an agent of the workspace has no role, so a rule about roles that refuses or asks holds for it; " +
	"of: person in the rule leaves it out"

// aboutRoles reports whether c names roles, in its matcher or in its condition.
func (c *compiledRule) aboutRoles() bool { return c.pRoles != nil || c.when != nil && c.when.roles }

// toTell reports whether whoever has an agent of the workspace should know of c, a rule about roles: one that refuses or asks holds for
// it, which has no role, and one that allows by role opens nothing for it. Its level is always standard.
func (c *compiledRule) toTell() bool {
	return (c.restrictive && c.aboutRoles() || !c.restrictive && (c.pRoles != nil || c.when != nil && c.when.byRole)) && c.pOf.ok(core.OfWorkspace) &&
		c.pKinds.ok(string(ids.KindAgent)) && c.pLevels.ok(string(core.LevelStandard)) && c.pApps.ok("")
}

// onConnection reports whether the matchers on the connection hold for con.
func (c *compiledRule) onConnection(con core.ConnectionRef) bool {
	return (c.connIDs == nil || c.connIDs.names(con)) && c.connectors.ok(con.Connector) && c.connScopes.ok(con.Scope) && c.connEnvs.ok(con.Env)
}

// RoleRules are the rules about roles that also hold for an agent of the workspace on these connections, and those that allow by role
// and so open nothing for it, in the policy's order, the data rules last.
func (p *Policy) RoleRules(cons []core.ConnectionRef) []core.RoleRule {
	var out []core.RoleRule
	add := func(id, outcome string, data bool, con core.ConnectionRef) {
		i := slices.IndexFunc(out, func(r core.RoleRule) bool { return r.Rule == id && r.Data == data })
		if i < 0 {
			out = append(out, core.RoleRule{Rule: id, Outcome: outcome, Data: data})
			i = len(out) - 1
		}
		out[i].Connections = append(out[i].Connections, con.ID)
	}
	for _, r := range p.workspace {
		for _, con := range cons {
			if r.toTell() && r.onConnection(con) {
				add(r.id, string(r.outcome), false, con)
			}
		}
	}
	for _, con := range cons {
		cc := p.conns[entryKey(con)]
		if cc == nil {
			continue
		}
		for _, r := range cc.rules {
			if r.toTell() && r.onConnection(con) {
				add(r.id, string(r.outcome), false, con)
			}
		}
	}
	for _, r := range p.content.rules {
		pm := r.rule.Match.Principal
		if pm == nil || len(pm.Roles) == 0 || r.rule.Action == screen.ActionKeep || len(pm.Apps) > 0 ||
			len(pm.Of) > 0 && !slices.Contains(pm.Of, core.OfWorkspace) || len(pm.Kinds) > 0 && !slices.Contains(pm.Kinds, string(ids.KindAgent)) {
			continue
		}
		for _, con := range cons {
			if r.connection == "" || namesConnection(r.connection, con) {
				add(r.rule.Name, string(r.rule.Action), true, con)
			}
		}
	}
	return out
}

// RoleRules implements core.PolicyStore.
func (s *Store) RoleRules(ctx context.Context, wsp core.WorkspaceID, source string, cons []core.ConnectionRef) ([]core.RoleRule, error) {
	if source == "" {
		p, err := s.ActivePolicy(ctx, wsp)
		if err != nil {
			return nil, err
		}
		return p.RoleRules(cons), nil
	}
	_, _, p, err := s.parseSource(ctx, wsp, source)
	if err != nil {
		return nil, invalid(err)
	}
	return p.RoleRules(cons), nil
}

// readsRoles reports whether an expression reads principal.roles, or principal as a whole, which counts as the same.
func readsRoles(root ast.Expr) bool {
	other := map[int64]bool{} // principal as the operand of another field
	found := false
	ast.PreOrderVisit(root, ast.NewExprVisitor(func(e ast.Expr) {
		switch e.Kind() {
		case ast.SelectKind:
			if s := e.AsSelect(); s.FieldName() != "roles" {
				other[s.Operand().ID()] = true
			}
		case ast.IdentKind:
			found = found || e.AsIdent() == "principal" && !other[e.ID()]
		}
	}))
	return found
}

// mayBe reports whether e can be want for an agent of the workspace, whatever the rest of a call is. What depends on the roles can be
// either with roles, and neither without, as when the condition is evaluated for such an agent (rolesUnknown). What isn't understood here
// can be either: a rule is then not said to open nothing.
func mayBe(e ast.Expr, want, roles bool) bool {
	if e.Kind() == ast.CallKind {
		args := e.AsCall().Args()
		all := func() bool { return mayBe(args[0], want, roles) && mayBe(args[1], want, roles) }
		one := func() bool { return mayBe(args[0], want, roles) || mayBe(args[1], want, roles) }
		switch e.AsCall().FunctionName() {
		case operators.LogicalNot:
			return mayBe(args[0], !want, roles)
		case operators.LogicalAnd:
			if want {
				return all()
			}
			return one()
		case operators.LogicalOr:
			if want {
				return one()
			}
			return all()
		case operators.Conditional:
			return mayBe(args[0], true, roles) && mayBe(args[1], want, roles) || mayBe(args[0], false, roles) && mayBe(args[2], want, roles)
		case operators.Equals, operators.NotEquals:
			if is, known := isWorkspaceAgents(args[0], args[1]); known {
				return (is == (e.AsCall().FunctionName() == operators.Equals)) == want
			}
		}
	}
	if e.Kind() == ast.ComprehensionKind && !readsRoles(e.AsComprehension().IterRange()) {
		c := e.AsComprehension()
		// exists accumulates acc || predicate from false; all accumulates acc && predicate from true. An empty
		// range can decide without its predicate, but a nonempty one also depends on the roles read there.
		init, step, result := c.AccuInit(), c.LoopStep(), c.Result()
		if init.Kind() == ast.LiteralKind && step.Kind() == ast.CallKind &&
			(init.AsLiteral() == types.False && step.AsCall().FunctionName() == operators.LogicalOr ||
				init.AsLiteral() == types.True && step.AsCall().FunctionName() == operators.LogicalAnd) &&
			result.Kind() == ast.IdentKind && result.AsIdent() == c.AccuVar() {
			args := step.AsCall().Args()
			if len(args) == 2 && args[0].Kind() == ast.IdentKind && args[0].AsIdent() == c.AccuVar() {
				empty := init.AsLiteral() == types.Bool(want)
				if r := c.IterRange(); r.Kind() == ast.ListKind {
					if len(r.AsList().Elements()) == 0 {
						return empty
					}
					return mayBe(args[1], want, roles)
				}
				return empty || mayBe(args[1], want, roles)
			}
		}
		return true
	}
	return roles || !readsRoles(e)
}

// isWorkspaceAgents compares what is the same for every agent of the workspace with a literal. known is false for anything else.
func isWorkspaceAgents(a, b ast.Expr) (is, known bool) {
	if a.Kind() == ast.LiteralKind {
		a, b = b, a
	}
	if a.Kind() != ast.SelectKind || b.Kind() != ast.LiteralKind {
		return false, false
	}
	of := a.AsSelect().Operand()
	value, fixed := map[string]string{"kind": string(ids.KindAgent), "of": core.OfWorkspace, "level": string(core.LevelStandard)}[a.AsSelect().FieldName()]
	if !fixed || of.Kind() != ast.IdentKind || of.AsIdent() != "principal" {
		return false, false
	}
	return b.AsLiteral() == types.String(value), true
}
