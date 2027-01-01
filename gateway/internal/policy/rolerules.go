package policy

import (
	"context"
	"slices"

	"github.com/google/cel-go/common/ast"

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
	return (c.restrictive && c.aboutRoles() || !c.restrictive && c.pRoles != nil) && c.pOf.ok(core.OfWorkspace) &&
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
