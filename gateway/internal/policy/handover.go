package policy

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/interpreter"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// readsPerson includes ownership and chain reads, including whole-value and indexed reads. Role-only rules keep their conservative treatment.
func readsPerson(root ast.Expr) bool {
	other := map[int64]bool{}
	found := false
	ast.PreOrderVisit(root, ast.NewExprVisitor(func(e ast.Expr) {
		switch e.Kind() {
		case ast.SelectKind:
			s := e.AsSelect()
			if !slices.Contains([]string{"root", "of", "chain"}, s.FieldName()) {
				other[s.Operand().ID()] = true
			}
		case ast.IdentKind:
			found = found || e.AsIdent() == "principal" && !other[e.ID()]
		}
	}))
	return found
}

// handoverCondition leaves call-specific facts unknown. A failed or partial evaluation is uncertainty, never a claim that a rule ends.
func handoverCondition(c *celProgram, p core.Principal, con core.ConnectionRef) (bool, bool) {
	d := &core.Descriptor{Workspace: p.Workspace, Connection: con}
	vars := newActivation(d).vars.(map[string]any)
	vars["principal"] = celPrincipal{ID: string(p.ID), Kind: string(p.Kind), Level: string(p.Level), Roles: nonNil(p.Roles),
		Chain: chainStrings(p.Chain), Root: string(p.Root()), Of: p.Of(), App: p.App}
	unknown := []*interpreter.AttributePattern{}
	for _, name := range []string{"tier", "action", "op", "http", "graphql", "mcp", "args", "targets", hiddenTargets, "session", "now", "ctx"} {
		unknown = append(unknown, cel.AttributePattern(name))
	}
	unknown = append(unknown, cel.AttributePattern("principal").QualString("client_id"), cel.AttributePattern("principal").QualString("dpop"),
		cel.AttributePattern("connection").QualString("broker"), cel.AttributePattern("connection").QualString("access"))
	if p.Of() == core.OfWorkspace {
		unknown = append(unknown, rolesUnknown)
	}
	activation, err := cel.PartialVars(vars, unknown...)
	if err != nil {
		return false, false
	}
	result, _, err := c.prg.Eval(activation)
	if err != nil {
		return false, false
	}
	if result == types.True {
		return true, true
	}
	if result == types.False {
		return false, true
	}
	return false, false
}

// HandoverWarnings names restrictive rules that can cease holding when this agent no longer belongs to person. It does not retain a hidden identity.
func (p *Policy) HandoverWarnings(before core.Principal, cons []core.ConnectionRef, version int) []string {
	after := before
	after.Chain.IDs, after.Roles = []core.PrincipalID{before.ID}, nil
	var out []string
	add := func(r *compiledRule, candidates []core.ConnectionRef) {
		if !r.restrictive || !r.pOf.ok(core.OfPerson) || !r.pKinds.ok(string(ids.KindAgent)) || !r.pLevels.ok(string(core.LevelStandard)) ||
			!r.pApps.ok("") || !r.rolesMatch(before) {
			return
		}
		ends := !r.pOf.ok(core.OfWorkspace)
		if !ends && (r.when == nil || !r.when.person) {
			return
		}
		var labels []string
		uncertain := false
		for _, con := range candidates {
			if !r.onConnection(con) {
				continue
			}
			if r.when != nil {
				if is, known := handoverCondition(r.when, before, con); known && !is {
					continue
				} else if !known {
					uncertain = true
				}
				if !ends {
					is, known := handoverCondition(r.when, after, con)
					if known && is {
						continue
					}
					uncertain = uncertain || !known
				}
			}
			label := con.Label
			if label == "" {
				label = string(con.ID)
			}
			labels = append(labels, label)
		}
		if len(labels) == 0 {
			return
		}
		change := "will no longer hold"
		if uncertain {
			change = "may no longer hold"
		}
		out = append(out, fmt.Sprintf("Policy version %d rule %s (%s) on %s %s for this agent after handover. To keep it, use of: workspace or a rule for agent %s.",
			version, r.id, r.outcome, strings.Join(labels, ", "), change, before.ID))
	}
	for _, r := range p.workspace {
		add(r, cons)
	}
	for _, con := range cons {
		if entry := p.conns[entryKey(con)]; entry != nil {
			for _, r := range entry.rules {
				add(r, []core.ConnectionRef{con})
			}
		}
	}
	return out
}

// HandoverWarningsIn reads the active version in the caller's transaction, bypassing the active-policy cache so confirmation is derived again.
func (s *Store) HandoverWarningsIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, person, agent string, cons []core.ConnectionRef) ([]string, error) {
	row, found, err := activeRow(ctx, q, wsp)
	if err != nil || !found {
		return nil, err
	}
	p, err := s.compiled(row)
	if err != nil {
		return nil, err
	}
	before := core.Principal{Workspace: wsp, ID: core.PrincipalID(agent), Kind: ids.KindAgent, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(person), core.PrincipalID(agent)}}}
	roles, err := q.ListUserRoles(ctx, string(wsp), person)
	if err != nil {
		return nil, err
	}
	for _, r := range roles {
		if r.Scope == "workspace" {
			before.Roles = append(before.Roles, r.Name)
		}
	}
	return p.HandoverWarnings(before, cons, int(row.Version)), nil
}

// HandoverWarnings implements core.PolicyStore for the page's advisory preview. Acceptance reads it again in its own transaction.
func (s *Store) HandoverWarnings(ctx context.Context, wsp core.WorkspaceID, person, agent string, cons []core.ConnectionRef) ([]string, error) {
	var out []string
	err := s.tx(ctx, wsp, func(q *store.Queries) (err error) {
		out, err = s.HandoverWarningsIn(ctx, q, wsp, person, agent, cons)
		return err
	})
	return out, err
}
