package approvals

import (
	"bytes"
	"context"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
)

// A consumed statement records a person's decision, not a lasting settings right. Resolve the actual decider
// of the chosen nonce, including decisions through an app, with today's role and client scopes before dispatch.
func (s *Service) serviceAuthority(ctx context.Context, rec record) error {
	clients := s.cfg.Clients
	if snapshots, ok := clients.(core.ClientDecisionSnapshotter); ok {
		var err error
		clients, err = snapshots.Snapshot(ctx, rec.workspace())
		if err != nil {
			return err
		}
	}
	return s.tx(ctx, rec.workspace(), func(q *store.Queries) error {
		ctx = store.Join(ctx, q)
		questions, err := q.ServiceQuestionGet(ctx, rec.row.WorkspaceID, rec.row.ID)
		if err != nil || len(questions) != 1 {
			return internal("service decision", errBadRecord)
		}
		decisions, err := q.ApprovalDecisions(ctx, rec.row.WorkspaceID, rec.row.ID)
		if err != nil {
			return internal("service decider", err)
		}
		for _, decision := range decisions {
			if decision.Verdict != VerdictApprove {
				continue
			}
			item, err := evidence.DecodeStatement(decision.Statement)
			if err != nil || !bytes.Equal(item.Nonce, questions[0].DecisionNonce) {
				continue
			}
			states, err := q.ApprovalUserState(ctx, rec.row.WorkspaceID, decision.ByPrincipal)
			if err != nil {
				return internal("service decider", err)
			}
			if len(states) != 1 || states[0].Status != userActive {
				return kelso.New(problem.InsufficientScope, "the person who answered is no longer active")
			}
			roles, err := q.ListUserRoles(ctx, rec.row.WorkspaceID, decision.ByPrincipal)
			if err != nil {
				return internal("service decider permissions", err)
			}
			var permissions []string
			for _, role := range roles {
				if role.Scope == "workspace" {
					permissions = append(permissions, role.Permissions...)
				}
			}
			user := core.PrincipalID(decision.ByPrincipal)
			person := core.Principal{Workspace: rec.workspace(), ID: user, Kind: user.Kind(), Level: core.Level(decision.Level), Roles: states[0].Roles, Scopes: authn.ScopesFor(permissions), Chain: core.Chain{IDs: []core.PrincipalID{user}}}
			if decision.ViaApp != nil {
				if clients == nil {
					return kelso.New(problem.InsufficientScope, "the deciding app is no longer available")
				}
				client, err := clients.DecisionClient(ctx, q, rec.workspace(), core.AppID(*decision.ViaApp))
				if err != nil {
					return err
				}
				person.App, person.DPoP = *decision.ViaApp, true
				person.Scopes = slices.DeleteFunc(person.Scopes, func(scope string) bool { return !slices.Contains(client.Scopes, scope) })
			}
			_, err = s.serviceDecisionRecord(ctx, q, person, rec, item, true)
			return err
		}
		return internal("chosen service decider", errBadRecord)
	})
}
