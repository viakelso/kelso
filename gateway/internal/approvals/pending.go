package approvals

import (
	"context"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// MaxPendingScan bounds how many pending approvals PendingFor reads (newest first); a notification says "at least"
// beyond it.
const MaxPendingScan = 1000

// Pending is a pending approval as a notification may name it (ADR-0054): ids and codes only, never the summary,
// the preview, the bound targets or the connection label.
type Pending struct {
	ID         core.ApprovalID
	CreatedAt  time.Time
	Requester  core.PrincipalID // the requester's leaf (an agent, a device, a user)
	App        core.AppID       // the app the request came through, if any
	Service    string           // the connector, or the MCP server of a tier-2 tool
	Categories []string         // the call's action categories (30 Categories)
}

// PendingFor returns the pending, unexpired approvals user u, holding the workspace-wide roles, may decide now with
// a passkey (08 Who may decide), oldest first. It is what the user's inbox shows as waiting for them, read for
// notifications by the gateway itself, so no token constraints apply. It changes nothing.
func (s *Service) PendingFor(ctx context.Context, wsp core.WorkspaceID, u core.UserID, roles []string) ([]Pending, error) {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil || ids.Check(ids.PrefixUser, string(u)) != nil {
		return nil, invalid("user")
	}
	d := Decider{User: u, Principal: core.Principal{Workspace: wsp, ID: core.PrincipalID(u), Kind: ids.KindUser,
		Roles: roles, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(u)}}}}
	now := s.now()
	var out []Pending
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		before, beforeID, read := farFuture, "", 0
		for read < MaxPendingScan {
			rows, err := q.ApprovalList(ctx, store.ApprovalListParams{WorkspaceID: string(wsp), BeforeCreated: before,
				BeforeID: beforeID, Statuses: []string{string(core.ApprovalPending)}, Lim: MaxListLimit})
			if err != nil {
				return internal("pending", err)
			}
			for _, r := range rows {
				before, beforeID = r.CreatedAt, r.ID
				read++
				if !r.ExpiresAt.After(now) {
					continue
				}
				rec, err := decodeRecord(r)
				if err != nil {
					return internal("decode", err)
				}
				if CanDecide(d, rec.subject(), true) != nil {
					continue
				}
				out = append(out, Pending{ID: rec.id(), CreatedAt: r.CreatedAt, Requester: rec.chain().Leaf(),
					App: rec.ctx.App, Service: rec.ctx.Service, Categories: slices.Clone(rec.ctx.Categories)})
			}
			if len(rows) < MaxListLimit {
				break
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}
