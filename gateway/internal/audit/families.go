package audit

import (
	"context"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// EventFamilyRevoked records token families revoked (families, reason).
const EventFamilyRevoked = "token.family_revoked"

// FamiliesRevoked completes, in q's transaction, a revocation of token families whose revoked_at was set at now: the
// work sessions they created close, and token.family_revoked records them with reason. The token service, the app
// registry and the upstream relying party all end families through it. log nil writes no entry.
func FamiliesRevoked(ctx context.Context, q *store.Queries, log core.AuditLog, wsp core.WorkspaceID, now time.Time,
	families []string, reason string) error {
	if len(families) == 0 {
		return nil
	}
	if err := q.CloseWorkSessionsOfFamilies(ctx, &now, string(wsp), families); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if log == nil {
		return nil
	}
	if err := log.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAuth, Event: EventFamilyRevoked,
		Time: now, Fields: map[string]any{"families": families, "reason": reason}}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}
