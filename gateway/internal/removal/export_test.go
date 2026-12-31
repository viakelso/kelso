package removal

import (
	"context"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// SetTimes shortens a round and a turn.
func (r *Remover) SetTimes(round, turn time.Duration) { r.round, r.turn = round, turn }

// CloseAndStop, EndSignIns, Settle and Reopen run a step with what a round had read of the deletion.
func (r *Remover) CloseAndStop(ctx context.Context, d store.Removal) error {
	return r.closeAndStop(ctx, core.WorkspaceID(d.WorkspaceID), d)
}

func (r *Remover) EndSignIns(ctx context.Context, d store.Removal) error {
	return r.endSignIns(ctx, core.WorkspaceID(d.WorkspaceID), d)
}

func (r *Remover) Reopen(ctx context.Context, d store.Removal) error {
	return r.reopen(ctx, core.WorkspaceID(d.WorkspaceID), d)
}

func (r *Remover) Settle(ctx context.Context, d store.Removal) error {
	return r.settle(ctx, core.WorkspaceID(d.WorkspaceID), d)
}
