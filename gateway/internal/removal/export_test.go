package removal

import (
	"context"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// LogAgain is logAgain.
const LogAgain = logAgain

// SetTimes shortens a round and a turn.
func (r *Remover) SetTimes(round, turn time.Duration) { r.round, r.turn = round, turn }

// Pause leaves a deletion that failed alone for so long from now on.
func (r *Remover) Pause(wsp core.WorkspaceID, pause time.Duration) {
	r.failed[wsp].until = time.Now().Add(pause)
}

// CloseAndStop, Settle and Reopen run a step with what a round had read of the deletion.
func (r *Remover) CloseAndStop(ctx context.Context, d store.Removal) error {
	return r.closeAndStop(ctx, core.WorkspaceID(d.WorkspaceID), d)
}

func (r *Remover) Reopen(ctx context.Context, d store.Removal) error {
	return r.reopen(ctx, core.WorkspaceID(d.WorkspaceID), d)
}

func (r *Remover) Settle(ctx context.Context, d store.Removal) error {
	return r.settle(ctx, core.WorkspaceID(d.WorkspaceID), d)
}
