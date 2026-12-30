package audit

import (
	"context"
	"log/slog"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// RanTurns and RefusedTurns are how many detached writes of each class run at a time.
const (
	RanTurns     = ranTurns
	RefusedTurns = refusedTurns
)

// Detacher is Ran, Step and Refused with turns, limits, a log and losses of its own.
type Detacher struct{ d *detacher }

// NewDetacher's reserve is half its limit.
func NewDetacher(limit time.Duration, waiting int, log *slog.Logger) Detacher {
	return Detacher{newDetacher(limit, limit/2, waiting, log)}
}

func (d Detacher) Ran(ctx context.Context, wsp core.WorkspaceID, kind core.AuditKind, write func(context.Context) error) error {
	return d.d.write(ctx, d.d.ran, nil, d.d.reserve, wsp, kind, write)
}

func (d Detacher) Step(ctx context.Context, wsp core.WorkspaceID, kind core.AuditKind, write func(context.Context) error) error {
	return d.d.write(ctx, d.d.ran, nil, 0, wsp, kind, write)
}

func (d Detacher) Refused(ctx context.Context, wsp core.WorkspaceID, kind core.AuditKind, write func(context.Context) error) error {
	return d.d.write(ctx, d.d.refused, d.d.waiting, 0, wsp, kind, write)
}

// Use makes l record the losses of d.
func (l *Log) Use(d Detacher) { l.detached = d.d }

// SetExportWait sets how long an export waits for a checkpoint, and returns what puts it back.
func SetExportWait(d time.Duration) (restore func()) {
	wait, poll := exportWait, exportPoll
	exportWait, exportPoll = d, 10*time.Millisecond
	return func() { exportWait, exportPoll = wait, poll }
}

// SetPruneBatch sets how many entries one transaction prunes, and returns what puts it back.
func SetPruneBatch(n int32) (restore func()) {
	was := pruneBatch
	pruneBatch = n
	return func() { pruneBatch = was }
}
