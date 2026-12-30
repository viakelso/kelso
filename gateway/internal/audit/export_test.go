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

// Detacher is Ran and Refused with turns, limits, a log and losses of its own.
type Detacher struct{ d *detacher }

func NewDetacher(limit time.Duration, waiting int, log *slog.Logger) Detacher {
	return Detacher{newDetacher(limit, waiting, log)}
}

func (d Detacher) Ran(ctx context.Context, wsp core.WorkspaceID, kind core.AuditKind, write func(context.Context) error) error {
	return d.d.write(ctx, d.d.ran, nil, wsp, kind, write)
}

func (d Detacher) Refused(ctx context.Context, wsp core.WorkspaceID, kind core.AuditKind, write func(context.Context) error) error {
	return d.d.write(ctx, d.d.refused, d.d.waiting, wsp, kind, write)
}

// Use makes l record the losses of d.
func (l *Log) Use(d Detacher) { l.detached = d.d }
