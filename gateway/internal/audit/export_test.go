package audit

import (
	"context"
	"log/slog"
	"time"
)

// DetachedWrites is how many detached writes run at a time.
const DetachedWrites = detachedWrites

// NewDetached is Detached with turns, a time limit and a log of its own.
func NewDetached(limit time.Duration, log *slog.Logger) func(context.Context) (context.Context, context.CancelFunc) {
	d := newDetacher(detachedWrites, limit, log)
	return func(ctx context.Context) (context.Context, context.CancelFunc) { return d.context(ctx) }
}
