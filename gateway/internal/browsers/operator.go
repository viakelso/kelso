package browsers

import (
	"context"
	"log/slog"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// Operator is what whoever runs the gateway's host can do about the browsers of a workspace, without a sign-in and without a
// provider.
type Operator struct{ s *Service }

// ForOperator returns the Operator of a workspace.
func ForOperator(wsp core.WorkspaceID, tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error, log core.AuditLog, clock core.Clock) Operator {
	return Operator{&Service{cfg: Config{Workspace: wsp, Tx: tx, Audit: log, Clock: clock, Log: slog.New(slog.DiscardHandler)},
		lines: map[string]*line{}, searched: map[string]time.Time{}}}
}

// Left are the browsers that keep the workspace from being sealed.
func (o Operator) Left(ctx context.Context) (left []store.BrowserRunsLeftRow, err error) {
	err = o.s.tx(ctx, func(q *store.Queries) (err error) {
		left, err = q.BrowserRunsLeft(ctx, string(o.s.cfg.Workspace), o.s.now())
		return err
	})
	return left, err
}

// WorkersLeft are kelso's own workers that keep the workspace from being sealed.
func (o Operator) WorkersLeft(ctx context.Context) (left []store.BrowserHostsLeftRow, err error) {
	err = o.s.tx(ctx, func(q *store.Queries) (err error) {
		left, err = q.BrowserHostsLeft(ctx, string(o.s.cfg.Workspace))
		return err
	})
	return left, err
}

// SayGone is Service.SayGone.
func (o Operator) SayGone(ctx context.Context, run string) error {
	return o.s.SayGone(ctx, run, "operator")
}
