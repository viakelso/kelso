package fakes

import (
	"context"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// AccessWatcher is a core.AccessWatcher without signals: Current (nil: access never ends) is asked again after Every.
type AccessWatcher struct {
	Current func(ctx context.Context, p core.Principal) (core.Principal, error)
	Every   time.Duration // 0: 10 ms
}

// WatchAccess implements core.AccessWatcher.
func (a *AccessWatcher) WatchAccess(p core.Principal) (core.AccessWatch, error) {
	return &accessWatch{a: a, p: p, asked: time.Now()}, nil
}

type accessWatch struct {
	a     *AccessWatcher
	p     core.Principal
	asked time.Time
}

func (w *accessWatch) every() time.Duration {
	if w.a.Every > 0 {
		return w.a.Every
	}
	return 10 * time.Millisecond
}

func (w *accessWatch) Check(ctx context.Context) (core.Principal, error) {
	w.asked = time.Now()
	if w.a.Current == nil {
		return w.p, nil
	}
	return w.a.Current(ctx, w.p)
}

func (w *accessWatch) Stale() bool { return time.Since(w.asked) >= w.every() }

func (w *accessWatch) Wait(ctx context.Context, ch <-chan struct{}, most time.Duration) error {
	t := time.NewTimer(max(min(most, w.every()-time.Since(w.asked)), 0))
	defer t.Stop()
	select {
	case <-ch:
	case <-t.C:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

func (w *accessWatch) Close() {}
