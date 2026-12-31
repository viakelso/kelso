package events

import (
	"cmp"
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// accessWatch implements core.AccessWatch over the queue's listener, which hears of every end of access.
type accessWatch struct {
	s *Queue
	p core.Principal // as the request was admitted
	// Woken when the token family or web session ends, and the user's access as a whole.
	access, user *waiter
	ended        [2]<-chan struct{} // the wake channels of access and user at the last check
	asked        time.Time          // of the last check
}

// WatchAccess implements core.AccessWatcher.
func (s *Queue) WatchAccess(p core.Principal) (core.AccessWatch, error) {
	w, err := s.watchAccess(p)
	if err != nil {
		return nil, err
	}
	return w, nil
}

func (s *Queue) watchAccess(p core.Principal) (*accessWatch, error) {
	if s.cfg.Access == nil {
		return nil, queueInternal("follow access", errors.New("no access check"))
	}
	w := &accessWatch{s: s, p: p, asked: time.Now(),
		access: s.hub.watch(p.Workspace, core.SubscriptionID(cmp.Or(string(p.Family), p.WebSession))),
		user:   s.hub.watch(p.Workspace, core.SubscriptionID(p.Root()))}
	w.ended = w.wakes()
	return w, nil
}

func (w *accessWatch) Close() {
	w.access.done()
	w.user.done()
}

func (w *accessWatch) wakes() [2]<-chan struct{} {
	return [2]<-chan struct{}{w.access.c(), w.user.c()}
}

func (w *accessWatch) Check(ctx context.Context) (core.Principal, error) {
	var now core.Principal
	err := w.within(ctx, func(ctx context.Context) (err error) {
		now, err = w.s.cfg.Access(ctx, w.p)
		return err
	})
	if err != nil {
		return core.Principal{}, err
	}
	return now, nil
}

// within runs a check. It ends without an answer after AccessTimeout: a database that hangs must not keep access open.
func (w *accessWatch) within(ctx context.Context, check func(context.Context) error) error {
	ended, asked := w.wakes(), time.Now() // before the read: a wake during it isn't lost
	actx, cancel := context.WithTimeout(ctx, w.s.cfg.AccessTimeout)
	defer cancel()
	if err := check(actx); err != nil {
		if actx.Err() != nil && ctx.Err() == nil {
			// Not wrapped: a caller takes an expired deadline for its own.
			return kelso.New(problem.Transient, "")
		}
		return err
	}
	w.ended, w.asked = ended, asked
	return nil
}

func (w *accessWatch) Stale() bool {
	select {
	case <-w.ended[0]:
		return true
	case <-w.ended[1]:
		return true
	default:
		return time.Since(w.asked) >= w.s.cfg.Recheck || !w.p.TokenExpiresAt.IsZero() && !w.s.now().Before(w.p.TokenExpiresAt)
	}
}

// outdated reports whether events prepared since at are too old to hand out. A preparation asks the policy about one
// source after another, which can take long: its answers count from the start.
func (s *Queue) outdated(at time.Time) bool { return time.Since(at) >= s.cfg.Recheck }

func (w *accessWatch) Wait(ctx context.Context, ch <-chan struct{}, most time.Duration) error {
	most = min(most, w.s.cfg.Recheck-time.Since(w.asked))
	if !w.p.TokenExpiresAt.IsZero() {
		most = min(most, w.p.TokenExpiresAt.Sub(w.s.now()))
	}
	t := time.NewTimer(max(most, 0))
	defer t.Stop()
	select {
	case <-ch:
	case <-w.ended[0]:
	case <-w.ended[1]:
	case <-t.C:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

// reader is who reads a subscription for longer than a request takes: an open stream or a waiting long-poll. What it may
// read comes from allowed each time, never from the request that began it.
type reader struct{ *accessWatch }

func (s *Queue) newReader(p core.Principal) (*reader, error) {
	w, err := s.watchAccess(p)
	if err != nil {
		return nil, err
	}
	return &reader{w}, nil
}

// allowed asks for the reader's access as it stands now, and answers the reader and the work session its deliveries raise.
func (r *reader) allowed(ctx context.Context) (p core.Principal, sess core.SessionID, err error) {
	err = r.within(ctx, func(ctx context.Context) error {
		if p, err = r.s.cfg.Access(ctx, r.p); err != nil {
			return err
		}
		if !p.HasScope(core.ScopeEventsRead) {
			return kelso.New(problem.InsufficientScope, core.ScopeEventsRead)
		}
		sess, err = r.s.deliverySession(ctx, p)
		return err
	})
	if err != nil {
		return core.Principal{}, "", err
	}
	return p, sess, nil
}
