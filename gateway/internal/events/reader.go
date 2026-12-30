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

// reader is who reads a subscription for longer than a request takes: an open stream or a waiting long-poll. What it may
// read comes from allowed each time, never from the request that began it.
type reader struct {
	s *Queue
	p core.Principal // as the request was admitted
	// Woken when the token family or web session ends, and the user's access as a whole.
	access, user *waiter
	ended        [2]<-chan struct{} // the wake channels of access and user at the last check
	asked        time.Time          // of the last check
}

func (s *Queue) newReader(p core.Principal) (*reader, error) {
	if s.cfg.Access == nil {
		return nil, queueInternal("wait for events", errors.New("no access check"))
	}
	r := &reader{s: s, p: p, asked: time.Now(),
		access: s.hub.watch(p.Workspace, core.SubscriptionID(cmp.Or(string(p.Family), p.WebSession))),
		user:   s.hub.watch(p.Workspace, core.SubscriptionID(p.Root()))}
	r.ended = r.wakes()
	return r, nil
}

func (r *reader) done() {
	r.access.done()
	r.user.done()
}

func (r *reader) wakes() [2]<-chan struct{} { return [2]<-chan struct{}{r.access.c(), r.user.c()} }

// allowed asks for the reader's access as it stands now, and answers the reader and the work session its deliveries raise.
// It ends without an answer after AccessTimeout: a database that hangs must not keep access open.
func (r *reader) allowed(ctx context.Context) (core.Principal, core.SessionID, error) {
	ended, asked := r.wakes(), time.Now() // before the read: a wake during it isn't lost
	actx, cancel := context.WithTimeout(ctx, r.s.cfg.AccessTimeout)
	defer cancel()
	p, sess, err := r.ask(actx)
	if err != nil {
		if actx.Err() != nil && ctx.Err() == nil {
			// Not wrapped: a caller takes an expired deadline for its own.
			return core.Principal{}, "", kelso.New(problem.Transient, "")
		}
		return core.Principal{}, "", err
	}
	r.ended, r.asked = ended, asked
	return p, sess, nil
}

func (r *reader) ask(ctx context.Context) (core.Principal, core.SessionID, error) {
	p, err := r.s.cfg.Access(ctx, r.p)
	if err != nil {
		return core.Principal{}, "", err
	}
	if !p.HasScope(core.ScopeEventsRead) {
		return core.Principal{}, "", kelso.New(problem.InsufficientScope, core.ScopeEventsRead)
	}
	sess, err := r.s.deliverySession(ctx, p)
	return p, sess, err
}

// stale reports whether the last check may no longer hold: an end was signalled, the token expired, or the interval is over.
func (r *reader) stale() bool {
	select {
	case <-r.ended[0]:
		return true
	case <-r.ended[1]:
		return true
	default:
		return time.Since(r.asked) >= r.s.cfg.Recheck || !r.p.TokenExpiresAt.IsZero() && !r.s.now().Before(r.p.TokenExpiresAt)
	}
}

// wait blocks until the queue may hold something new (ch), access may have ended, or most is over. It fails only when ctx
// ends.
func (r *reader) wait(ctx context.Context, ch <-chan struct{}, most time.Duration) error {
	most = min(most, r.s.cfg.Recheck)
	if !r.p.TokenExpiresAt.IsZero() {
		most = min(most, max(r.p.TokenExpiresAt.Sub(r.s.now()), 0))
	}
	t := time.NewTimer(most)
	defer t.Stop()
	select {
	case <-ch:
	case <-r.ended[0]:
	case <-r.ended[1]:
	case <-t.C:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}
