package events

import (
	"cmp"
	"context"
	"errors"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// streamBatch is how many events a stream takes from the queue at a time.
const streamBatch = 100

// Stream implements core.SubscriptionStore: it opens the subscription's SSE stream (23 Server-sent events) and
// replaces an open one, which then ends with core.ErrStreamReplaced and can't ack any more.
//
// Resuming is not acking: lastEventID (the cursor of the last event the client received) only moves where the
// stream starts reading; without it the stream starts at the oldest unacked event, so a consumer that crashed
// before acking gets its events again. With ackOnResume the events up to lastEventID are acked first. A stream
// holds a stream slot of the caller's owner (limit_exceeded streams) until Close.
func (s *Queue) Stream(ctx context.Context, p core.Principal, id core.SubscriptionID, lastEventID string, ackOnResume bool) (core.EventStream, error) {
	if s.cfg.Access == nil {
		return nil, queueInternal("open stream", errors.New("no access check"))
	}
	if _, err := s.deliverySession(ctx, p); err != nil {
		return nil, err
	}
	release, err := s.acquireStream(p)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			release()
		}
	}()
	if lastEventID != "" && ackOnResume {
		// The new stream takes over: the cursor may come from the stream it replaces.
		if err := s.ack(ctx, p, id, lastEventID, 0, true); err != nil {
			return nil, err
		}
	}
	wsp := p.Workspace
	var epoch int64
	var start uint64
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.SubGetForUpdate(ctx, string(wsp), string(id))
		if err != nil {
			return err
		}
		if len(rows) != 1 || !subOwned(p, rows[0]) {
			return subNotFound()
		}
		r := rows[0]
		start = 0 // the oldest unacked (see deliver)
		if lastEventID != "" {
			ck, err := s.cursorKeysFor(ctx, q, wsp, id)
			if err != nil {
				return err
			}
			defer ck.clear()
			pos, _, err := ck.parse(lastEventID)
			if err != nil {
				return err
			}
			if pos > uint64(r.DeliveredThrough) { //nolint:gosec // CHECK >= 0
				return kelso.New(problem.CursorInvalid, "")
			}
			start = max(start, pos)
		}
		epoch, err = q.SubBumpStream(ctx, string(wsp), string(id))
		return err
	})
	if err != nil {
		return nil, err
	}
	s.hub.wake(wsp, id) // the replaced stream of this instance notices at once (others hear the NOTIFY)
	s.hub.streamOpened(wsp, id)
	ok = true
	return &eventStream{s: s, p: p, id: id, epoch: epoch, pos: start, release: release, w: s.hub.watch(wsp, id),
		access: s.hub.watch(wsp, core.SubscriptionID(cmp.Or(string(p.Family), p.WebSession))),
		user:   s.hub.watch(wsp, core.SubscriptionID(p.Root()))}, nil
}

// eventStream is an open SSE stream of one subscription.
type eventStream struct {
	s       *Queue
	p       core.Principal // the reader the stream was opened by; what it may read now comes from allowed
	id      core.SubscriptionID
	epoch   int64
	release func()
	w       *waiter
	// Woken when the token family or web session ends, and the user's access as a whole.
	access, user *waiter

	mu     sync.Mutex
	pos    uint64 // the last position taken from the queue
	buf    []item
	bufCh  <-chan struct{}    // the wake channel when buf was filled: once it fires, buf is served only if still current
	ended  [2]<-chan struct{} // the wake channels of access and user at the last check
	asked  time.Time          // of the last check
	closed bool
}

// allowed asks for the reader's access as it stands now, and answers the reader and the work session its deliveries raise.
// A stream lives longer than what let it open: without this it would go on after a revoked token or a sign-out.
func (e *eventStream) allowed(ctx context.Context) (core.Principal, core.SessionID, error) {
	ended, asked := [2]<-chan struct{}{e.access.c(), e.user.c()}, time.Now() // before the read: a wake during it isn't lost
	p, err := e.s.cfg.Access(ctx, e.p)
	if err != nil {
		return core.Principal{}, "", err
	}
	if !p.HasScope(core.ScopeEventsRead) {
		return core.Principal{}, "", kelso.New(problem.InsufficientScope, core.ScopeEventsRead)
	}
	sess, err := e.s.deliverySession(ctx, p)
	if err != nil {
		return core.Principal{}, "", err
	}
	e.ended, e.asked = ended, asked
	return p, sess, nil
}

// stale reports whether access may have ended since the last check: it was signalled, or the interval is over.
func (e *eventStream) stale() bool {
	select {
	case <-e.ended[0]:
		return true
	case <-e.ended[1]:
		return true
	default:
		return time.Since(e.asked) >= e.s.cfg.Recheck
	}
}

// Next implements core.EventStream: the next event, waiting without a database connection until one is queued,
// ctx ends, or a newer stream replaces this one (core.ErrStreamReplaced). A deleted subscription ends the stream
// with subscription_gone, and access that ended with what a request would be refused with: it is checked before every
// read of the queue and after one that found events, so nothing queued after that is handed out, and what was read before
// is handed out for no longer than Recheck.
func (e *eventStream) Next(ctx context.Context) (core.Delivery, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return core.Delivery{}, errors.New("events: stream closed")
	}
	if len(e.buf) > 0 && e.stale() {
		if _, _, err := e.allowed(ctx); err != nil {
			e.buf = nil
			return core.Delivery{}, err
		}
	}
	if len(e.buf) > 0 {
		select {
		case <-e.bufCh: // a wake (an enqueue, or possibly a newer stream): check before serving more of the buffer
			if err := e.current(ctx); err != nil {
				e.buf = nil
				return core.Delivery{}, err
			}
			e.bufCh = e.w.c()
		default:
		}
	}
	for len(e.buf) == 0 {
		ch := e.w.c()
		pos := e.pos
		p, sess, err := e.allowed(ctx)
		if err != nil {
			return core.Delivery{}, err
		}
		items, _, err := e.s.deliver(ctx, p, sess, e.id, readFrom{pos: &pos}, streamBatch, e.epoch)
		switch {
		case errors.Is(err, core.ErrStreamReplaced):
			return core.Delivery{}, core.ErrStreamReplaced
		case kelso.CodeOf(err) == problem.NotFound:
			return core.Delivery{}, kelso.New(problem.SubscriptionGone, "")
		case err != nil:
			return core.Delivery{}, err
		}
		if len(items) > 0 {
			// Again: access may have ended before the last of them was queued. What is refused here comes again.
			if _, _, err := e.allowed(ctx); err != nil {
				return core.Delivery{}, err
			}
			e.buf, e.bufCh = items, ch
			e.pos = items[len(items)-1].pos
			break
		}
		t := time.NewTimer(e.s.cfg.Recheck)
		select {
		case <-ch:
		case <-e.ended[0]:
		case <-e.ended[1]:
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return core.Delivery{}, ctx.Err()
		}
		t.Stop()
	}
	it := e.buf[0]
	e.buf = e.buf[1:]
	return core.Delivery{Cursor: it.cursor, Event: it.body}, nil
}

// current answers core.ErrStreamReplaced once a newer stream replaced this one, and subscription_gone once the
// subscription is deleted.
func (e *eventStream) current(ctx context.Context) error {
	return e.s.tx(ctx, e.p.Workspace, func(q *store.Queries) error {
		ep, err := q.SubStreamEpoch(ctx, string(e.p.Workspace), string(e.id))
		switch {
		case err != nil:
			return err
		case len(ep) == 0:
			return kelso.New(problem.SubscriptionGone, "")
		case ep[0] != e.epoch:
			return core.ErrStreamReplaced
		}
		return nil
	})
}

// Ack implements core.EventStream: a cumulative ack, refused with core.ErrStreamReplaced once a newer stream
// replaced this one, so two readers can't ack each other's events.
func (e *eventStream) Ack(ctx context.Context, cursor string) error {
	return e.s.ack(ctx, e.p, e.id, cursor, e.epoch, false)
}

// Close implements core.EventStream; it gives the stream slot back. Events taken from the queue but not returned
// by Next stay unacked and are delivered again.
func (e *eventStream) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	e.buf = nil
	e.release()
	e.w.done()
	e.access.done()
	e.user.done()
	e.s.hub.streamClosed(e.p.Workspace, e.id)
	return nil
}
