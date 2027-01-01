package events

import (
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
	rd, err := s.newReader(p)
	if err != nil {
		return nil, err
	}
	s.hub.wake(wsp, id) // the replaced stream of this instance notices at once (others hear the NOTIFY)
	s.hub.streamOpened(wsp, id)
	ok = true
	return &eventStream{s: s, rd: rd, id: id, epoch: epoch, pos: start, release: release, w: s.hub.watch(wsp, id)}, nil
}

// eventStream is an open SSE stream of one subscription.
type eventStream struct {
	s       *Queue
	rd      *reader
	id      core.SubscriptionID
	epoch   int64
	release func()
	w       *waiter

	mu     sync.Mutex
	pos    uint64 // the last position handed out: a read of the queue starts after it
	buf    []item
	bufAt  time.Time // before buf was read: a later check of the access doesn't make what the policy said any newer
	few    bool      // the last preparation failed: readFrom.few
	closed bool
}

// Next implements core.EventStream: the next event, waiting without a database connection until one is queued,
// ctx ends, or a newer stream replaces this one (core.ErrStreamReplaced). A deleted subscription ends the stream
// with subscription_gone, and access that ended with what a request would be refused with: it is checked before every
// read of the queue and after one that found events, so nothing queued after that is handed out. What was read is handed
// out until Recheck after that read began, however long it took: then it is read again, so that it is what the reader may
// see by then.
func (e *eventStream) Next(ctx context.Context) (core.Delivery, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return core.Delivery{}, errors.New("events: stream closed")
	}
	if len(e.buf) > 0 && e.rd.Stale() {
		e.buf = nil
	}
	for {
		if len(e.buf) > 0 && !e.s.outdated(e.bufAt) {
			d, ok, err := e.first(ctx)
			if ok || err != nil {
				return d, err
			}
		}
		e.buf = nil
		ch, at := e.w.c(), time.Now()
		p, sess, err := e.rd.allowed(ctx)
		if err != nil {
			return core.Delivery{}, err
		}
		few := e.few
		e.few = true
		items, more, _, err := e.s.deliver(ctx, p, sess, e.id,
			readFrom{pos: &e.pos, begun: at, few: few}, streamBatch, e.epoch)
		switch {
		case errors.Is(err, errOutdated):
			continue
		case errors.Is(err, core.ErrStreamReplaced):
			return core.Delivery{}, core.ErrStreamReplaced
		case kelso.CodeOf(err) == problem.NotFound:
			return core.Delivery{}, kelso.New(problem.SubscriptionGone, "")
		case err != nil:
			return core.Delivery{}, err
		}
		e.few = few && more // until the queue was read to its end
		if e.s.cfg.Used != nil {
			e.s.cfg.Used(ctx, p)
		}
		if len(items) > 0 {
			// Again: access may have ended before the last of them was queued. What is refused here comes again.
			if _, _, err := e.rd.allowed(ctx); err != nil {
				return core.Delivery{}, err
			}
			e.buf, e.bufAt = items, at
			continue
		}
		if more { // the events before were all dropped
			continue
		}
		if err := e.rd.Wait(ctx, ch, e.s.cfg.Recheck); err != nil {
			return core.Delivery{}, err
		}
	}
}

// first hands out the first event of the buffer, and only then counts it: what stays in the buffer when the stream ends was
// not delivered. It asks the database, which also says whether the stream is still the subscription's. Not ok: another
// reader acked the event or got its last delivery, or the buffer got too old meanwhile, so the queue has to be read again.
func (e *eventStream) first(ctx context.Context) (d core.Delivery, ok bool, err error) {
	it := e.buf[0]
	out, err := e.s.handOut(ctx, e.rd.p.Workspace, e.id, []item{it}, e.epoch, e.bufAt, e.rd)
	if errors.Is(err, errOutdated) {
		e.few = true
		return core.Delivery{}, false, nil
	}
	if err != nil {
		return core.Delivery{}, false, err
	}
	if len(out) == 0 {
		return core.Delivery{}, false, e.current(ctx)
	}
	e.buf, e.pos = e.buf[1:], it.pos
	return core.Delivery{Cursor: it.cursor, Event: it.body}, true, nil
}

// current answers core.ErrStreamReplaced once a newer stream replaced this one, and subscription_gone once the
// subscription is deleted.
func (e *eventStream) current(ctx context.Context) error {
	return e.s.tx(ctx, e.rd.p.Workspace, func(q *store.Queries) error {
		ep, err := q.SubStreamEpoch(ctx, string(e.rd.p.Workspace), string(e.id))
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
	return e.s.ack(ctx, e.rd.p, e.id, cursor, e.epoch, false)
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
	e.rd.Close()
	e.s.hub.streamClosed(e.rd.p.Workspace, e.id)
	return nil
}
