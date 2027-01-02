package tunnel

import (
	"slices"
	"sync"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// Execution results share the one tunnel stream (06 Transport, Multiplexing and flow control). The writer sends
// them a frame at a time, in turn, so the chunks of a large answer don't hold back the result of a small one that
// finished after it. The gateway assembles every body as it arrives, so the broker keeps the bodies it has begun
// sending and not finished within a window (tunnelwire.Window of the gateway's response size, Welcome.
// max_response_body): a result whose body would go past it waits until enough of the others finished, and its
// dispatch goroutine with it, holding the answer it already read. A result without a body, with a small one
// (tunnelwire.Counted) goes at once; a counted one starts in queue order when it fits, so a steady stream of
// medium answers can't keep a large one waiting for ever; one goes past the window only when nothing else is in
// transit.

// outResult is one result in transit: its frames, sent in order.
type outResult struct {
	id     string // the execution's
	frames []*brokerv1.BrokerFrame
	size   uint64        // the body's bytes, counted in the window while it is in transit
	sent   chan struct{} // closed once the last frame was sent, or the result was dropped

	dropped bool // the gateway cancelled it before its last frame was sent; read after sent is closed
}

// finish marks the result sent (nil-safe: pop returns nil for a result with frames left).
func (r *outResult) finish() {
	if r != nil {
		close(r.sent)
	}
}

// scheduler holds the results being sent and those waiting for room in the window.
type scheduler struct {
	wake chan struct{} // a result was queued

	mu      sync.Mutex
	active  []*outResult // in transit, sent in turn
	turn    int          // the index in active whose frame goes next
	waiting []*outResult // in queue order, for room in the window
	inUse   uint64       // the size of the active results
	window  uint64
	queued  int // the results queued so far, sent or not: the tests order results by it
}

func newScheduler() *scheduler {
	return &scheduler{wake: make(chan struct{}, 1)}
}

// setWindow sets the window (at Welcome, before any execution).
func (q *scheduler) setWindow(n uint64) {
	q.mu.Lock()
	q.window = n
	q.mu.Unlock()
}

// add queues a result.
func (q *scheduler) add(r *outResult) {
	q.mu.Lock()
	q.queued++
	if r.size == 0 || len(q.waiting) == 0 && q.fits(r) {
		q.activate(r)
	} else {
		q.waiting = append(q.waiting, r)
	}
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *scheduler) fits(r *outResult) bool {
	return r.size == 0 || q.inUse == 0 || (q.inUse+r.size >= q.inUse && q.inUse+r.size <= q.window)
}

func (q *scheduler) activate(r *outResult) {
	q.active = append(q.active, r)
	q.inUse += r.size
}

// pop takes the next frame to send, nil when no result is in transit. When it is a result's last, that result is
// returned too: the writer finishes it once the frame is sent.
func (q *scheduler) pop() (*brokerv1.BrokerFrame, *outResult) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.active) == 0 {
		return nil, nil
	}
	if q.turn >= len(q.active) {
		q.turn = 0
	}
	r := q.active[q.turn]
	f := r.frames[0]
	r.frames = r.frames[1:]
	if len(r.frames) > 0 {
		q.turn++
		return f, nil
	}
	// Its last frame: it leaves the turn (the next result moves into its index) and frees its room.
	q.active = append(q.active[:q.turn], q.active[q.turn+1:]...)
	q.inUse -= r.size
	q.promote()
	return f, r
}

// promote starts the waiting results that fit now, in queue order: none passes one that still doesn't fit.
func (q *scheduler) promote() {
	n := 0
	for n < len(q.waiting) && q.fits(q.waiting[n]) {
		q.activate(q.waiting[n])
		n++
	}
	clear(q.waiting[:n])
	q.waiting = q.waiting[n:]
}

// cancel drops the result of execution id, waiting or in transit (the frames not sent yet), so it frees its room in
// the window at once: the gateway stopped waiting for it (Cancel{exec_id}) and drops whatever of it still arrives.
// Its sender stops waiting. It reports whether there was one.
func (q *scheduler) cancel(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if i := slices.IndexFunc(q.waiting, func(r *outResult) bool { return r.id == id }); i >= 0 {
		r := q.waiting[i]
		q.waiting = slices.Delete(q.waiting, i, i+1)
		r.dropped = true
		close(r.sent)
		q.promote() // the ones queued behind it may start now
		return true
	}
	i := slices.IndexFunc(q.active, func(r *outResult) bool { return r.id == id })
	if i < 0 {
		return false
	}
	r := q.active[i]
	q.active = slices.Delete(q.active, i, i+1)
	if i < q.turn {
		q.turn--
	}
	q.inUse -= r.size
	r.dropped = true
	close(r.sent)
	q.promote()
	return true
}

// sendResult queues a result's frames (the ExecResult, then its body chunks) and waits until they are sent. It
// reports whether they were: nobody knows when the session ended first, and a result of a cancelled execution wasn't.
//
// A result of an execution the gateway cancelled is not sent at all: the gateway no longer waits for it, so it would
// only hold room in the window (cancelResult).
func (s *session) sendResult(id string, frames []*brokerv1.BrokerFrame) verify.Delivery {
	if len(frames) == 0 {
		return verify.Sent
	}
	r := &outResult{id: id, frames: frames, sent: make(chan struct{})}
	for _, f := range frames[1:] {
		r.size += uint64(len(f.GetBody().GetData()))
	}
	r.size = tunnelwire.Counted(r.size)
	s.mu.Lock()
	if s.cancelled[id] {
		s.mu.Unlock()
		return verify.NotSent
	}
	s.bodies.add(r) // under s.mu, so a Cancel either finds it queued or marks it before
	s.mu.Unlock()
	select {
	case <-r.sent:
		return r.delivery()
	case <-s.done:
	}
	select {
	case <-r.sent: // both at once
		return r.delivery()
	default:
		return verify.SentUnknown // also between its last frame and finish
	}
}

// delivery is what became of a finished result.
func (r *outResult) delivery() verify.Delivery {
	if r.dropped {
		return verify.NotSent
	}
	return verify.Sent
}

// ResponseSize is the response size a broker uses: the gateway's (Welcome.max_response_body, as
// tunnelwire.Announced reads it), at most the broker's own ceiling (Config.MaxResponseCeiling; 0: none).
func ResponseSize(announced, ceiling uint64) uint64 {
	return atMost(tunnelwire.Announced(announced), ceiling)
}

// atMost is n, or a set ceiling below it (0: none).
func atMost(n, ceiling uint64) uint64 {
	if ceiling > 0 && ceiling < n {
		return ceiling
	}
	return n
}

// cancelResult handles Cancel{exec_id} for a dispatched execution: the call runs to its end (it may already have
// reached the service, 06 Failure behaviour), but its result is dropped, waiting or in transit, and its room in the
// window freed at once; one not ready yet is marked so that it is never queued. It reports whether id is running.
func (s *session) cancelResult(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running[id] {
		return false
	}
	if !s.bodies.cancel(id) {
		if s.cancelled == nil {
			s.cancelled = map[string]bool{}
		}
		s.cancelled[id] = true
	}
	return true
}
