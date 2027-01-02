package tunnel

import (
	"context"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
)

// Reports returns a session's report, and next, which takes what it queued. Nothing else takes it, so a report waits for next.
func Reports(st *state.State, done <-chan struct{}) (report func(), next func() *brokerv1.StateReport) {
	s := &session{cl: &Client{c: Config{State: st}}, out: make(chan unit), done: done}
	return s.report, func() *brokerv1.StateReport { return (<-s.out).frames[0].GetState() }
}

// Queued returns how many results the current session has queued for sending, sent or not.
func Queued(cl *Client) int { return results(cl, func(q *scheduler) int { return q.queued }) }

// Waiting returns how many results wait for room in the current session's window.
func Waiting(cl *Client) int { return results(cl, func(q *scheduler) int { return len(q.waiting) }) }

func results(cl *Client, n func(*scheduler) int) int {
	cl.mu.Lock()
	s := cl.cur
	cl.mu.Unlock()
	if s == nil {
		return 0
	}
	s.bodies.mu.Lock()
	defer s.bodies.mu.Unlock()
	return n(s.bodies)
}

// Running returns how many dispatched executions hold an in-flight slot.
func Running(cl *Client) int { return int(cl.running.Load()) }

// SetStreamLimits shortens the streaming watchdog's limits for a test; the returned func restores them. Tests call
// it before starting a client and restore after it stopped.
func SetStreamLimits(creditIdle, window time.Duration, minRate uint64, tick time.Duration) func() {
	old := limits
	limits = streamLimits{creditIdle: creditIdle, window: window, minRate: minRate, tick: tick}
	return func() { limits = old }
}

// TakeQuestionEnd has the client take a notice in a session that is over already, as its loop may. Call it from
// Config.Permit, where no session runs. It reports whether the notice counts as sent.
func TakeQuestionEnd(cl *Client, end *brokerv1.ServiceQuestionEnd) bool {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cl.questionEnd = end
	sent := false
	for range 20 { // a send that has room and an ended session to choose from picks either
		sent = (&session{cl: cl, out: make(chan unit, 1), done: ctx.Done()}).sendQuestionEnd(ctx) || sent
	}
	return sent
}
