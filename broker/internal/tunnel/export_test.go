package tunnel

import "time"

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
