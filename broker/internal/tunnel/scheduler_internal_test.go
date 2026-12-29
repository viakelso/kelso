package tunnel

import (
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// TestWaitingResultsStartInQueueOrder: a large answer waiting for room in the window starts before counted answers
// queued after it, even ones that would fit now, so a steady stream of medium answers can't keep it waiting for
// ever; an answer without a counted body still goes at once.
func TestWaitingResultsStartInQueueOrder(t *testing.T) {
	q := newScheduler()
	q.setWindow(10)
	res := func(size uint64) *outResult {
		return &outResult{frames: []*brokerv1.BrokerFrame{{}}, size: size, sent: make(chan struct{})}
	}
	a, large, medium, small := res(6), res(6), res(3), res(0)
	for _, r := range []*outResult{a, large, medium, small} {
		q.add(r)
	}
	if len(q.active) != 2 || q.active[0] != a || q.active[1] != small || len(q.waiting) != 2 {
		t.Fatalf("active %d, waiting %d: the medium answer passed the large one waiting before it", len(q.active),
			len(q.waiting))
	}
	for range 2 { // a and small finish
		if _, fin := q.pop(); fin == nil {
			t.Fatal("a one-frame result did not finish")
		}
	}
	if len(q.active) != 2 || q.active[0] != large || q.active[1] != medium || q.inUse != 9 {
		t.Fatalf("after a finished: %d active, %d in use", len(q.active), q.inUse)
	}
}
