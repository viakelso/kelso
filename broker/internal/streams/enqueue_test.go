package streams

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/grant"
)

// meetCtx holds the first two callers of Err until both are there, or a while when the second can't come.
type meetCtx struct {
	context.Context
	mu     sync.Mutex
	calls  int
	second chan struct{}
}

func (c *meetCtx) Err() error {
	c.mu.Lock()
	c.calls++
	n := c.calls
	c.mu.Unlock()
	switch n {
	case 1:
		select {
		case <-c.second:
		case <-time.After(200 * time.Millisecond):
		}
	case 2:
		close(c.second)
	}
	return c.Context.Err()
}

// blockedEmitter reports each batch it is given and holds it until release is closed.
type blockedEmitter struct {
	got     chan watch.Batch
	release chan struct{}
}

func (e *blockedEmitter) Emit(_ context.Context, _ string, b watch.Batch) (watch.Ticket, error) {
	e.got <- b
	<-e.release
	return nil, nil
}

type noReceipts struct{}

func (noReceipts) Append(context.Context, grant.Receipt) ([]byte, uint64, error) { return nil, 0, nil }
func (noReceipts) Healthy() bool                                                 { return true }

// TestFirstBatchesShareOneQueue: the gap of a source that joins a live socket and the source's first message come from
// two goroutines at once, both before the source has a queue. They go through one queue, one batch at a time: with a
// queue each, a later message could overtake an earlier one.
func TestFirstBatchesShareOneQueue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	em := &blockedEmitter{got: make(chan watch.Batch, 4), release: make(chan struct{})}
	src := source{rec: brokerlocal.SourceRecord{ID: "src_1", Exp: 1}}
	r := &runner{h: &Host{all: []brokerlocal.SourceRecord{src.rec}, c: Config{Emitter: em, Receipts: noReceipts{}, Clock: clock.Real{}},
		may: func(context.Context, *runner, source) error { return nil }}, srcs: []source{src},
		gap:  map[string]bool{"src_1": true},
		live: map[string]liveSource{"src_1": {ctx: &meetCtx{Context: ctx, second: make(chan struct{})}, cancel: cancel}}}
	var wg sync.WaitGroup
	for range 2 { // two messages, so that neither is skipped as a gap already reported
		wg.Go(func() { r.enqueue(src, delivery{pages: [][]byte{[]byte("{}")}}) })
	}
	wg.Wait()
	select {
	case b := <-em.got:
		if !b.Gap {
			t.Error("the first batch reports no gap")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no batch was sent")
	}
	select {
	case <-em.got:
		t.Error("a second batch was sent while the first one was under way: the source has two queues")
	case <-time.After(200 * time.Millisecond):
	}
	close(em.release)
}

// What a stream brings for a source that was removed meanwhile is sent to no one, although its queue still has the record.
func TestNothingIsSentForARemovedSource(t *testing.T) {
	em := &blockedEmitter{got: make(chan watch.Batch, 1), release: make(chan struct{})}
	src := source{rec: brokerlocal.SourceRecord{ID: "src_1", Exp: 1}}
	r := &runner{h: &Host{c: Config{Emitter: em, Receipts: noReceipts{}, Clock: clock.Real{}},
		may: func(context.Context, *runner, source) error { return nil }}, srcs: []source{src}, gap: map[string]bool{}}
	if _, err := r.emit(context.Background(), src, "", 200, [][]byte{[]byte("{}")}, time.Time{}); !errors.Is(err, errSourceGone) {
		t.Errorf("a message for it: %v", err)
	}
	if len(em.got) != 0 {
		t.Error("a batch was sent")
	}
}
