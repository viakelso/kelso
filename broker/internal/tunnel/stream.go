package tunnel

// Streamed executions (docs/design/25-files.md#streaming; api/proto/kelso/broker/v1/tunnel.proto).
//
// A file step answers ExecResult{stream: true} with the allowlisted response headers, then its body in ExecBody
// frames, the last one with last = true, then exactly one ExecTrailer (directly after the ExecResult for an empty
// body). All executions share one tunnel stream, so each streamed execution has its own credit: an implicit
// window of InitialWindow bytes, extended by the gateway's BodyCredit frames. The broker never sends beyond it.
//
// A stream is aborted as stalled when it waits for credit longer than CreditIdle, when it moves fewer than
// MinThroughput bytes per second averaged over ThroughputWindow of time it was not waiting for credit (a slow file
// host, not a slow gateway), or after verify.MaxFileDuration in all. Cancel{exec_id} aborts it as canceled. The
// sub-limits on how many streams run at once are taken at step 6 (ceiling.AcquireStream), before the upstream
// request.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
)

// Streaming limits (25 Streaming).
const (
	// InitialWindow is the credit every streamed execution starts with.
	InitialWindow = 1 << 20
	// CreditIdle is the longest a stream waits for credit.
	CreditIdle = 60 * time.Second
	// MinThroughput is the slowest a stream may read from the service, in bytes per second.
	MinThroughput = 16 << 10
	// ThroughputWindow is the time MinThroughput is averaged over.
	ThroughputWindow = 30 * time.Second
	// maxCredit bounds the credit a stream can hold, so a gateway can't overflow the counter.
	maxCredit = 1 << 40
)

// streamLimits are the watchdog's limits; tests shorten them (StreamLimitsForTest).
type streamLimits struct {
	creditIdle time.Duration
	window     time.Duration
	minRate    uint64
	tick       time.Duration
}

var defaultStreamLimits = streamLimits{creditIdle: CreditIdle, window: ThroughputWindow, minRate: MinThroughput,
	tick: time.Second}

// limits is the package's streaming limits; tests replace it before starting a client.
var limits = defaultStreamLimits

// streams is a session's streamed executions by exec id (the zero value is ready).
type streams struct {
	mu sync.Mutex
	m  map[string]*credit
}

// credit is one streamed execution's flow control.
type credit struct {
	body verify.StreamBody

	mu        sync.Mutex
	window    uint64
	waitSince time.Time // when the pump started waiting for credit; zero while not waiting
	changed   chan struct{}
	dead      chan struct{}
	killed    bool
}

func (t *streams) open(id string, body verify.StreamBody) *credit {
	c := &credit{body: body, window: InitialWindow, changed: make(chan struct{}), dead: make(chan struct{})}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]*credit{}
	}
	t.m[id] = c
	return c
}

func (t *streams) close(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.m, id)
}

func (t *streams) get(id string) *credit {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[id]
}

// grant adds a BodyCredit; credit for an unknown or finished execution is ignored.
func (t *streams) grant(bc *brokerv1.BodyCredit) {
	c := t.get(bc.GetExecId())
	if c == nil || bc.GetBytes() == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.window = min(c.window+min(bc.GetBytes(), maxCredit), maxCredit)
	close(c.changed)
	c.changed = make(chan struct{})
}

// cancel aborts a streamed execution (Cancel{exec_id}); it reports whether one was running.
func (t *streams) cancel(id string) bool {
	c := t.get(id)
	if c == nil {
		return false
	}
	c.kill(grant.RefusalCanceled)
	return true
}

// kill aborts the stream with a code and wakes a pump waiting for credit.
func (c *credit) kill(code string) {
	c.body.Abort(code)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.killed {
		c.killed = true
		close(c.dead)
	}
}

// take waits until the window holds n bytes and takes them. It returns false when the stream was killed or the
// session ended.
func (c *credit) take(n uint64, done <-chan struct{}) bool {
	for {
		c.mu.Lock()
		if c.killed {
			c.mu.Unlock()
			return false
		}
		if c.window >= n {
			c.window -= n
			c.waitSince = time.Time{}
			c.mu.Unlock()
			return true
		}
		if c.waitSince.IsZero() {
			c.waitSince = time.Now()
		}
		ch := c.changed
		c.mu.Unlock()
		select {
		case <-ch:
		case <-c.dead:
			return false
		case <-done:
			return false
		}
	}
}

// waiting returns how long the pump has been waiting for credit (0 when it isn't).
func (c *credit) waiting(now time.Time) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.waitSince.IsZero() {
		return 0
	}
	return now.Sub(c.waitSince)
}

// meter measures a stream's throughput over the time it was not waiting for credit.
type meter struct {
	mu     sync.Mutex
	start  time.Time
	bytes  uint64
	paused time.Duration
}

func (m *meter) add(n int) {
	m.mu.Lock()
	m.bytes += uint64(n) //nolint:gosec // G115: a chunk length
	m.mu.Unlock()
}

// slow reports, at each completed window of active time, whether the window moved fewer than minRate bytes per
// second; a window that passes starts the next one.
func (m *meter) slow(now time.Time, waited time.Duration, l streamLimits) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	active := now.Sub(m.start) - m.paused - waited
	if active < l.window {
		return false
	}
	if float64(m.bytes) < float64(l.minRate)*active.Seconds() {
		return true
	}
	m.start, m.bytes, m.paused = now, 0, -waited
	return false
}

// pauseFor records time spent waiting for credit.
func (m *meter) pauseFor(d time.Duration) {
	m.mu.Lock()
	m.paused += d
	m.mu.Unlock()
}

// pump sends a streamed execution: the ExecResult, the body within the credit and the trailer. It runs on the
// execution's dispatch goroutine and always finishes the stream, so its receipt is signed and its slots freed.
func (s *session) pump(ctx context.Context, id string, res verify.Result) {
	body := res.Stream
	fr := res.Frame
	if fr == nil {
		fr = &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, Stream: true}
	}
	fr.ExecId = id
	c := s.files.open(id, body)
	defer s.files.close(id)
	if !s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Result{Result: fr}}) {
		body.Abort(grant.RefusalCanceled)
		body.Finish(ctx)
		return
	}
	m := &meter{start: time.Now()}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.watch(c, m, stop)
	}()
	var prev []byte
	seq := uint32(0)
	send := func(b []byte, last bool) bool {
		t0 := time.Now()
		ok := c.take(uint64(len(b)), s.done)
		m.pauseFor(time.Since(t0))
		if !ok {
			return false
		}
		if !s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Body{Body: &brokerv1.ExecBody{ExecId: id, Seq: seq,
			Data: b, Last: last}}}) {
			return false
		}
		body.Delivered(b)
		seq++
		return true
	}
	for {
		b, err := body.Next()
		if err != nil {
			if errors.Is(err, io.EOF) && prev != nil && !send(prev, true) {
				c.kill(grant.RefusalCanceled)
			}
			break
		}
		m.add(len(b))
		if prev != nil && !send(prev, false) {
			c.kill(grant.RefusalCanceled) // the stalled code, if the watchdog killed it, came first
			break
		}
		prev = bytes.Clone(b)
	}
	close(stop)
	wg.Wait()
	tr := body.Finish(context.WithoutCancel(ctx))
	if tr == nil {
		tr = &brokerv1.ExecTrailer{Status: brokerv1.ExecResult_FAILED, Refusal: grant.RefusalUpstreamError}
	}
	tr.ExecId = id
	s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Trailer{Trailer: tr}})
}

// watch aborts the stream as stalled when it waited for credit too long or read too slowly.
func (s *session) watch(c *credit, m *meter, stop <-chan struct{}) {
	t := time.NewTicker(limits.tick)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-s.done:
			c.kill(grant.RefusalCanceled)
			return
		case now := <-t.C:
			w := c.waiting(now)
			if w > limits.creditIdle || m.slow(now, w, limits) {
				c.kill(grant.RefusalStalled)
				return
			}
		}
	}
}
