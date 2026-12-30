package outbound_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
)

// TestStalledDownloadsLeaveCallsASlot: four stalled downloads on a connection with concurrency 4 hold at most
// three slots (the fourth waits at step 6 without a concurrency slot), so a call on the same connection still runs
// within its latency budget.
func TestStalledDownloadsLeaveCallsASlot(t *testing.T) {
	w := newFWorld(t)
	con := w.fconn("filesvc", filesCeiling(4), newSecret("slots4"))
	release := make(chan struct{})
	w.svc.handle(hostAPI+"/files/", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write(make([]byte, 1000))
		rw.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	w.svc.handle(hostAPI+"/items/1", serve([]byte(`{"id":1}`), "application/json"))
	roots := []string{usrA, "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "usr_cccccccccccccccccccccccccc", "usr_dddddddddddddddddddddddddd"}
	var mu sync.Mutex
	var streams []verify.StreamBody
	var wg sync.WaitGroup
	type result struct {
		n int
		verify.Result
	}
	results := make(chan result, 4)
	giveUp := make([]context.CancelFunc, len(roots))
	const limit = time.Minute // how long a download waits for a slot
	start := time.Now()
	for n, root := range roots {
		ctx, cancel := context.WithCancel(w.ctx)
		defer cancel()
		giveUp[n] = cancel
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := w.startCtx(ctx, step{con: con, op: "filesvc.file.download@1", url: fileURL, root: root, tmo: u64(uint64(limit.Milliseconds()))})
			if r.Stream != nil {
				_, _ = r.Stream.Next() // reads the first chunk; the next read would stall
				mu.Lock()              // Next and Finish run in sequence, never at once (verify.StreamBody)
				streams = append(streams, r.Stream)
				mu.Unlock()
			}
			results <- result{n, r}
		}()
	}
	// Three streams start; the fourth waits for a stream slot.
	deadline := time.Now().Add(5 * time.Second)
	for w.limiter.Streams() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if w.limiter.Streams() != 3 {
		t.Fatalf("%d streams running on a concurrency-4 connection", w.limiter.Streams())
	}
	call := w.run(step{con: con, op: "filesvc.item.get@1", url: "https://" + hostAPI + "/items/1", plain: true})
	if call.frame.GetStatus() != brokerv1.ExecResult_OK || call.frame.GetHttp().GetStatus() != 200 {
		t.Fatalf("call next to stalled downloads: %s/%s", call.frame.GetStatus(), call.frame.GetRefusal())
	}
	// No download reached its limit yet, so the call didn't need the fourth to give up first.
	if took := time.Since(start); took >= limit {
		t.Fatalf("the call was answered %v after the downloads started, when the fourth may have given up", took)
	}
	// The fourth still waits, without a slot; the test ends its wait.
	waiting := map[int]bool{0: true, 1: true, 2: true, 3: true}
	for range 3 {
		r := <-results
		if r.Stream == nil {
			t.Fatalf("a download ended before the fourth's wait did: %s/%s", r.Frame.GetStatus(), r.Frame.GetRefusal())
		}
		delete(waiting, r.n)
	}
	for n := range waiting {
		giveUp[n]()
	}
	if r := <-results; r.Stream != nil || r.Frame.GetRefusal() != grant.RefusalRateLimited {
		t.Fatalf("the fourth download was not held back: %s/%s", r.Frame.GetStatus(), r.Frame.GetRefusal())
	}
	// Without that it gives up at its own time limit.
	w.expect(w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, root: roots[3], tmo: u64(100)}),
		brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	close(release)
	mu.Lock()
	for _, s := range streams {
		s.Abort(grant.RefusalCanceled)
		s.Finish(w.ctx)
	}
	mu.Unlock()
	wg.Wait()
	if w.limiter.Streams() != 0 || w.limiter.Inflight() != 0 {
		t.Fatal("slots held after the streams finished")
	}
}

// TestConcurrencyOneRunsNoDownloads: on a connection with a concurrency of 1 a download would take the only
// slot, so it is refused at step 6 (ceiling_denied) without holding anything, and calls keep their slot. The local
// operator can't enable files there either (`ceiling apply`, cmd/kelso-broker files_test.go).
func TestConcurrencyOneRunsNoDownloads(t *testing.T) {
	w := newFWorld(t)
	con := w.fconn("filesvc", filesCeiling(1), newSecret("one"))
	w.svc.handle(hostAPI+"/files/", serve([]byte("bytes"), "text/plain"))
	w.svc.handle(hostAPI+"/items/1", serve([]byte(`{"id":1}`), "application/json"))
	for range 3 {
		w.expect(w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL}), brokerv1.ExecResult_REFUSED,
			grant.RefusalCeilingDenied)
	}
	if w.limiter.Streams() != 0 || w.limiter.Inflight() != 0 {
		t.Fatal("a refused download holds a slot")
	}
	for _, h := range w.svc.all() {
		if strings.HasPrefix(h.Path, "/files/") {
			t.Fatal("a download reached the service")
		}
	}
	call := w.run(step{con: con, op: "filesvc.item.get@1", url: "https://" + hostAPI + "/items/1", plain: true})
	if call.frame.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("call on a concurrency-1 connection: %s/%s", call.frame.GetStatus(), call.frame.GetRefusal())
	}
}
