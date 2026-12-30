// Package stall ends a response whose client doesn't take it (16 Operations, Request limits). What a response is made of
// stays in memory until it is written, so a client that stops reading would hold that memory as long as it likes.
//
// The limit is on progress, not on the whole response: a long poll, an event stream or a large file on a slow line may
// take hours, as long as each piece of 16 KiB is written in time. Behind a proxy that takes the whole response, that is the
// proxy's progress and not its client's.
package stall

import (
	"net/http"
	"sync"
	"time"
)

// DefaultAfter is how long a piece of 16 KiB may take. It has to outlast a client that is only cut off for a moment: after
// a break of half a minute, TCP's growing pauses put its next try up to half a minute later. And it is as long as a
// broker keeps up a download that nobody takes, so a longer one wouldn't save a file.
const DefaultAfter = time.Minute

// piece is how much of a response has to move within the limit. Small, so that a slow line is not a stalled one.
const piece = 16 << 10

// Limit makes srv end every response of which a piece of 16 KiB does not complete within the time after. Call it once srv has its Handler.
func Limit(srv *http.Server, after time.Duration) {
	srv.Handler = handler(srv.Handler, after)
	// What net/http writes itself before the handler runs; handler takes over from it.
	srv.WriteTimeout = after
	// An HTTP/2 response also waits when the connection itself is stuck. Its own deadline can't end that, because the
	// frame that would is stuck as well.
	if srv.HTTP2 == nil {
		srv.HTTP2 = &http.HTTP2Config{}
	}
	srv.HTTP2.WriteByteTimeout = after
}

func handler(next http.Handler, after time.Duration) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w := &writer{ResponseWriter: rw, ctl: http.NewResponseController(rw), after: after}
		w.rest() // the handler may take its time before it writes
		// net/http sends what is still buffered after the handler returned.
		defer func() { _ = w.ctl.SetWriteDeadline(time.Now().Add(after)) }()
		next.ServeHTTP(w, r)
	})
}

// writer is a ResponseWriter that gives each piece written a deadline of its own.
type writer struct {
	http.ResponseWriter
	ctl   *http.ResponseController // of the ResponseWriter; a writer without deadlines, as in tests, writes to memory
	after time.Duration

	mu  sync.Mutex
	own time.Time // the deadline the handler set itself, which stays in force
}

func (w *writer) Write(p []byte) (n int, err error) {
	defer w.rest()
	for {
		k := min(len(p), piece)
		w.start()
		m, err := w.ResponseWriter.Write(p[:k])
		n += m
		if p = p[k:]; err != nil || len(p) == 0 {
			return n, err
		}
	}
}

// Flush implements http.Flusher, which some handlers ask for by type.
func (w *writer) Flush() { _ = w.FlushError() }

// FlushError is Flush for an http.ResponseController.
func (w *writer) FlushError() error {
	defer w.rest()
	w.start()
	return w.ctl.Flush()
}

// SetWriteDeadline sets the handler's own deadline. The limit still applies, whichever ends first.
func (w *writer) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.own = t
	return w.ctl.SetWriteDeadline(t)
}

// Unwrap lets an http.ResponseController reach the rest of what the underlying writer can do.
func (w *writer) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// start gives the next piece its time.
func (w *writer) start() {
	w.mu.Lock()
	defer w.mu.Unlock()
	t := time.Now().Add(w.after)
	if !w.own.IsZero() && w.own.Before(t) {
		t = w.own
	}
	_ = w.ctl.SetWriteDeadline(t)
}

// rest leaves only the handler's own deadline: nothing is being written, and a deadline ends an HTTP/2 stream even then.
func (w *writer) rest() {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.ctl.SetWriteDeadline(w.own)
}
