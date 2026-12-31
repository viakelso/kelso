package httpapi

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// idleStream is an EventStream with nothing to deliver: Next waits for its context.
type idleStream struct{ closed chan struct{} }

func (s *idleStream) Next(ctx context.Context) (core.Delivery, error) {
	<-ctx.Done()
	return core.Delivery{}, ctx.Err()
}
func (s *idleStream) Ack(context.Context, string) error { return nil }
func (s *idleStream) Close() error                      { close(s.closed); return nil }

func shortSSE(t *testing.T, heartbeat, bound time.Duration) {
	t.Helper()
	h, b := sseHeartbeat, sseWriteBound
	sseHeartbeat, sseWriteBound = heartbeat, bound
	t.Cleanup(func() { sseHeartbeat, sseWriteBound = h, b })
}

// An idle stream sends a heartbeat comment every sseHeartbeat.
func TestSSEHeartbeat(t *testing.T) {
	shortSSE(t, 20*time.Millisecond, time.Second)
	s := &Server{cfg: Config{Log: slog.New(slog.DiscardHandler)}}
	ctx, cancel := context.WithCancel(t.Context())
	st := &idleStream{closed: make(chan struct{})}
	pr, pw := io.Pipe()
	go s.pumpSSE(ctx, st, pw)
	sc := bufio.NewScanner(pr)
	beats := 0
	for sc.Scan() && beats < 3 {
		if sc.Text() == ": heartbeat" {
			beats++
		}
	}
	cancel()
	_, _ = io.Copy(io.Discard, pr)
	<-st.closed
	if beats < 3 {
		t.Fatalf("%d heartbeats", beats)
	}
}

// A reader that doesn't take a write within sseWriteBound is cut: the stream ends with errSlowReader and closes.
func TestSSESlowReaderIsCut(t *testing.T) {
	shortSSE(t, 10*time.Millisecond, 100*time.Millisecond)
	s := &Server{cfg: Config{Log: slog.New(slog.DiscardHandler)}}
	st := &idleStream{closed: make(chan struct{})}
	pr, pw := io.Pipe()
	go s.pumpSSE(t.Context(), st, pw)
	// Read nothing: the first write never completes.
	select {
	case <-st.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived a reader that takes nothing")
	}
	_, err := io.ReadAll(pr)
	if !errors.Is(err, errSlowReader) {
		t.Fatalf("pipe ended with %v", err)
	}
}

// takenStream is an EventStream that always has an event, and says when one is taken from it.
type takenStream struct {
	idleStream
	taken chan struct{}
}

func (s *takenStream) Next(context.Context) (core.Delivery, error) {
	s.taken <- struct{}{}
	return core.Delivery{Cursor: "cur_1", Event: []byte(`{}`)}, nil
}

// An event is taken from the stream only when the reader is ready for it. One taken before would wait for a slow reader,
// for up to sseWriteBound, and then go out however old it is.
func TestSSETakesNoEventBeforeItsReaderIsBack(t *testing.T) {
	shortSSE(t, time.Second, 10*time.Second)
	s := &Server{cfg: Config{Log: slog.New(slog.DiscardHandler)}}
	st := &takenStream{idleStream: idleStream{closed: make(chan struct{})}, taken: make(chan struct{}, 8)}
	pr, pw := io.Pipe()
	go s.pumpSSE(t.Context(), st, pw)
	buf := make([]byte, 4096)
	readUntil := func(want string) {
		t.Helper()
		for {
			n, err := pr.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(buf[:n]), want) {
				return
			}
		}
	}
	for i, frame := range []string{"retry:", "id: cur_1", "id: cur_1"} {
		readUntil(frame)
		time.Sleep(100 * time.Millisecond) // the reader is busy with that frame
		if n := len(st.taken); n != i {
			t.Fatalf("after frame %d: %d events taken from the stream", i, n)
		}
	}
	_ = pr.Close()
	<-st.closed
}

// leavingClient is a response writer whose client is gone after the first write, and which records write deadlines
// set after the handler returned. Like the HTTP/2 server's, its deadline and its end share an unsynchronized field,
// so -race reports a deadline set from another goroutine without ordering against the handler's end.
type leavingClient struct {
	h      http.Header
	writes int
	done   bool // written when the handler returned, read by SetWriteDeadline (as http2's responseWriter does)

	mu        sync.Mutex
	deadlines int // set while the handler ran
	late      int // set after it returned
}

func (c *leavingClient) Header() http.Header { return c.h }
func (c *leavingClient) WriteHeader(int)     {}
func (c *leavingClient) Flush()              {}
func (c *leavingClient) Write(b []byte) (int, error) {
	if c.writes++; c.writes > 1 {
		return 0, errors.New("client gone")
	}
	return len(b), nil
}

func (c *leavingClient) SetWriteDeadline(time.Time) error {
	if c.done {
		c.mu.Lock()
		c.late++
		c.mu.Unlock()
		return http.ErrAbortHandler
	}
	c.mu.Lock()
	c.deadlines++
	c.mu.Unlock()
	return nil
}

// A stream whose client left: its handler returns as its write fails, and the pump, still running, never touches the
// response after that. Setting the write deadline of its next heartbeat after the handler has returned would be a data
// race in the HTTP/2 server (responseWriter.SetWriteDeadline against handlerDone).
func TestSSENoDeadlineAfterTheHandlerReturned(t *testing.T) {
	shortSSE(t, 5*time.Millisecond, time.Second)
	s := &Server{cfg: Config{Log: slog.New(slog.DiscardHandler)}}
	st := &idleStream{closed: make(chan struct{})}
	c := &leavingClient{h: http.Header{}}
	pr, pw := io.Pipe()
	go s.pumpSSE(t.Context(), st, pw)
	res := gen.StreamSubscription200TexteventStreamResponse{Body: &sseBody{pr: pr, rc: http.NewResponseController(c)}}
	if err := res.VisitStreamSubscriptionResponse(c); err == nil {
		t.Fatal("the handler's copy ended without the client's error")
	}
	c.done = true // the handler returned
	select {
	case <-st.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the pump outlived the handler")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deadlines == 0 || c.late != 0 {
		t.Fatalf("write deadlines: %d while the handler ran, %d after it returned", c.deadlines, c.late)
	}
}
