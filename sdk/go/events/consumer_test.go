package events_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/events"
	"viakelso.com/kelso/sdk/go/events/eventstest"
)

type world struct {
	t    *testing.T
	fake *eventstest.Fake
	srv  *httptest.Server
	sub  string

	mu     sync.Mutex
	sleeps []time.Duration
	retry  []error
}

func newWorld(t *testing.T) *world {
	t.Helper()
	f := eventstest.New()
	f.Heartbeat = 50 * time.Millisecond
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &world{t: t, fake: f, srv: srv, sub: f.AddSubscription("board")}
}

// opts are fast options: short backoff, frequent acks, and a Sleep that records what it was asked to wait but
// waits at most 20 ms, so a Retry-After of 1 s doesn't slow the test.
func (w *world) opts(mode events.Mode) events.Options {
	return events.Options{
		Mode: mode, Wait: time.Second, MinBackoff: 5 * time.Millisecond, MaxBackoff: 50 * time.Millisecond,
		AckInterval: 20 * time.Millisecond, IdleTimeout: 2 * time.Second,
		Sleep: func(ctx context.Context, d time.Duration) error {
			w.mu.Lock()
			w.sleeps = append(w.sleeps, d)
			w.mu.Unlock()
			return kelso.SleepContext(ctx, min(d, 20*time.Millisecond))
		},
		OnRetry: func(err error, _ time.Duration) {
			w.mu.Lock()
			w.retry = append(w.retry, err)
			w.mu.Unlock()
		},
	}
}

func (w *world) consumer(o events.Options) *events.Consumer {
	w.t.Helper()
	c, err := events.New(w.srv.Client(), w.srv.URL, w.sub, o)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func (w *world) enqueue(n int) []string {
	var ids []string
	for range n {
		raw, id := eventstest.NewEvent("issue.updated")
		if err := w.fake.Enqueue(w.sub, raw); err != nil {
			w.t.Error(err)
		}
		ids = append(ids, id)
	}
	return ids
}

// collector records what a handler saw and cancels the run once every wanted id was processed.
type collector struct {
	mu     sync.Mutex
	calls  []string
	unique map[string]bool
	want   int
	cancel context.CancelFunc
	on     func(n int) // called after the nth call (1-based), outside the lock
}

func newCollector(want int, cancel context.CancelFunc) *collector {
	return &collector{unique: map[string]bool{}, want: want, cancel: cancel}
}

func (c *collector) handle(_ context.Context, e events.Event) error {
	c.mu.Lock()
	c.calls = append(c.calls, e.ID)
	c.unique[e.ID] = true
	n, done := len(c.calls), len(c.unique) >= c.want
	c.mu.Unlock()
	if c.on != nil {
		c.on(n)
	}
	if done {
		c.cancel()
	}
	return nil
}

func run(t *testing.T, c *events.Consumer, h events.Handler, ctx context.Context) error {
	t.Helper()
	errc := make(chan error, 1)
	go func() { errc <- c.Run(ctx, h) }()
	select {
	case err := <-errc:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("Run didn't end")
		return nil
	}
}

func ctxFor(t *testing.T) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	return ctx, cancel
}

var modes = []events.Mode{events.LongPoll, events.Stream}

func TestDeliversInOrderAndAcks(t *testing.T) {
	for _, mode := range modes {
		t.Run(mode.String(), func(t *testing.T) {
			w := newWorld(t)
			ids := w.enqueue(250) // more than one page
			ctx, cancel := ctxFor(t)
			col := newCollector(len(ids), cancel)
			if err := run(t, w.consumer(w.opts(mode)), col.handle, ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("Run: %v", err)
			}
			if strings.Join(col.calls, ",") != strings.Join(ids, ",") {
				t.Fatalf("order or duplicates: got %d calls for %d events", len(col.calls), len(ids))
			}
			if left := w.fake.Unacked(w.sub); len(left) != 0 {
				t.Fatalf("%d events left unacknowledged", len(left))
			}
		})
	}
}

// TestSurvivesFaults is the acceptance test: a dropped connection, a gateway restart and lost acks lose nothing,
// and with Once each event id is processed exactly once, although the consumer receives duplicates.
func TestSurvivesFaults(t *testing.T) {
	type fault struct {
		name   string
		inject func(w *world)
	}
	faults := []fault{
		{"dropped connection", func(w *world) { w.fake.Kill() }},
		{"gateway restart", func(w *world) { w.fake.Restart(150 * time.Millisecond) }},
		{"lost acks", func(w *world) { w.fake.FailAcks(3) }},
	}
	for _, mode := range modes {
		for _, f := range faults {
			t.Run(mode.String()+"/"+f.name, func(t *testing.T) {
				w := newWorld(t)
				first := w.enqueue(40)
				ctx, cancel := ctxFor(t)
				col := newCollector(80, cancel)
				var once sync.Once
				col.on = func(n int) {
					if n == 15 {
						once.Do(func() {
							f.inject(w)
							// More changes arrive while the consumer is cut off or restarting.
							go func() { time.Sleep(30 * time.Millisecond); w.enqueue(40) }()
						})
					}
				}
				var raw []string
				var rmu sync.Mutex
				counting := func(ctx context.Context, e events.Event) error {
					rmu.Lock()
					raw = append(raw, e.ID)
					rmu.Unlock()
					return nil
				}
				seen := events.NewMemoryStore(0)
				h := events.Once(seen, func(ctx context.Context, e events.Event) error {
					if err := counting(ctx, e); err != nil {
						return err
					}
					return col.handle(ctx, e)
				})
				if err := run(t, w.consumer(w.opts(mode)), h, ctx); !errors.Is(err, context.Canceled) {
					t.Fatalf("Run: %v", err)
				}
				col.mu.Lock()
				defer col.mu.Unlock()
				if len(col.unique) != 80 {
					t.Fatalf("processed %d distinct events, want 80", len(col.unique))
				}
				for _, id := range first {
					if !col.unique[id] {
						t.Fatalf("lost %s", id)
					}
				}
				if len(col.calls) != len(col.unique) {
					t.Fatalf("Once let a duplicate through: %d calls for %d ids", len(col.calls), len(col.unique))
				}
				if left := w.fake.Unacked(w.sub); len(left) != 0 {
					t.Fatalf("%d events left unacknowledged", len(left))
				}
			})
		}
	}
}

// TestDuplicatesWithoutOnce shows why the helper exists: after an ack is lost, events are delivered again.
func TestDuplicatesWithoutOnce(t *testing.T) {
	w := newWorld(t)
	w.enqueue(5)
	w.fake.FailAcks(1 << 30) // every ack of the first run is lost
	ctx, cancel := ctxFor(t)
	var calls int
	var mu sync.Mutex
	o := w.opts(events.LongPoll)
	o.Wait = time.Second
	h := func(context.Context, events.Event) error {
		mu.Lock()
		defer mu.Unlock()
		if calls++; calls == 10 {
			cancel()
		}
		return nil
	}
	// The consumer reads after its cursor, so the same Run doesn't see them again; a new Run (a restarted
	// process) starts at the oldest unacknowledged event and does.
	ctx1, cancel1 := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel1()
	crashed := o
	sleep := o.Sleep
	crashed.Sleep = func(c context.Context, d time.Duration) error {
		if ctx1.Err() != nil {
			return ctx1.Err() // the process is gone: no retries of the last ack
		}
		return sleep(c, d)
	}
	_ = run(t, w.consumer(crashed), h, ctx1)
	w.fake.FailAcks(0)
	_ = run(t, w.consumer(o), h, ctx)
	if calls != 10 {
		t.Fatalf("%d calls, want each of 5 events twice", calls)
	}
}

func TestRedeliveredIDIsProcessedOnce(t *testing.T) {
	for _, mode := range modes {
		t.Run(mode.String(), func(t *testing.T) {
			w := newWorld(t)
			raw, id := eventstest.NewEvent("message.created")
			if err := w.fake.Enqueue(w.sub, raw); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := ctxFor(t)
			var calls []string
			var mu sync.Mutex
			last, lastID := eventstest.NewEvent("message.created")
			h := events.Once(events.NewMemoryStore(0), func(_ context.Context, e events.Event) error {
				mu.Lock()
				defer mu.Unlock()
				calls = append(calls, e.ID)
				if e.ID == id {
					// The broker re-sends the batch after the gateway acked it: the same id is queued again.
					go func() {
						for len(w.fake.Unacked(w.sub)) != 0 {
							time.Sleep(5 * time.Millisecond)
						}
						if err := w.fake.Enqueue(w.sub, eventstest.EventWithID(id, "message.created"), last); err != nil {
							t.Error(err)
						}
					}()
				}
				if e.ID == lastID {
					cancel()
				}
				return nil
			})
			if err := run(t, w.consumer(w.opts(mode)), h, ctx); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if strings.Join(calls, ",") != id+","+lastID {
				t.Fatalf("calls %v", calls)
			}
		})
	}
}

func TestStreamResumesWithOnResume(t *testing.T) {
	w := newWorld(t)
	w.enqueue(10)
	ctx, cancel := ctxFor(t)
	col := newCollector(20, cancel)
	var once sync.Once
	col.on = func(n int) {
		if n == 5 {
			once.Do(func() { w.fake.Kill(); go w.enqueue(10) })
		}
	}
	o := w.opts(events.Stream)
	o.AckInterval = time.Hour // only the resume acknowledges
	o.AckEvery = 1000
	if err := run(t, w.consumer(o), col.handle, ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var resumed bool
	for _, r := range w.fake.Requests() {
		if strings.HasSuffix(r.Path, "/stream") && r.Header.Get("Last-Event-ID") != "" {
			if r.Query != "ack=on_resume" {
				t.Fatalf("resumed without ack=on_resume: %q", r.Query)
			}
			resumed = true
		}
	}
	if !resumed {
		t.Fatal("the consumer didn't resume after its last processed event")
	}
	if len(w.fake.Acks()) == 0 || len(w.fake.Unacked(w.sub)) != 0 {
		t.Fatalf("acks %d, unacked %d", len(w.fake.Acks()), len(w.fake.Unacked(w.sub)))
	}
}

func TestNoAckLeavesEventsQueued(t *testing.T) {
	for _, mode := range modes {
		t.Run(mode.String(), func(t *testing.T) {
			w := newWorld(t)
			ids := w.enqueue(7)
			ctx, cancel := ctxFor(t)
			col := newCollector(len(ids), cancel)
			o := w.opts(mode)
			o.NoAck = true
			if err := run(t, w.consumer(o), col.handle, ctx); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if len(col.calls) != 7 || len(w.fake.Unacked(w.sub)) != 7 || len(w.fake.Acks()) != 0 {
				t.Fatalf("calls %d unacked %d acks %d", len(col.calls), len(w.fake.Unacked(w.sub)), len(w.fake.Acks()))
			}
			for _, r := range w.fake.Requests() {
				if strings.Contains(r.Query, "on_resume") || strings.HasSuffix(r.Path, "/ack") {
					t.Fatalf("a peek acknowledged: %s %s?%s", r.Method, r.Path, r.Query)
				}
			}
		})
	}
}

func TestHandlerErrorEndsRunAndKeepsTheEvent(t *testing.T) {
	for _, mode := range modes {
		t.Run(mode.String(), func(t *testing.T) {
			w := newWorld(t)
			ids := w.enqueue(5)
			ctx, cancel := ctxFor(t)
			defer cancel()
			boom := errors.New("boom")
			seen := events.NewMemoryStore(0)
			var got []string
			failed := false
			h := events.Once(seen, func(_ context.Context, e events.Event) error {
				if e.ID == ids[2] && !failed {
					failed = true
					return boom
				}
				got = append(got, e.ID)
				if len(got) == 5 {
					cancel()
				}
				return nil
			})
			c := w.consumer(w.opts(mode))
			err := run(t, c, h, ctx)
			var he *events.HandlerError
			if !errors.As(err, &he) || he.Event != ids[2] || !errors.Is(err, boom) {
				t.Fatalf("Run: %v", err)
			}
			if left := w.fake.Unacked(w.sub); len(left) == 0 || left[0] != ids[2] && mode == events.Stream {
				t.Fatalf("unacked %v", left)
			}
			// A new Run picks up at the failed event; Once skips what was done.
			if err := run(t, c, h, ctx); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if strings.Join(got, ",") != strings.Join(ids, ",") {
				t.Fatalf("got %v", got)
			}
		})
	}
}

func TestAnotherStreamReplacesThisOne(t *testing.T) {
	w := newWorld(t)
	w.enqueue(1)
	ctx, cancel := ctxFor(t)
	defer cancel()
	h := func(context.Context, events.Event) error {
		// Another reader opens the subscription's stream.
		go func() {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, w.srv.URL+"/v1/subscriptions/"+w.sub+"/stream", nil)
			resp, err := w.srv.Client().Do(req)
			if err == nil {
				<-ctx.Done()
				_ = resp.Body.Close()
			}
		}()
		return nil
	}
	if err := run(t, w.consumer(w.opts(events.Stream)), h, ctx); !errors.Is(err, events.ErrReplaced) {
		t.Fatalf("Run: %v", err)
	}
}

// A stream whose access ended while it was open is opened again: the client may have a new token by then. The refusal of
// that request is final.
func TestStreamWhoseAccessEndedIsOpenedAgain(t *testing.T) {
	const refusal = `{"code":"unauthenticated","title":"Unauthenticated","status":401}`
	var opened atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		if opened.Add(1) == 1 {
			rw.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(rw, "event: error\ndata: "+refusal+"\n\n")
			return
		}
		rw.Header().Set("Content-Type", "application/problem+json")
		rw.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(rw, refusal)
	}))
	defer srv.Close()
	w := newWorld(t)
	w.srv = srv
	ctx, cancel := ctxFor(t)
	defer cancel()
	err := run(t, w.consumer(w.opts(events.Stream)), func(context.Context, events.Event) error { return nil }, ctx)
	if kelso.ProblemCode(err) != "unauthenticated" || opened.Load() != 2 {
		t.Fatalf("Run: %v after %d streams", err, opened.Load())
	}
}

// A quiet stream ends with each token. One that held doesn't count as a failure, or the waits between streams would grow
// to MaxBackoff, and events with them.
func TestStreamThatHeldStartsTheBackoffOver(t *testing.T) {
	w := newWorld(t)
	o := w.opts(events.Stream)
	hold := o.MaxBackoff + 10*time.Millisecond
	w.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/event-stream")
		_ = http.NewResponseController(rw).Flush()
		time.Sleep(hold)
		_, _ = io.WriteString(rw, "event: error\ndata: {\"code\":\"unauthenticated\",\"title\":\"Unauthenticated\",\"status\":401}\n\n")
	}))
	defer w.srv.Close()
	ctx, cancel := ctxFor(t)
	defer cancel()
	var waits []time.Duration
	o.OnRetry = func(_ error, d time.Duration) {
		if waits = append(waits, d); len(waits) == 6 {
			cancel()
		}
	}
	_ = run(t, w.consumer(o), func(context.Context, events.Event) error { return nil }, ctx)
	for _, d := range waits {
		if d != o.MinBackoff {
			t.Fatalf("waits between streams that held: %v, want %v each", waits, o.MinBackoff)
		}
	}
}

func TestFinalErrorsEndRun(t *testing.T) {
	for _, mode := range modes {
		t.Run(mode.String(), func(t *testing.T) {
			w := newWorld(t)
			w.enqueue(1)
			ctx, cancel := ctxFor(t)
			defer cancel()
			h := func(context.Context, events.Event) error {
				req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, w.srv.URL+"/v1/subscriptions/"+w.sub, nil)
				resp, err := w.srv.Client().Do(req)
				if err != nil {
					t.Error(err)
					return nil
				}
				_ = resp.Body.Close()
				return nil
			}
			err := run(t, w.consumer(w.opts(mode)), h, ctx)
			if c := kelso.ProblemCode(err); c != "subscription_gone" && c != "not_found" {
				t.Fatalf("Run: %v", err)
			}
		})
	}
	// An unknown subscription is final at once.
	w := newWorld(t)
	c, err := events.New(w.srv.Client(), w.srv.URL, eventstest.NewID("sub"), w.opts(events.LongPoll))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := ctxFor(t)
	defer cancel()
	if err := run(t, c, func(context.Context, events.Event) error { return nil }, ctx); kelso.ProblemCode(err) != "not_found" {
		t.Fatalf("Run: %v", err)
	}
}

func TestRetryAfterIsHonoured(t *testing.T) {
	w := newWorld(t)
	w.fake.SetDown(true)
	ids := w.enqueue(1)
	ctx, cancel := ctxFor(t)
	col := newCollector(len(ids), cancel)
	go func() { time.Sleep(100 * time.Millisecond); w.fake.SetDown(false) }()
	if err := run(t, w.consumer(w.opts(events.LongPoll)), col.handle, ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.sleeps) == 0 || w.sleeps[0] < time.Second {
		t.Fatalf("sleeps %v: Retry-After: 1 not honoured", w.sleeps)
	}
}

func TestSilentStreamIsReconnected(t *testing.T) {
	w := newWorld(t)
	w.fake.Heartbeat = time.Hour
	ctx, cancel := ctxFor(t)
	col := newCollector(1, cancel)
	o := w.opts(events.Stream)
	o.IdleTimeout = 100 * time.Millisecond
	go func() { time.Sleep(400 * time.Millisecond); w.enqueue(1) }()
	if err := run(t, w.consumer(o), col.handle, ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	silent := false
	for _, err := range w.retry {
		silent = silent || strings.Contains(err.Error(), "silent")
	}
	if !silent {
		t.Fatalf("retries %v: no reconnect for silence", w.retry)
	}
}

func TestSlowHandlerIsNotSilence(t *testing.T) {
	w := newWorld(t)
	w.fake.Heartbeat = time.Hour
	w.enqueue(2)
	ctx, cancel := ctxFor(t)
	o := w.opts(events.Stream)
	o.IdleTimeout = 100 * time.Millisecond
	n := 0
	h := func(context.Context, events.Event) error {
		time.Sleep(250 * time.Millisecond)
		if n++; n == 2 {
			cancel()
		}
		return nil
	}
	if err := run(t, w.consumer(o), h, ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if n != 2 || len(w.fake.Unacked(w.sub)) != 0 {
		t.Fatalf("calls %d, unacked %v", n, w.fake.Unacked(w.sub))
	}
}

func TestBrokenGatewayResponsesAreFinal(t *testing.T) {
	sub := eventstest.NewID("sub")
	for name, h := range map[string]http.HandlerFunc{
		"bad cursor": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"events": []any{json.RawMessage(eventstest.EventWithID(eventstest.NewID("evt"), "x"))}, "cursor": "cur_\n"})
		},
		"no cursor": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"events": []any{json.RawMessage(eventstest.EventWithID(eventstest.NewID("evt"), "x"))}})
		},
		"bad event": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"events": []any{map[string]any{"id": "nope"}}, "cursor": "cur_a"})
		},
		"page past the limit": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			evs := []any{}
			for range 3 {
				evs = append(evs, json.RawMessage(eventstest.EventWithID(eventstest.NewID("evt"), "x")))
			}
			if r.URL.Query().Get("limit") != "2" {
				t.Errorf("limit %q, want 2 (Max)", r.URL.Query().Get("limit"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"events": evs, "cursor": "cur_a"})
		},
		"a 200 that is not a page": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`{"events":[]}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(h)
			defer srv.Close()
			c, err := events.New(srv.Client(), srv.URL, sub, events.Options{Max: 2})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := ctxFor(t)
			defer cancel()
			err = run(t, c, func(context.Context, events.Event) error { t.Error("handler called"); return nil }, ctx)
			if err == nil || errors.Is(err, context.Canceled) {
				t.Fatalf("Run: %v", err)
			}
		})
	}
}

func TestNewValidates(t *testing.T) {
	sub := eventstest.NewID("sub")
	hc := http.DefaultClient
	for name, f := range map[string]func() (*events.Consumer, error){
		"no client": func() (*events.Consumer, error) { return events.New(nil, "https://k.example", sub, events.Options{}) },
		"bad sub": func() (*events.Consumer, error) {
			return events.New(hc, "https://k.example", "sub_../x", events.Options{})
		},
		"bad url": func() (*events.Consumer, error) { return events.New(hc, "ftp://k.example", sub, events.Options{}) },
		"query in url": func() (*events.Consumer, error) {
			return events.New(hc, "https://k.example?x=1", sub, events.Options{})
		},
		"negative": func() (*events.Consumer, error) {
			return events.New(hc, "https://k.example", sub, events.Options{Wait: -1})
		},
		"unknown mode": func() (*events.Consumer, error) {
			return events.New(hc, "https://k.example", sub, events.Options{Mode: 7})
		},
		"no sdk client": func() (*events.Consumer, error) { return events.NewFromClient(nil, sub, events.Options{}) },
	} {
		if _, err := f(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := events.New(hc, "https://k.example/", sub, events.Options{Wait: time.Hour, Limit: 10000})
	if err != nil || c == nil {
		t.Fatal(err)
	}
	if err := c.Run(context.Background(), nil); err == nil {
		t.Fatal("nil handler accepted")
	}
}

// TestStopsBetweenEvents: once the handler ends the context, no further event is handed over, also within a page
// or with the next frame already read; what was handled is acknowledged where the mode allows.
func TestStopsBetweenEvents(t *testing.T) {
	for _, mode := range modes {
		t.Run(mode.String(), func(t *testing.T) {
			w := newWorld(t)
			ids := w.enqueue(5)
			ctx, cancel := ctxFor(t)
			var got []string
			h := func(_ context.Context, e events.Event) error {
				if got = append(got, e.ID); len(got) == 2 {
					cancel()
				}
				return nil
			}
			if err := run(t, w.consumer(w.opts(mode)), h, ctx); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if strings.Join(got, ",") != strings.Join(ids[:2], ",") {
				t.Fatalf("handled %v", got)
			}
			left := w.fake.Unacked(w.sub)
			want := 3 // a stream acknowledges per event
			if mode == events.LongPoll {
				want = 5 // a page is acknowledged whole
			}
			if len(left) != want {
				t.Fatalf("unacked %d, want %d", len(left), want)
			}
		})
	}
}

// TestA200ThatIsNotAStreamIsFinal: a portal's or proxy's page answered with 200 ends Run at once instead of being
// retried forever.
func TestA200ThatIsNotAStreamIsFinal(t *testing.T) {
	var calls int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>sign in</html>"))
	}))
	defer srv.Close()
	c, err := events.New(srv.Client(), srv.URL, eventstest.NewID("sub"), events.Options{Mode: events.Stream})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := ctxFor(t)
	defer cancel()
	if err := run(t, c, func(context.Context, events.Event) error { return nil }, ctx); err == nil ||
		errors.Is(err, context.Canceled) {
		t.Fatalf("Run: %v", err)
	}
	if calls != 1 {
		t.Fatalf("%d requests, want 1", calls)
	}
}

// TestMaxAcksExactlyWhatWasHandled: Max ending inside what would be a page hands out and acknowledges exactly Max
// events, and Run returns nil.
func TestMaxAcksExactlyWhatWasHandled(t *testing.T) {
	for _, mode := range modes {
		for _, max := range []int{1, 2, 5} {
			t.Run(fmt.Sprintf("%s/%d", mode, max), func(t *testing.T) {
				w := newWorld(t)
				ids := w.enqueue(5)
				o := w.opts(mode)
				o.Max = max
				ctx, _ := ctxFor(t)
				var got []string
				h := func(_ context.Context, e events.Event) error { got = append(got, e.ID); return nil }
				if err := run(t, w.consumer(o), h, ctx); err != nil {
					t.Fatalf("Run: %v", err)
				}
				if strings.Join(got, ",") != strings.Join(ids[:max], ",") {
					t.Fatalf("handled %v", got)
				}
				if left := w.fake.Unacked(w.sub); strings.Join(left, ",") != strings.Join(ids[max:], ",") {
					t.Fatalf("unacked %v, want %v", left, ids[max:])
				}
			})
		}
	}
}

// TestNoAckMaxPeekDoesNotDisturbTheStream: a NoAck long-poll peek with Max leaves the subscription's open stream
// alone: no stream request of its own, so the consumer's stream is not replaced.
//
// The stream consumer's handler holds its first event until the peek is done, so nothing is acknowledged
// meanwhile: the peek always finds queued events. (A handler that returned at once let the stream acknowledge
// every event before a slow peek's read reached the gateway, which then long-polled an empty queue until the
// test's context ended.)
func TestNoAckMaxPeekDoesNotDisturbTheStream(t *testing.T) {
	w := newWorld(t)
	w.enqueue(3)
	ctx, cancel := ctxFor(t)
	streamErr := make(chan error, 1)
	first := make(chan struct{}, 10)
	release := make(chan struct{})
	go func() {
		streamErr <- w.consumer(w.opts(events.Stream)).Run(ctx, func(hctx context.Context, _ events.Event) error {
			first <- struct{}{}
			select {
			case <-release:
			case <-hctx.Done():
				return hctx.Err()
			}
			return nil
		})
	}()
	select {
	case <-first:
	case <-ctx.Done():
		t.Fatal("the stream consumer got nothing")
	}
	o := w.opts(events.LongPoll)
	o.NoAck, o.Max = true, 1
	var got []string
	if err := run(t, w.consumer(o), func(_ context.Context, e events.Event) error {
		got = append(got, e.ID)
		return nil
	}, ctx); err != nil || len(got) != 1 {
		t.Fatalf("peek: %v, %v", err, got)
	}
	streams := 0
	for _, r := range w.fake.Requests() {
		if strings.HasSuffix(r.Path, "/stream") {
			streams++
		}
	}
	if streams != 1 {
		t.Fatalf("%d stream requests, want the consumer's one", streams)
	}
	select {
	case err := <-streamErr:
		t.Fatalf("the stream ended: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	cancel()
	if err := <-streamErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("stream: %v", err)
	}
}
