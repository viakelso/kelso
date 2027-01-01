package events_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/events"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

func next(t *testing.T, s core.EventStream, n int) []core.Delivery {
	t.Helper()
	out := make([]core.Delivery, 0, n)
	for range n {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		d, err := s.Next(ctx)
		cancel()
		if err != nil {
			t.Fatalf("next: %v", err)
		}
		out = append(out, d)
	}
	return out
}

func deliveryIDs(t *testing.T, ds []core.Delivery) []string {
	t.Helper()
	page := core.EventPage{}
	for _, d := range ds {
		page.Events = append(page.Events, d.Event)
	}
	return pageIDs(t, page)
}

// SSE: a stream resumes with Last-Event-ID without loss; a consumer that receives events
// and crashes before acking gets them again after reconnecting; with ack=on_resume they count as acked; a second
// stream replaces the first, which can't ack after that.
func TestStreamResumeRedeliveryAndReplacement(t *testing.T) {
	// No waiter looks again by itself within the test, so what reaches a waiting stream came with a notification.
	w := newWorld(t, func(c *events.QueueConfig) { c.Recheck = 10 * time.Minute })
	w.run()
	sub := w.create(w.appX, core.SubscriptionRequest{})
	src := newSource()
	evs := []core.QueuedEvent{w.event(src, "1", "v1", "a", core.TaintNone), w.event(src, "2", "v1", "b", core.TaintNone),
		w.event(src, "3", "v1", "c", core.TaintNone), w.event(src, "4", "v1", "d", core.TaintNone)}
	w.enqueue(sub.ID, evs[0], evs[1])

	s1, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	got := next(t, s1, 2)
	if ids := deliveryIDs(t, got); !slices.Equal(ids, fmtIDs(evs[0], evs[1])) {
		t.Fatalf("stream 1: %v", ids)
	}
	// An event queued while the stream waits arrives: the NOTIFY wakes it.
	go func() { time.Sleep(100 * time.Millisecond); w.enqueue(sub.ID, evs[2]) }()
	third := next(t, s1, 1)
	if got := deliveryIDs(t, third)[0]; got != evs[2].ID {
		t.Fatalf("the waiting stream got %s", got)
	}
	if g, _ := w.q.Get(w.ctx, w.appX, sub.ID); !g.Streaming {
		t.Fatal("not streaming")
	}
	// The consumer crashes without acking: a new stream without Last-Event-ID gets everything again.
	_ = s1.Close()
	s2, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if ids := deliveryIDs(t, next(t, s2, 3)); !slices.Equal(ids, fmtIDs(evs[0], evs[1], evs[2])) {
		t.Fatalf("after a crash: %v", ids)
	}
	_ = s2.Close()
	// Resuming after the second event reads from the third, and acks nothing.
	s3, err := w.q.Stream(w.ctx, w.appX, sub.ID, got[1].Cursor, false)
	if err != nil {
		t.Fatal(err)
	}
	w.enqueue(sub.ID, evs[3])
	d3 := next(t, s3, 2)
	if ids := deliveryIDs(t, d3); !slices.Equal(ids, fmtIDs(evs[2], evs[3])) {
		t.Fatalf("resumed: %v", ids)
	}
	if page := w.read(w.appX, sub.ID, "", 10); len(page.Events) != 4 {
		t.Fatalf("resume acked something: %d unacked", len(page.Events))
	}
	// A second stream replaces the first: the first ends and can't ack.
	s4, err := w.q.Stream(w.ctx, w.appX, sub.ID, got[1].Cursor, true) // ack=on_resume: the first two are acked
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(w.ctx, 5*time.Second)
	_, err = s3.Next(ctx)
	cancel()
	if !errors.Is(err, core.ErrStreamReplaced) {
		t.Fatalf("replaced stream: %v", err)
	}
	if err := s3.Ack(w.ctx, got[1].Cursor); !errors.Is(err, core.ErrStreamReplaced) {
		t.Fatalf("replaced stream acked: %v", err)
	}
	// Nor over HTTP (POST /ack is SubscriptionStore.Ack): its cursors carry its epoch.
	wantCode(t, w.q.Ack(w.ctx, w.appX, sub.ID, d3[1].Cursor), problem.Conflict, "a replaced stream's cursor acked")
	_ = s3.Close()
	page := w.read(w.appX, sub.ID, "", 10)
	if ids := pageIDs(t, page); !slices.Equal(ids, fmtIDs(evs[2], evs[3])) {
		t.Fatalf("after ack=on_resume: %v", ids)
	}
	d := next(t, s4, 2)
	if err := s4.Ack(w.ctx, d[1].Cursor); err != nil {
		t.Fatal(err)
	}
	if page := w.read(w.appX, sub.ID, "", 10); len(page.Events) != 0 {
		t.Fatalf("after the stream's ack: %d", len(page.Events))
	}
	// Deleting the subscription ends the stream.
	go func() { time.Sleep(100 * time.Millisecond); _ = w.q.Delete(w.ctx, w.appX, sub.ID) }()
	ctx, cancel = context.WithTimeout(w.ctx, 5*time.Second)
	defer cancel()
	_, err = s4.Next(ctx)
	wantCode(t, err, problem.SubscriptionGone, "stream of a deleted subscription")
	_ = s4.Close()
}

func TestStreamRefusesForeignAndInvalidCursors(t *testing.T) {
	w := newWorld(t, nil)
	a := w.create(w.appX, core.SubscriptionRequest{})
	b := w.create(w.appX, core.SubscriptionRequest{})
	w.enqueue(b.ID, w.event(newSource(), "1", "v1", "a", core.TaintNone))
	pb := w.read(w.appX, b.ID, "", 10)
	_, err := w.q.Stream(w.ctx, w.appX, a.ID, pb.Cursor, false)
	wantCode(t, err, problem.CursorInvalid, "stream with another subscription's cursor")
	_, err = w.q.Stream(w.ctx, w.appX, a.ID, pb.Cursor, true)
	wantCode(t, err, problem.CursorInvalid, "ack on resume with another subscription's cursor")
	// The failed opens gave their stream slots back.
	for range 12 {
		s, err := w.q.Stream(w.ctx, w.appX, a.ID, "", false)
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
	}
}

// A replaced stream stops at once, even with events still in its buffer.
func TestReplacedStreamDropsItsBuffer(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.appX, core.SubscriptionRequest{})
	src := newSource()
	w.enqueue(sub.ID, w.event(src, "1", "v1", "a", core.TaintNone), w.event(src, "2", "v1", "b", core.TaintNone),
		w.event(src, "3", "v1", "c", core.TaintNone))
	s1, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	next(t, s1, 1) // the batch of three is buffered
	s2, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s1.Next(w.ctx); !errors.Is(err, core.ErrStreamReplaced) {
		t.Fatalf("the replaced stream served its buffer: %v", err)
	}
	if ds := next(t, s2, 3); len(ds) != 3 {
		t.Fatal("the new stream misses events")
	}
}

// A stream asks again whether its reader still has access: with no signal at all (nothing listens here) at the latest
// after Recheck, for events it read before too, and before it reads any queued later.
func TestStreamAsksForItsAccessAgain(t *testing.T) {
	noScope := func(p core.Principal) (core.Principal, error) { p.Scopes = []string{core.ScopeOpsRead}; return p, nil }
	refused := func(core.Principal) (core.Principal, error) {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	for name, c := range map[string]struct {
		recheck time.Duration
		access  func(core.Principal) (core.Principal, error)
		queued  int // events the stream has read but not handed out when access ends
		late    bool
		expires bool // access ends with the token, which nothing signals
		waits   bool // the interval passes before the stream is asked again

		signal func(core.Principal) core.PrincipalID // whose end is signalled; nil: nobody's
		want   problem.Code
	}{
		"quiet":    {recheck: 100 * time.Millisecond, access: refused, want: problem.Unauthenticated},
		"buffered": {recheck: 500 * time.Millisecond, access: refused, queued: 2, waits: true, want: problem.Unauthenticated},
		// Within the interval the signal alone takes back what the stream has read.
		"buffered, token signalled": {recheck: 10 * time.Minute, access: refused, queued: 2, want: problem.Unauthenticated,
			signal: func(p core.Principal) core.PrincipalID { return core.PrincipalID(p.Family) }},
		"buffered, user signalled": {recheck: 10 * time.Minute, access: refused, queued: 2, want: problem.Unauthenticated,
			signal: core.Principal.Root},
		"buffered, token expired": {recheck: 10 * time.Minute, access: refused, queued: 2, expires: true, want: problem.Unauthenticated},
		"queued later":            {recheck: 10 * time.Minute, access: refused, late: true, want: problem.Unauthenticated},
		"scope lost":              {recheck: 100 * time.Millisecond, access: noScope, want: problem.InsufficientScope},
	} {
		t.Run(name, func(t *testing.T) {
			var ended atomic.Bool
			w := newWorld(t, func(cfg *events.QueueConfig) {
				cfg.Recheck = c.recheck
				cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
					if ended.Load() {
						return c.access(p)
					}
					return p, nil
				}
			})
			sub, src := w.create(w.appX, core.SubscriptionRequest{}), newSource()
			for i := range c.queued + 1 {
				w.enqueue(sub.ID, w.event(src, strconv.Itoa(i), "v1", "a", core.TaintNone))
			}
			p := w.appX
			if c.expires {
				p.TokenExpiresAt = w.clock.Now().Add(time.Minute)
			}
			s, err := w.q.Stream(w.ctx, p, sub.ID, "", false)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			next(t, s, 1)
			ended.Store(true)
			if c.expires {
				w.clock.Advance(time.Minute)
			}
			if c.signal != nil {
				w.q.AccessEnded(w.wsp, c.signal(w.appX))
			}
			if c.waits {
				time.Sleep(c.recheck)
			}
			if c.late {
				w.enqueue(sub.ID, w.event(src, "late", "v1", "b", core.TaintNone))
			}
			ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
			defer cancel()
			if d, err := s.Next(ctx); kelso.CodeOf(err) != c.want {
				t.Fatalf("after access ended: %s %v, want %s", d.Event, err, c.want)
			}
		})
	}
}

// endingPolicy is a DeliveryPolicy that allows everything and calls end first: the stream has passed its check by then,
// and is reading the queue.
type endingPolicy struct{ end func() }

func (p endingPolicy) Deliverable(context.Context, core.Principal, core.SubscriptionID, core.SourceID) (events.Verdict, error) {
	p.end()
	return events.Allow, nil
}

// Access that ends while a stream reads the queue lets none of what it read out.
func TestStreamAsksAfterItRead(t *testing.T) {
	var ended atomic.Bool
	w := newWorld(t, func(cfg *events.QueueConfig) {
		cfg.Recheck = 10 * time.Minute
		cfg.Delivery = endingPolicy{end: func() { ended.Store(true) }}
		cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
			if ended.Load() {
				return core.Principal{}, kelso.New(problem.Unauthenticated, "")
			}
			return p, nil
		}
	})
	sub := w.create(w.appX, core.SubscriptionRequest{})
	s, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	w.enqueue(sub.ID, w.event(newSource(), "1", "v1", "a", core.TaintNone))
	ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	if d, err := s.Next(ctx); kelso.CodeOf(err) != problem.Unauthenticated {
		t.Fatalf("after access ended: %s %v", d.Event, err)
	}
}

// Without the check no stream opens.
func TestStreamNeedsTheAccessCheck(t *testing.T) {
	w := newWorld(t, func(c *events.QueueConfig) { c.Access = nil })
	sub := w.create(w.appX, core.SubscriptionRequest{})
	if _, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false); kelso.CodeOf(err) != problem.Internal {
		t.Fatalf("stream: %v", err)
	}
}

// What a stream has read but not handed out follows the reader's access: after each check it is read again from the last
// event handed out. That skips and acks nothing, and it is no new delivery, or a slow reader's events would end as dead
// letters.
func TestStreamReadsItsBufferAgain(t *testing.T) {
	var narrow atomic.Bool
	const recheck = 500 * time.Millisecond // long enough to prepare within it on a busy host
	w := newWorld(t, func(cfg *events.QueueConfig) {
		cfg.Recheck = recheck
		cfg.Limits.MaxDeliveries = 2
		cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
			if narrow.Load() {
				p.Scopes = []string{core.ScopeEventsRead}
			}
			return p, nil
		}
	})
	t.Run("source policy", func(t *testing.T) {
		sub, a, b := w.create(w.appX, core.SubscriptionRequest{}), newSource(), newSource()
		var evs []core.QueuedEvent
		for i, src := range []core.SourceID{a, b, a, b, a, a} {
			evs = append(evs, w.event(src, strconv.Itoa(i), "v1", "a", core.TaintNone))
		}
		w.enqueue(sub.ID, evs...)
		s, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		got := deliveryIDs(t, next(t, s, 2))
		w.policy.set(b, true)
		time.Sleep(recheck)
		got = append(got, deliveryIDs(t, next(t, s, 3))...)
		if want := fmtIDs(evs[0], evs[1], evs[2], evs[4], evs[5]); !slices.Equal(got, want) {
			t.Fatalf("handed out %v, want %v", got, want)
		}
		if st, err := w.q.Get(w.ctx, w.appX, sub.ID); err != nil || st.Unacked != 5 || st.DeadLetters != 0 {
			t.Fatalf("after the stream read everything: %+v %v", st, err)
		}
		// Delivered once so far: a second reader still gets all it may see.
		if page := w.read(w.appX, sub.ID, "", 10); len(page.Events) != 4 {
			t.Fatalf("a second reader gets %d events", len(page.Events))
		}
	})
	t.Run("last delivery", func(t *testing.T) {
		sub, src := w.create(w.appX, core.SubscriptionRequest{}), newSource()
		evs := []core.QueuedEvent{w.event(src, "1", "v1", "a", core.TaintNone), w.event(src, "2", "v1", "a", core.TaintNone),
			w.event(src, "3", "v1", "a", core.TaintNone)}
		w.enqueue(sub.ID, evs...)
		w.read(w.appX, sub.ID, "", 10)
		s, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false) // its delivery is the second, the last before the dead letters
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		var got []string
		for range evs {
			got = append(got, deliveryIDs(t, next(t, s, 1))...)
			time.Sleep(recheck) // each is read anew
		}
		if !slices.Equal(got, fmtIDs(evs...)) {
			t.Fatalf("handed out %v, want %v", got, fmtIDs(evs...))
		}
	})
	t.Run("admin scope", func(t *testing.T) {
		const typ = "connection.state.changed"
		sub := w.create(w.admin, core.SubscriptionRequest{SystemTypes: []string{typ}})
		for _, id := range []string{"con_a", "con_b"} {
			if err := w.q.System(w.ctx, w.wsp, core.Audience{Admins: true, Scope: core.ScopeAdminConnections}, typ, id, nil); err != nil {
				t.Fatal(err)
			}
		}
		s, err := w.q.Stream(w.ctx, w.admin, sub.ID, "", false)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		next(t, s, 1) // the second is buffered
		narrow.Store(true)
		time.Sleep(recheck)
		ctx, cancel := context.WithTimeout(w.ctx, 300*time.Millisecond)
		defer cancel()
		if d, err := s.Next(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("without the scope: %s %v", d.Event, err)
		}
	})
}

// slowPolicy is a DeliveryPolicy that denies a source once deny holds it. Its first answer about the source slow takes
// until released.
type slowPolicy struct {
	denyPolicy
	slow           core.SourceID
	once           sync.Once
	asked, release chan struct{}
}

func (p *slowPolicy) Deliverable(ctx context.Context, pr core.Principal, sub core.SubscriptionID, src core.SourceID) (events.Verdict, error) {
	if src == p.slow {
		p.once.Do(func() {
			close(p.asked)
			<-p.release
		})
	}
	return p.denyPolicy.Deliverable(ctx, pr, sub, src)
}

// The policy allowed one source and took long over the next. By then it denies the first: its events don't go out, though
// the reader's own access was checked again just before.
func TestEventsPreparedTooLongAgoArePreparedAgain(t *testing.T) {
	const recheck = 300 * time.Millisecond
	for _, c := range []struct {
		name string
		read func(w *world, sub core.SubscriptionID) ([]string, error)
		want int // events answered
	}{
		{"stream", func(w *world, sub core.SubscriptionID) ([]string, error) {
			s, err := w.q.Stream(w.ctx, w.appX, sub, "", false)
			if err != nil {
				return nil, err
			}
			defer func() { _ = s.Close() }()
			ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
			defer cancel()
			d, err := s.Next(ctx)
			return []string{string(d.Event)}, err
		}, 1},
		{"long-poll", func(w *world, sub core.SubscriptionID) ([]string, error) {
			p, err := w.q.Read(w.ctx, w.appX, sub, "", 10, 20*time.Second)
			return rawStrings(p.Events), err
		}, 1},
		{"long-poll whose wait is over", func(w *world, sub core.SubscriptionID) ([]string, error) {
			p, err := w.q.Read(w.ctx, w.appX, sub, "", 10, time.Millisecond)
			if err != nil || len(p.Events) > 0 || !p.More {
				return nil, fmt.Errorf("%d events, more %v, %w", len(p.Events), p.More, err)
			}
			p, err = w.q.Read(w.ctx, w.appX, sub, "", 10, 20*time.Second) // as a client does that is told of more
			return rawStrings(p.Events), err
		}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			first, slow := newSource(), newSource()
			pol := &slowPolicy{slow: slow, asked: make(chan struct{}), release: make(chan struct{})}
			w := newWorld(t, func(cfg *events.QueueConfig) {
				cfg.Recheck, cfg.Delivery = recheck, pol
				cfg.Limits.MaxDeliveries = 1 // preparing again counts no second delivery
			})
			sub := w.create(w.appX, core.SubscriptionRequest{})
			// The queue asks about its sources in the order of their first events.
			gone, stays := w.event(first, "1", "v1", "a", core.TaintNone), w.event(slow, "2", "v1", "a", core.TaintNone)
			w.enqueue(sub.ID, gone, stays)
			type answer struct {
				events []string
				err    error
			}
			got := make(chan answer, 1)
			go func() {
				evs, err := c.read(w, sub.ID)
				got <- answer{evs, err}
			}()
			<-pol.asked
			pol.set(first, true)
			time.Sleep(recheck)
			close(pol.release)
			a := <-got
			if a.err != nil || len(a.events) != c.want {
				t.Fatalf("answered %v, %v, want %d events", a.events, a.err, c.want)
			}
			for _, ev := range a.events {
				if id := fmtIDs(stays)[0]; !strings.Contains(ev, id) {
					t.Fatalf("handed out %s, want only %s", ev, id)
				}
			}
		})
	}
}

// What kelso prepared and then didn't hand out, because it had taken too long, is no delivery: a client that follows
// "more" gets its events in the end, however often that happened. Else they would end as dead letters unseen.
func TestAPreparationNobodyGotIsNoDelivery(t *testing.T) {
	const recheck = 100 * time.Millisecond
	for _, c := range []struct {
		name         string
		slowSource   bool // the policy takes long; else the last check of the access does, once the events are read
		deliveries   int  // 0: the usual limit
		preparations int
	}{
		{"slow policy, usual limit", true, 0, events.MaxDeliveries + 2},
		{"slow policy, limit of one", true, 1, 3},
		{"slow last check, usual limit", false, 0, events.MaxDeliveries + 2},
		{"slow last check, limit of one", false, 1, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var slow atomic.Bool
			w := newWorld(t, func(cfg *events.QueueConfig) {
				cfg.Recheck, cfg.Limits.MaxDeliveries = recheck, c.deliveries
				cfg.Delivery = endingPolicy{end: func() {
					if c.slowSource && slow.Load() {
						time.Sleep(recheck)
					}
				}}
				cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
					if !c.slowSource && slow.Load() {
						time.Sleep(recheck)
					}
					return p, nil
				}
			})
			sub := w.create(w.appX, core.SubscriptionRequest{})
			ev := w.event(newSource(), "1", "v1", "a", core.TaintNone)
			w.enqueue(sub.ID, ev)
			slow.Store(true)
			for i := range c.preparations {
				page, err := w.q.Read(w.ctx, w.appX, sub.ID, "", 10, time.Millisecond)
				if err != nil || len(page.Events) != 0 || !page.More || page.Cursor != "" {
					t.Fatalf("request %d: %d events, more %v, cursor %q, %v", i, len(page.Events), page.More, page.Cursor, err)
				}
			}
			w.tx(func(q *store.Queries) error {
				rows, err := q.SubGetForUpdate(w.ctx, string(w.wsp), string(sub.ID))
				if err == nil && rows[0].DeliveredThrough != 0 {
					t.Errorf("the queue counts %d as delivered", rows[0].DeliveredThrough)
				}
				return err
			})
			slow.Store(false)
			page, err := w.q.Read(w.ctx, w.appX, sub.ID, "", 10, 20*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if got := pageIDs(t, page); !slices.Equal(got, fmtIDs(ev)) {
				t.Fatalf("then %v, want %v", got, fmtIDs(ev))
			}
			if st, err := w.q.Get(w.ctx, w.appX, sub.ID); err != nil || st.DeadLetters != 0 {
				t.Fatalf("dead letters: %+v %v", st, err)
			}
		})
	}
}

// The same for streams: each one is refused at the last check, with an event read, before a client gets it.
func TestAStreamThatEndsBeforeItsEventIsNoDelivery(t *testing.T) {
	var ended atomic.Bool
	var end atomic.Bool
	w := newWorld(t, func(cfg *events.QueueConfig) {
		cfg.Limits.MaxDeliveries = 1
		cfg.Delivery = endingPolicy{end: func() { ended.Store(end.Load()) }}
		cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
			if ended.Load() {
				return core.Principal{}, kelso.New(problem.Unauthenticated, "")
			}
			return p, nil
		}
	})
	sub := w.create(w.appX, core.SubscriptionRequest{})
	ev := w.event(newSource(), "1", "v1", "a", core.TaintNone)
	w.enqueue(sub.ID, ev)
	for i := range 3 {
		last := i == 2
		end.Store(!last)
		ended.Store(false)
		s, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
		if err != nil {
			t.Fatal(err)
		}
		if last {
			if got := deliveryIDs(t, next(t, s, 1)); !slices.Equal(got, fmtIDs(ev)) {
				t.Fatalf("the last stream got %v", got)
			}
		} else if d, err := s.Next(w.ctx); kelso.CodeOf(err) != problem.Unauthenticated {
			t.Fatalf("stream %d: %s %v", i, d.Event, err)
		}
		_ = s.Close()
	}
}

// What a stream read ahead and didn't hand out before it ended was not delivered: however often that happens, the events
// behind the first one don't end as dead letters unseen.
func TestAStreamsBufferIsNoDelivery(t *testing.T) {
	const recheck = 50 * time.Millisecond
	t.Run("refused with events in the buffer", func(t *testing.T) {
		var ended atomic.Bool
		w := newWorld(t, func(cfg *events.QueueConfig) {
			cfg.Recheck, cfg.AccessTimeout = recheck, 5*time.Second
			cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
				if ended.Load() {
					return core.Principal{}, kelso.New(problem.Unauthenticated, "")
				}
				return p, nil
			}
		})
		sub := w.create(w.appX, core.SubscriptionRequest{})
		first, second := w.event(newSource(), "1", "v1", "a", core.TaintNone), w.event(newSource(), "2", "v1", "a", core.TaintNone)
		w.enqueue(sub.ID, first, second)
		for i := range events.MaxDeliveries + 1 {
			ended.Store(false)
			s, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
			if err != nil {
				t.Fatal(err)
			}
			want := first
			if i == events.MaxDeliveries { // the first one had all its deliveries
				want = second
			}
			if got := deliveryIDs(t, next(t, s, 1)); !slices.Equal(got, fmtIDs(want)) {
				t.Fatalf("stream %d got %v, want %v", i, got, fmtIDs(want))
			}
			ended.Store(true)
			time.Sleep(recheck)
			if d, err := s.Next(w.ctx); kelso.CodeOf(err) != problem.Unauthenticated {
				t.Fatalf("stream %d after its access ended: %s %v", i, d.Event, err)
			}
			_ = s.Close()
		}
	})
	t.Run("one event from each stream", func(t *testing.T) {
		w := newWorld(t, nil)
		sub := w.create(w.appX, core.SubscriptionRequest{})
		var evs []core.QueuedEvent
		for i := range events.MaxDeliveries + 10 {
			evs = append(evs, w.event(newSource(), strconv.Itoa(i), "v1", "a", core.TaintNone))
		}
		w.enqueue(sub.ID, evs...)
		var got []string
		for range evs {
			s, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
			if err != nil {
				t.Fatal(err)
			}
			d := next(t, s, 1)
			got = append(got, deliveryIDs(t, d)...)
			if err := s.Ack(w.ctx, d[0].Cursor); err != nil {
				t.Fatal(err)
			}
			_ = s.Close()
		}
		if !slices.Equal(got, fmtIDs(evs...)) {
			t.Fatalf("got %d of %d events", len(got), len(evs))
		}
	})
}

// The time for which a prepared event is good can end while its delivery is being committed. The count then stands though nothing
// went out; the event has to come all the same, counted once, even if that was its last delivery.
func TestACountThatCommitsTooLateIsTakenBack(t *testing.T) {
	const recheck = 300 * time.Millisecond
	for name, read := range map[string]func(w *world, sub core.SubscriptionID) ([]string, error){
		"stream": func(w *world, sub core.SubscriptionID) ([]string, error) {
			s, err := w.q.Stream(w.ctx, w.appX, sub, "", false)
			if err != nil {
				return nil, err
			}
			defer func() { _ = s.Close() }()
			ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
			defer cancel()
			d, err := s.Next(ctx)
			return rawStrings([]json.RawMessage{d.Event}), err
		},
		"long-poll": func(w *world, sub core.SubscriptionID) ([]string, error) {
			p, err := w.q.Read(w.ctx, w.appX, sub, "", 10, 10*time.Second)
			return rawStrings(p.Events), err
		},
	} {
		for _, most := range []int{1, events.MaxDeliveries} {
			t.Run(fmt.Sprintf("%s, limit of %d", name, most), func(t *testing.T) {
				t.Parallel()
				w := newWorld(t, func(cfg *events.QueueConfig) {
					cfg.Recheck, cfg.AccessTimeout, cfg.Limits.MaxDeliveries = recheck, 20*time.Second, most
				})
				sub := w.create(w.appX, core.SubscriptionRequest{})
				ev := w.event(newSource(), "1", "v1", "a", core.TaintNone)
				w.enqueue(sub.ID, ev)
				storetest.SlowHandOut(t, w.db, 2*recheck)
				got, err := read(w, sub.ID)
				if id := fmtIDs(ev)[0]; err != nil || len(got) != 1 || !strings.Contains(got[0], id) {
					t.Errorf("got %v, %v, want %s", got, err, id)
				}
				if n := w.sdb.Deliveries(w.wsp, string(ev.ID)); n != 1 {
					t.Errorf("%d deliveries are counted, want 1", n)
				}
			})
		}
	}
}

// The same for a token that expires meanwhile: its reader gets nothing, and uses up nothing.
func TestATokenThatExpiresDuringTheCommitGetsNothing(t *testing.T) {
	w := newWorld(t, func(cfg *events.QueueConfig) {
		cfg.Clock, cfg.Recheck, cfg.AccessTimeout = core.SystemClock{}, 10*time.Minute, time.Minute
	})
	sub := w.create(w.appX, core.SubscriptionRequest{})
	ev := w.event(newSource(), "1", "v1", "a", core.TaintNone)
	w.enqueue(sub.ID, ev)
	storetest.SlowHandOut(t, w.db, 3*time.Second)
	p := w.appX
	p.TokenExpiresAt = time.Now().Add(2 * time.Second)
	s, err := w.q.Stream(w.ctx, p, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if d, err := s.Next(w.ctx); kelso.CodeOf(err) != problem.Unauthenticated {
		t.Errorf("%s, %v", d.Event, err)
	}
	if n := w.sdb.Deliveries(w.wsp, string(ev.ID)); n != 0 {
		t.Errorf("%d deliveries are counted, want none", n)
	}
}

// Another reader may hold the event back and release it, which moves it to the end of the queue, before the count is taken back.
func TestACountIsTakenBackAfterAMove(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.appX, core.SubscriptionRequest{})
	src := newSource()
	moved, stays := w.event(src, "1", "v1", "a", core.TaintNone), w.event(newSource(), "2", "v1", "a", core.TaintNone)
	w.enqueue(sub.ID, moved, stays)
	wsp, id := string(w.wsp), string(sub.ID)
	w.tx(func(q *store.Queries) error {
		out, err := q.EventHandOut(w.ctx, store.EventHandOutParams{WorkspaceID: wsp, SubscriptionID: id, Positions: []int64{1, 2}, Max: events.MaxDeliveries})
		if err != nil || len(out) != 2 {
			return fmt.Errorf("%d counted, %w", len(out), err)
		}
		if err := q.EventHold(w.ctx, wsp, id, []int64{1}); err != nil {
			return err
		}
		first, err := q.SubReserve(w.ctx, 1, wsp, id)
		if err != nil {
			return err
		}
		if err := q.EventRelease(w.ctx, first, wsp, id, []string{string(src)}); err != nil {
			return err
		}
		return q.EventTakeBack(w.ctx, wsp, []string{string(moved.ID)}, id)
	})
	if n := w.sdb.Deliveries(w.wsp, string(moved.ID)); n != 0 {
		t.Errorf("%d deliveries of the event that moved are counted, want none", n)
	}
	if n := w.sdb.Deliveries(w.wsp, string(stays.ID)); n != 1 {
		t.Errorf("%d deliveries of the other are counted, want 1", n)
	}
}

// One reader has only prepared an event when another asks for it: the other gets it, and nothing is lost. With one delivery
// allowed the first reader then has nothing to answer, whether it still could or not.
func TestTwoReadersPrepareTheLastDelivery(t *testing.T) {
	const recheck = 2 * time.Second
	for name, late := range map[string]bool{"the first is in time": false, "the first took too long": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var hold atomic.Bool
			held, release := make(chan struct{}), make(chan struct{})
			w := newWorld(t, func(cfg *events.QueueConfig) {
				cfg.Recheck, cfg.AccessTimeout, cfg.Limits.MaxDeliveries = recheck, 20*time.Second, 1
				cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
					if hold.CompareAndSwap(true, false) {
						close(held)
						<-release
					}
					return p, nil
				}
			})
			sub := w.create(w.appX, core.SubscriptionRequest{})
			ev := w.event(newSource(), "1", "v1", "a", core.TaintNone)
			w.enqueue(sub.ID, ev)
			hold.Store(true)
			type answer struct {
				page core.EventPage
				err  error
			}
			first := make(chan answer, 1)
			go func() {
				p, err := w.q.Read(w.ctx, w.appX, sub.ID, "", 10, time.Millisecond)
				first <- answer{p, err}
			}()
			<-held
			if got := pageIDs(t, w.read(w.appX, sub.ID, "", 10)); !slices.Equal(got, fmtIDs(ev)) {
				t.Fatalf("the second reader got %v", got)
			}
			if late {
				time.Sleep(recheck)
			}
			close(release)
			if a := <-first; a.err != nil || len(a.page.Events) != 0 {
				t.Fatalf("the first reader got %d events, %v", len(a.page.Events), a.err)
			}
		})
	}
}

// failingRaise is a TaintTracker that can't raise a session while fail is set.
type failingRaise struct {
	core.TaintTracker
	fail *atomic.Bool
}

func (f failingRaise) RaiseTo(ctx context.Context, wsp core.WorkspaceID, s core.SessionID, t core.Taint) error {
	if f.fail.Load() {
		return errors.New("no answer")
	}
	return f.TaintTracker.RaiseTo(ctx, wsp, s, t)
}

// If a delivery can't be counted, the event doesn't go out; if the reader's session can't be marked with what it read, the
// event doesn't go out and isn't counted. Either way it comes once that works again.
func TestAFailedHandOutDeliversNothing(t *testing.T) {
	for name, fail := range map[string]func(w *world, raise *atomic.Bool) (restore func()){
		"count":   func(w *world, _ *atomic.Bool) func() { return storetest.RefuseHandOut(w.t, w.db) },
		"session": func(_ *world, raise *atomic.Bool) func() { raise.Store(true); return func() { raise.Store(false) } },
	} {
		t.Run(name, func(t *testing.T) {
			var noRaise atomic.Bool
			w := newWorld(t, func(cfg *events.QueueConfig) {
				cfg.Limits.MaxDeliveries = 1
				cfg.Taints = failingRaise{TaintTracker: cfg.Taints, fail: &noRaise}
			})
			sub := w.create(w.appX, core.SubscriptionRequest{})
			ev := w.event(newSource(), "1", "v1", "a", core.TaintHigh)
			w.enqueue(sub.ID, ev)
			restore := fail(w, &noRaise)
			for range 3 {
				if p, err := w.q.Read(w.ctx, w.appX, sub.ID, "", 10, 0); err == nil {
					t.Fatalf("answered %d events", len(p.Events))
				}
				s, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
				if err != nil {
					t.Fatal(err)
				}
				if d, err := s.Next(w.ctx); err == nil {
					t.Fatalf("streamed %s", d.Event)
				}
				_ = s.Close()
			}
			restore()
			if got := pageIDs(t, w.read(w.appX, sub.ID, "", 10)); !slices.Equal(got, fmtIDs(ev)) {
				t.Fatalf("then %v", got)
			}
		})
	}
}

// A session mark is part of hand-out, including a tracker that returns after its context ended.
type delayedDeliveryMark struct {
	core.TaintTracker
	calls          *int
	ignoreDeadline bool
}

func (m delayedDeliveryMark) RaiseTo(ctx context.Context, w core.WorkspaceID, s core.SessionID, t core.Taint) error {
	*m.calls++
	if *m.calls == 1 {
		if m.ignoreDeadline {
			time.Sleep(300 * time.Millisecond)
		} else {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(300 * time.Millisecond):
			}
		}
	}
	return m.TaintTracker.RaiseTo(ctx, w, s, t)
}

func TestAMarkThatTookTooLongIsTriedAgain(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(testReadName(false, stream), func(t *testing.T) {
			calls, prepared := 0, 0
			w := newWorld(t, func(cfg *events.QueueConfig) {
				cfg.Clock = core.SystemClock{}
				cfg.Recheck, cfg.AccessTimeout = 100*time.Millisecond, time.Second
				cfg.Limits.MaxDeliveries = 1
				cfg.Taints = delayedDeliveryMark{TaintTracker: cfg.Taints, calls: &calls, ignoreDeadline: true}
				cfg.Delivery = endingPolicy{end: func() { prepared++ }}
			})
			sub := w.create(w.appX, core.SubscriptionRequest{})
			ev := w.event(newSource(), "high", "v1", "untrusted", core.TaintHigh)
			w.enqueue(sub.ID, ev)
			if stream {
				reader, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
				if err != nil {
					t.Fatal(err)
				}
				defer reader.Close()
				ctx, cancel := context.WithTimeout(w.ctx, 2*time.Second)
				defer cancel()
				d, err := reader.Next(ctx)
				if err != nil || !strings.Contains(string(d.Event), string(ev.ID)) {
					t.Fatalf("delivery: %s, %v", d.Event, err)
				}
			} else {
				page, err := w.q.Read(w.ctx, w.appX, sub.ID, "", 1, time.Second)
				if err != nil || len(page.Events) != 1 {
					t.Fatalf("delivery: %v, %v", page.Events, err)
				}
			}
			if prepared < 2 || calls < 2 {
				t.Fatalf("stale preparation handed out: preparations=%d marks=%d", prepared, calls)
			}
			if n := w.sdb.Deliveries(w.wsp, string(ev.ID)); n != 1 {
				t.Fatalf("deliveries=%d, want 1", n)
			}
		})
	}
}

func TestATokenThatExpiresDuringTheMarkGetsNothing(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(testReadName(false, stream), func(t *testing.T) {
			calls := 0
			w := newWorld(t, func(cfg *events.QueueConfig) {
				cfg.Clock = core.SystemClock{}
				cfg.Recheck, cfg.AccessTimeout = time.Minute, time.Second
				cfg.Limits.MaxDeliveries = 1
				cfg.Taints = delayedDeliveryMark{TaintTracker: cfg.Taints, calls: &calls}
			})
			sub := w.create(w.appX, core.SubscriptionRequest{})
			ev := w.event(newSource(), "high", "v1", "untrusted", core.TaintHigh)
			w.enqueue(sub.ID, ev)
			p := w.appX
			p.TokenExpiresAt = time.Now().Add(150 * time.Millisecond)
			if stream {
				reader, err := w.q.Stream(w.ctx, p, sub.ID, "", false)
				if err != nil {
					t.Fatal(err)
				}
				defer reader.Close()
				d, err := reader.Next(w.ctx)
				if len(d.Event) != 0 || kelso.CodeOf(err) != problem.Unauthenticated {
					t.Fatalf("expired delivery: %s, %v", d.Event, err)
				}
			} else {
				page, err := w.q.Read(w.ctx, p, sub.ID, "", 1, time.Second)
				if len(page.Events) != 0 || kelso.CodeOf(err) != problem.Unauthenticated {
					t.Fatalf("expired delivery: %v, %v", page.Events, err)
				}
			}
			if calls != 1 {
				t.Fatalf("marks=%d, want 1 delayed mark", calls)
			}
			if n := w.sdb.Deliveries(w.wsp, string(ev.ID)); n != 0 {
				t.Fatalf("deliveries=%d, want none", n)
			}
			if got := w.read(w.appX, sub.ID, "", 1); len(got.Events) != 1 {
				t.Fatal("undelivered event was used up")
			}
		})
	}
}

// If the count has to wait until what was prepared is too old, a waiting request and a stream prepare it again, and the event comes
// once: neither ends with an error that a client would have to repeat the request for.
func TestACountThatTookTooLongIsTriedAgain(t *testing.T) {
	const recheck = time.Second
	for name, next := range map[string]func(w *world, sub core.SubscriptionID) (string, error){
		"long poll": func(w *world, sub core.SubscriptionID) (string, error) {
			page, err := w.q.Read(w.ctx, w.appX, sub, "", 10, 30*time.Second)
			return strings.Join(rawStrings(page.Events), ""), err
		},
		"long poll whose wait is over": func(w *world, sub core.SubscriptionID) (string, error) {
			page, err := w.q.Read(w.ctx, w.appX, sub, "", 10, time.Millisecond)
			return strings.Join(rawStrings(page.Events), ""), err
		},
		"stream": func(w *world, sub core.SubscriptionID) (string, error) {
			s, err := w.q.Stream(w.ctx, w.appX, sub, "", false)
			if err != nil {
				return "", err
			}
			defer func() { _ = s.Close() }()
			ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
			defer cancel()
			d, err := s.Next(ctx)
			return string(d.Event), err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var w *world
			prepared, stalled := false, false
			w = newWorld(t, func(cfg *events.QueueConfig) {
				cfg.Recheck, cfg.AccessTimeout, cfg.Limits.MaxDeliveries = recheck, time.Minute, 1
				cfg.Delivery = endingPolicy{end: func() { prepared = true }}
				cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
					if prepared && !stalled { // the last check before the count
						stalled = true
						time.AfterFunc(recheck+recheck/4, storetest.StallTable(t, w.db, "event_queue"))
					}
					return p, nil
				}
			})
			sub := w.create(w.appX, core.SubscriptionRequest{})
			ev := w.event(newSource(), "1", "v1", "a", core.TaintHigh)
			w.enqueue(sub.ID, ev)
			got, err := next(w, sub.ID)
			if err != nil || !strings.Contains(got, fmtIDs(ev)[0]) {
				t.Fatalf("%q, %v", got, err)
			}
			if !stalled {
				t.Fatal("the count didn't have to wait")
			}
		})
	}
}

// The last check of the access comes before the count, which may wait for its rows. A token that expires meanwhile gets
// nothing and uses up nothing, also if the rows are free again soon after.
func TestATokenThatExpiresBeforeTheCountGetsNothing(t *testing.T) {
	const life = 2 * time.Second
	for name, next := range map[string]func(w *world, p core.Principal, sub core.SubscriptionID) (int, error){
		"long poll": func(w *world, p core.Principal, sub core.SubscriptionID) (int, error) {
			page, err := w.q.Read(w.ctx, p, sub, "", 10, 30*time.Second)
			return len(page.Events), err
		},
		"stream": func(w *world, p core.Principal, sub core.SubscriptionID) (int, error) {
			s, err := w.q.Stream(w.ctx, p, sub, "", false)
			if err != nil {
				return 0, err
			}
			defer func() { _ = s.Close() }()
			if _, err := s.Next(w.ctx); err != nil {
				return 0, err
			}
			return 1, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			var w *world
			var expires time.Time
			prepared, freed := false, make(chan struct{})
			w = newWorld(t, func(cfg *events.QueueConfig) {
				cfg.Clock, cfg.Recheck, cfg.AccessTimeout, cfg.Limits.MaxDeliveries = core.SystemClock{}, 10*time.Minute, time.Minute, 1
				cfg.Delivery = endingPolicy{end: func() { prepared = true }}
				cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
					if prepared && p.TokenExpiresAt.Equal(expires) { // the last check before the count
						resume := storetest.StallTable(t, w.db, "event_queue")
						time.AfterFunc(time.Until(expires)+500*time.Millisecond, func() { resume(); close(freed) })
						expires = time.Time{}
					}
					return p, nil
				}
			})
			sub := w.create(w.appX, core.SubscriptionRequest{})
			ev := w.event(newSource(), "1", "v1", "a", core.TaintHigh)
			w.enqueue(sub.ID, ev)
			p := w.appX
			p.TokenExpiresAt = time.Now().Add(life)
			expires = p.TokenExpiresAt
			if n, err := next(w, p, sub.ID); n != 0 || kelso.CodeOf(err) != problem.Unauthenticated {
				t.Errorf("%d events, %v", n, err)
			}
			<-freed
			if got := pageIDs(t, w.read(w.appX, sub.ID, "", 10)); !slices.Equal(got, fmtIDs(ev)) {
				t.Fatalf("a later reader got %v", got)
			}
		})
	}
}

// lateSource is a DeliveryPolicy whose answer about one source always comes too late.
type lateSource struct {
	denyPolicy
	late core.SourceID
	by   time.Duration
}

func (p *lateSource) Deliverable(ctx context.Context, pr core.Principal, sub core.SubscriptionID, src core.SourceID) (events.Verdict, error) {
	if src == p.late {
		select {
		case <-time.After(p.by):
		case <-ctx.Done(): // as a lookup at a service ends with its caller
			return events.Hold, ctx.Err()
		}
	}
	return p.denyPolicy.Deliverable(ctx, pr, sub, src)
}

// A source whose lookup always takes too long holds up its own events and not those queued before them, also where the
// caller gives up before the lookup does, as the stream's heartbeat makes it. Nothing is skipped: an ack is cumulative.
func TestASlowSourceHoldsUpOnlyWhatComesAfterIt(t *testing.T) {
	const recheck = 200 * time.Millisecond
	setup := func(t *testing.T) (w *world, sub core.SubscriptionID, early []core.QueuedEvent) {
		denied, quick, other, late := newSource(), newSource(), newSource(), newSource()
		w = newWorld(t, func(cfg *events.QueueConfig) {
			pol := &lateSource{late: late, by: recheck * 3 / 2}
			pol.set(denied, true)
			cfg.Recheck, cfg.Delivery = recheck, pol
		})
		sub = w.create(w.appX, core.SubscriptionRequest{}).ID
		no := w.event(denied, "0", "v1", "a", core.TaintNone)
		early = []core.QueuedEvent{w.event(quick, "1", "v1", "a", core.TaintNone), w.event(other, "2", "v1", "a", core.TaintNone)}
		w.enqueue(sub, no, early[0], early[1], w.event(late, "3", "v1", "a", core.TaintNone), w.event(quick, "4", "v1", "a", core.TaintNone))
		return w, sub, early
	}
	for name, heartbeat := range map[string]time.Duration{"stream": 20 * time.Second, "stream, heartbeat first": recheck} {
		t.Run(name, func(t *testing.T) {
			w, sub, early := setup(t)
			s, err := w.q.Stream(w.ctx, w.appX, sub, "", false)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			var got []core.Delivery
			for end := time.Now().Add(20 * time.Second); len(got) < len(early) && time.Now().Before(end); {
				ctx, cancel := context.WithTimeout(w.ctx, heartbeat)
				d, err := s.Next(ctx)
				cancel()
				switch {
				case err == nil:
					got = append(got, d)
				case !errors.Is(err, context.DeadlineExceeded):
					t.Fatal(err)
				}
			}
			if ids := deliveryIDs(t, got); !slices.Equal(ids, fmtIDs(early...)) {
				t.Fatalf("handed out %v, want %v", ids, fmtIDs(early...))
			}
			ctx, cancel := context.WithTimeout(w.ctx, 3*recheck)
			defer cancel()
			if d, err := s.Next(ctx); err == nil {
				t.Fatalf("handed out past the slow source: %s", d.Event)
			}
		})
	}
	t.Run("long-poll", func(t *testing.T) {
		w, sub, early := setup(t)
		var got []string
		after := ""
		for range early {
			page, err := w.q.Read(w.ctx, w.appX, sub, after, 10, 10*time.Second)
			if err != nil || !page.More {
				t.Fatalf("more %v, %v", page.More, err)
			}
			got, after = append(got, pageIDs(t, page)...), page.Cursor
		}
		if !slices.Equal(got, fmtIDs(early...)) {
			t.Fatalf("answered %v, want %v", got, fmtIDs(early...))
		}
	})
}

// A stream whose policy refused all that one preparation could hold goes on at once: what comes after it must not wait for the
// next check of the access.
func TestAStreamGoesOnPastWhatIsRefused(t *testing.T) {
	refused, quick := newSource(), newSource()
	w := newWorld(t, func(cfg *events.QueueConfig) {
		pol := &denyPolicy{}
		pol.set(refused, true)
		cfg.Recheck, cfg.Delivery = time.Minute, pol
		cfg.Limits.MaxPageBytes = 1 // a preparation holds one event
	})
	sub := w.create(w.appX, core.SubscriptionRequest{}).ID
	want := w.event(quick, "3", "v1", "a", core.TaintNone)
	w.enqueue(sub, w.event(refused, "1", "v1", "a", core.TaintNone), w.event(refused, "2", "v1", "a", core.TaintNone), want)
	s, err := w.q.Stream(w.ctx, w.appX, sub, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx, cancel := context.WithTimeout(w.ctx, 20*time.Second)
	defer cancel()
	d, err := s.Next(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ids := deliveryIDs(t, []core.Delivery{d}); !slices.Equal(ids, fmtIDs(want)) {
		t.Fatalf("handed out %v, want %v", ids, fmtIDs(want))
	}
}

func rawStrings(evs []json.RawMessage) []string {
	out := make([]string, len(evs))
	for i, ev := range evs {
		out[i] = string(ev)
	}
	return out
}

// A check that gets no answer ends a stream and a waiting long-poll soon, with an error a client retries.
func TestWaitersEndWithoutAnAnswerAboutAccess(t *testing.T) {
	w := newWorld(t, func(cfg *events.QueueConfig) {
		cfg.Recheck, cfg.AccessTimeout = 50*time.Millisecond, 50*time.Millisecond
		cfg.Access = func(ctx context.Context, _ core.Principal) (core.Principal, error) {
			<-ctx.Done()
			return core.Principal{}, ctx.Err()
		}
	})
	sub := w.create(w.appX, core.SubscriptionRequest{})
	s, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	if _, err := s.Next(ctx); kelso.CodeOf(err) != problem.Transient {
		t.Fatalf("stream: %v", err)
	}
	if _, err := w.q.Read(ctx, w.appX, sub.ID, "", 10, 30*time.Second); kelso.CodeOf(err) != problem.Transient {
		t.Fatalf("long-poll: %v", err)
	}
}

// A stream and a long-poll end when the token they were opened with expires, not at the next check.
func TestWaitersEndWhenTheTokenExpires(t *testing.T) {
	w := newWorld(t, func(cfg *events.QueueConfig) {
		cfg.Clock, cfg.Recheck = core.SystemClock{}, 10*time.Minute
		cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
			if !time.Now().Before(p.TokenExpiresAt) {
				return core.Principal{}, kelso.New(problem.Unauthenticated, "expired")
			}
			return p, nil
		}
	})
	sub := w.create(w.appX, core.SubscriptionRequest{})
	ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	p := w.appX
	p.TokenExpiresAt = time.Now().Add(300 * time.Millisecond)
	s, err := w.q.Stream(w.ctx, p, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.Next(ctx); kelso.CodeOf(err) != problem.Unauthenticated {
		t.Fatalf("stream: %v", err)
	}
	p.TokenExpiresAt = time.Now().Add(300 * time.Millisecond)
	if _, err := w.q.Read(ctx, p, sub.ID, "", 10, 30*time.Second); kelso.CodeOf(err) != problem.Unauthenticated {
		t.Fatalf("long-poll: %v", err)
	}
}

// A stream counts as use of the reader's access when it opens and at each check, also while no event comes: a quiet
// subscription is no idle one. One that is refused doesn't count, and neither does a stream of somebody else's.
func TestAnOpenStreamIsUse(t *testing.T) {
	var ended atomic.Bool
	var used atomic.Int64
	w := newWorld(t, func(cfg *events.QueueConfig) {
		cfg.Recheck = 20 * time.Millisecond
		cfg.Used = func(context.Context, core.Principal) { used.Add(1) }
		cfg.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
			if ended.Load() {
				return core.Principal{}, kelso.New(problem.Unauthenticated, "")
			}
			return p, nil
		}
	})
	sub := w.create(w.appX, core.SubscriptionRequest{})
	if _, err := w.q.Stream(w.ctx, w.other, sub.ID, "", false); err == nil || used.Load() != 0 {
		t.Fatalf("a stream of another person's subscription: %v, %d uses", err, used.Load())
	}
	s, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	go func() {
		for used.Load() < 3 && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		ended.Store(true)
	}()
	_, err = s.Next(ctx)
	wantCode(t, err, problem.Unauthenticated, "a stream whose access ended")
	n := used.Load()
	if n < 3 {
		t.Fatalf("%d uses", n)
	}
	if _, err := s.Next(ctx); err == nil || used.Load() != n {
		t.Fatalf("a refused check: %v, %d more uses", err, used.Load()-n)
	}
}

// Acknowledging the same events again and saving a subscription as it was change nothing, so they are no use: a client may
// do both on a timer.
func TestOnlyAChangeOfASubscriptionIsUse(t *testing.T) {
	w := newWorld(t, nil)
	src := newSource()
	sub := w.create(w.appX, core.SubscriptionRequest{Name: "a"})
	w.enqueue(sub.ID, w.event(src, "1", "v1", "one", core.TaintNone))
	cursor := w.read(w.appX, sub.ID, "", 10).Cursor
	name, other := "a", "b"
	for _, c := range []struct {
		what string
		do   func(context.Context) error
		used bool
	}{
		{"an ack", func(ctx context.Context) error { return w.q.Ack(ctx, w.appX, sub.ID, cursor) }, true},
		{"the same ack", func(ctx context.Context) error { return w.q.Ack(ctx, w.appX, sub.ID, cursor) }, false},
		{"the same name", func(ctx context.Context) error {
			_, err := w.q.Update(ctx, w.appX, sub.ID, core.SubscriptionPatch{Name: &name})
			return err
		}, false},
		{"another name", func(ctx context.Context) error {
			_, err := w.q.Update(ctx, w.appX, sub.ID, core.SubscriptionPatch{Name: &other})
			return err
		}, true},
	} {
		ctx, used := accessuse.With(w.ctx)
		if err := c.do(ctx); err != nil || used() != c.used {
			t.Errorf("%s: %v, use %v", c.what, err, used())
		}
	}
}
