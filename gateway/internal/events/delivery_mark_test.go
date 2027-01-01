package events_test

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/events"
)

func TestStreamMarksOnlyHandedOutEvents(t *testing.T) {
	for _, managed := range []bool{false, true} {
		t.Run(testReadName(managed, true), func(t *testing.T) {
			w := newWorld(t, nil)
			p := w.agentX
			if managed {
				p.Ceiling = &core.AppCeiling{}
				p.ManagedAutomation = core.AutomationInteractive
			}
			sub := w.create(p, core.SubscriptionRequest{})
			clean := w.event(newSource(), "clean", "v1", "clean", core.TaintNone)
			high := w.event(newSource(), "high", "v1", "untrusted", core.TaintHigh)
			w.enqueue(sub.ID, clean, high)
			s, err := w.q.Stream(w.ctx, p, sub.ID, "", false)
			if err != nil {
				t.Fatal(err)
			}
			got := next(t, s, 1)
			_ = s.Close()
			if !slices.Equal(deliveryIDs(t, got), fmtIDs(clean)) {
				t.Fatal("wrong event delivered")
			}
			if got, _ := w.taints.Current(w.ctx, w.wsp, p.Session); got != core.TaintNone {
				t.Errorf("unread buffer raised writing session to %s", got)
			}
			if _, err := w.taints.TaintOf(w.ctx, w.wsp, core.OwnerOf(p), []core.Ref{core.Ref(high.ID)}); kelso.CodeOf(err) != problem.TaintSourceUnknown {
				t.Errorf("unread event has a read reference: %v", err)
			}
		})
	}
}

func TestRefusedDeliveryDoesNotMarkSession(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(testReadName(false, stream), func(t *testing.T) {
			var prepared atomic.Bool
			w := newWorld(t, func(c *events.QueueConfig) {
				c.Delivery = endingPolicy{end: func() { prepared.Store(true) }}
				c.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
					if prepared.Load() {
						return core.Principal{}, kelso.New(problem.Unauthenticated, "")
					}
					return p, nil
				}
			})
			p := w.agentX
			sub := w.create(p, core.SubscriptionRequest{})
			ev := w.event(newSource(), "high", "v1", "untrusted", core.TaintHigh)
			w.enqueue(sub.ID, ev)
			if stream {
				s, err := w.q.Stream(w.ctx, p, sub.ID, "", false)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				d, err := s.Next(w.ctx)
				if kelso.CodeOf(err) != problem.Unauthenticated || len(d.Event) != 0 {
					t.Fatalf("delivery: %v, %d bytes", err, len(d.Event))
				}
			} else {
				page, err := w.q.Read(w.ctx, p, sub.ID, "", 1, time.Millisecond)
				if kelso.CodeOf(err) != problem.Unauthenticated || len(page.Events) != 0 {
					t.Fatalf("delivery: %v, %d events", err, len(page.Events))
				}
			}
			if got, _ := w.taints.Current(w.ctx, w.wsp, p.Session); got != core.TaintNone {
				t.Errorf("refused event raised writing session to %s", got)
			}
			if _, err := w.taints.TaintOf(w.ctx, w.wsp, core.OwnerOf(p), []core.Ref{core.Ref(ev.ID)}); kelso.CodeOf(err) != problem.TaintSourceUnknown {
				t.Errorf("refused event has a read reference: %v", err)
			}
		})
	}
}

func TestDeliveryMarksSessionFromLastCheck(t *testing.T) {
	for _, from := range []core.AppAutomation{core.AutomationInteractive, core.AutomationAutomated} {
		for _, stream := range []bool{false, true} {
			t.Run(string(from)+"/"+testReadName(true, stream), func(t *testing.T) {
				to := core.AutomationInteractive
				if to == from {
					to = core.AutomationAutomated
				}
				var prepared atomic.Bool
				w := newWorld(t, func(c *events.QueueConfig) {
					c.Delivery = endingPolicy{end: func() { prepared.Store(true) }}
					c.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
						p.ManagedAutomation = from
						if prepared.Load() {
							p.ManagedAutomation = to
						}
						return p, nil
					}
				})
				p := w.appX
				p.Ceiling = &core.AppCeiling{}
				p.ManagedAutomation = from
				reader, err := w.taints.ReaderSession(w.ctx, w.wsp, p.Family)
				if err != nil {
					t.Fatal(err)
				}
				w.insertSession(reader, p.Root(), p.Family)
				sub := w.create(p, core.SubscriptionRequest{})
				ev := w.event(newSource(), "high", "v1", "untrusted", core.TaintHigh)
				w.enqueue(sub.ID, ev)
				if stream {
					s, err := w.q.Stream(w.ctx, p, sub.ID, "", false)
					if err != nil {
						t.Fatal(err)
					}
					defer s.Close()
					if got := next(t, s, 1); !slices.Equal(deliveryIDs(t, got), fmtIDs(ev)) {
						t.Fatal("wrong event delivered")
					}
				} else {
					page, err := w.q.Read(w.ctx, p, sub.ID, "", 1, time.Millisecond)
					if err != nil || len(page.Events) != 1 {
						t.Fatalf("delivery: %v, %d events", err, len(page.Events))
					}
				}
				ownWant, readerWant := core.TaintHigh, core.TaintNone
				if to == core.AutomationInteractive {
					ownWant, readerWant = readerWant, ownWant
				}
				if got, _ := w.taints.Current(w.ctx, w.wsp, p.Session); got != ownWant {
					t.Errorf("writing session: %s, want %s", got, ownWant)
				}
				if got, _ := w.taints.Current(w.ctx, w.wsp, reader); got != readerWant {
					t.Errorf("reader session: %s, want %s", got, readerWant)
				}
			})
		}
	}
}

func TestResumedDeliveryMarksOnlyItsEvent(t *testing.T) {
	w := newWorld(t, nil)
	p := w.agentX
	sub := w.create(p, core.SubscriptionRequest{})
	clean := w.event(newSource(), "clean", "v1", "clean", core.TaintNone)
	high := w.event(newSource(), "high", "v1", "untrusted", core.TaintHigh)
	w.enqueue(sub.ID, clean, high)
	s, err := w.q.Stream(w.ctx, p, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	first := next(t, s, 1)
	_ = s.Close()
	if got, _ := w.taints.Current(w.ctx, w.wsp, p.Session); got != core.TaintNone {
		t.Fatalf("clean event raised session to %s", got)
	}
	for range 2 {
		s, err := w.q.Stream(w.ctx, p, sub.ID, first[0].Cursor, false)
		if err != nil {
			t.Fatal(err)
		}
		got := next(t, s, 1)
		_ = s.Close()
		if !slices.Equal(deliveryIDs(t, got), fmtIDs(high)) {
			t.Fatal("wrong resumed event")
		}
		if got, _ := w.taints.Current(w.ctx, w.wsp, p.Session); got != core.TaintHigh {
			t.Errorf("resumed delivery session: %s", got)
		}
		if got, err := w.taints.TaintOf(w.ctx, w.wsp, core.OwnerOf(p), []core.Ref{core.Ref(high.ID)}); err != nil || got != core.TaintHigh {
			t.Errorf("delivered reference: %s, %v", got, err)
		}
	}
}

func TestLastDeliveryTakenByAnotherReaderDoesNotMark(t *testing.T) {
	var held atomic.Bool
	held.Store(true)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	w := newWorld(t, func(c *events.QueueConfig) {
		c.Limits.MaxDeliveries = 1
		c.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
			if held.CompareAndSwap(true, false) {
				close(entered)
				<-release
			}
			return p, nil
		}
	})
	p := w.appX
	sub := w.create(p, core.SubscriptionRequest{})
	ev := w.event(newSource(), "high", "v1", "untrusted", core.TaintHigh)
	w.enqueue(sub.ID, ev)
	type answer struct {
		page core.EventPage
		err  error
	}
	result := make(chan answer, 1)
	go func() { page, err := w.q.Read(w.ctx, p, sub.ID, "", 1, time.Millisecond); result <- answer{page, err} }()
	<-entered
	other := p
	other.Family = core.FamilyID(ids.New(ids.PrefixFamily))
	other.Session = w.session(p.Root(), other.Family)
	if got := w.read(other, sub.ID, "", 1); len(got.Events) != 1 {
		t.Fatal("other reader got no event")
	}
	once.Do(func() { close(release) })
	got := <-result
	if got.err != nil || len(got.page.Events) != 0 {
		t.Fatalf("first reader: %v, %d events", got.err, len(got.page.Events))
	}
	if got, _ := w.taints.Current(w.ctx, w.wsp, p.Session); got != core.TaintNone {
		t.Errorf("undelivered event raised first session to %s", got)
	}
}
