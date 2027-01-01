package events_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/events"
)

func TestInteractiveAppsAgentsRaiseTheirWritingSession(t *testing.T) {
	for _, managed := range []bool{false, true} {
		for _, stream := range []bool{false, true} {
			t.Run(testReadName(managed, stream), func(t *testing.T) {
				w := newWorld(t, nil)
				app, err := w.apps.Register(w.ctx, w.admin, core.AppRegistration{Name: "board", Automation: core.AutomationInteractive}, nil)
				if err != nil {
					t.Fatal(err)
				}
				p := w.agentX
				p.App, p.ClientID = string(app.App), app.ClientID
				if managed {
					p.Ceiling = &core.AppCeiling{}
					p.ManagedAutomation = core.AutomationInteractive
				}
				reader, e := w.taints.ReaderSession(w.ctx, w.wsp, p.Family)
				if e != nil {
					t.Fatal(e)
				}
				w.insertSession(reader, p.Root(), p.Family)
				sub := w.create(p, core.SubscriptionRequest{})
				w.enqueue(sub.ID, w.event(newSource(), "item", "v1", "untrusted", core.TaintHigh))
				readOneEvent(t, w, p, sub.ID, stream)
				if got, _ := w.taints.Current(w.ctx, w.wsp, p.Session); got != core.TaintHigh {
					t.Fatalf("writing session: %s", got)
				}
			})
		}
	}
}

func testReadName(managed, stream bool) string {
	a, b := "ordinary", "queue"
	if managed {
		a = "managed"
	}
	if stream {
		b = "stream"
	}
	return a + "/" + b
}

func readOneEvent(t *testing.T, w *world, p core.Principal, sub core.SubscriptionID, stream bool) {
	t.Helper()
	if stream {
		s, err := w.q.Stream(w.ctx, p, sub, "", false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		next(t, s, 1)
	} else if got := w.read(p, sub, "", 1); len(got.Events) != 1 {
		t.Fatalf("events: %d", len(got.Events))
	}
}

func TestManagingAppDeliveryUsesCurrentAutomation(t *testing.T) {
	for _, from := range []core.AppAutomation{core.AutomationInteractive, core.AutomationAutomated} {
		for _, stream := range []bool{false, true} {
			t.Run(string(from)+"/"+testReadName(true, stream), func(t *testing.T) {
				current := from
				w := newWorld(t, func(c *events.QueueConfig) {
					c.Access = func(_ context.Context, p core.Principal) (core.Principal, error) {
						p.ManagedAutomation = current
						return p, nil
					}
				})
				app, err := w.apps.Register(w.ctx, w.admin, core.AppRegistration{Name: "board", Automation: from}, nil)
				if err != nil {
					t.Fatal(err)
				}
				old := w.appX
				old.App, old.ClientID = string(app.App), app.ClientID
				old.Ceiling = &core.AppCeiling{}
				old.ManagedAutomation = from
				if from == core.AutomationInteractive {
					reader, e := w.taints.ReaderSession(w.ctx, w.wsp, old.Family)
					if e != nil {
						t.Fatal(e)
					}
					w.insertSession(reader, old.Root(), old.Family)
				}
				sub := w.create(old, core.SubscriptionRequest{})
				current = core.AutomationInteractive
				if from == current {
					current = core.AutomationAutomated
				}
				fresh := old
				fresh.ManagedAutomation = current
				fresh.Family = core.FamilyID(ids.New(ids.PrefixFamily))
				fresh.Session = w.session(old.Root(), fresh.Family)
				for _, p := range []core.Principal{old, fresh} {
					reader, err := w.taints.ReaderSession(w.ctx, w.wsp, p.Family)
					if err != nil {
						t.Fatal(err)
					}
					w.enqueue(sub.ID, w.event(newSource(), string(p.Family), "v1", "untrusted", core.TaintHigh))
					// Pull requests receive a freshly checked principal; streams refresh it through Access.
					if !stream {
						p.ManagedAutomation = current
					}
					readOneEvent(t, w, p, sub.ID, stream)
					ownWant, readerWant := core.TaintHigh, core.TaintNone
					if current == core.AutomationInteractive {
						ownWant, readerWant = readerWant, ownWant
					}
					if got, _ := w.taints.Current(w.ctx, w.wsp, p.Session); got != ownWant {
						t.Errorf("writing session: %s, want %s", got, ownWant)
					}
					if got, _ := w.taints.Current(w.ctx, w.wsp, reader); got != readerWant {
						t.Errorf("reader session: %s, want %s", got, readerWant)
					}
				}
			})
		}
	}
}
