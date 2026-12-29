package apps

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/e2e/exampleapp"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/latency"
)

// The happy path: a registered app, consented by a user, receives changes from all ten
// connectors within the fixed caps: about a second of wall time over a working stream or long-poll, the class cap
// when polled. The app consumes two subscriptions fed by the same watches, one by long-poll and one by SSE, so
// both delivery paths carry every connector's events; a change arrives on each exactly as one distinct event.
//
// TestDeliveryAllConnectors shows that a stream or long-poll carries its service's change by the order of events
// at the fake, which no load of the host changes (provePush): the change reaches the app without the service
// being asked for it again. The second of wall time is TestPushLatency's, with its tolerance for one delayed
// delivery; like the latency probe it runs only with KELSO_E2E_LATENCY=1 (make e2e-latency, make milestone-gate),
// as no tolerance that keeps the second meaningful survives make check's load (20 runs under -race beside a -p 8
// package run measured medians of 1.2 to 2.1 s in 3 of them).
// The idle-hour, stream-down and stream-removed cases measured on the fake clock are the latency probe's
// (latency_test.go).

var (
	reEventID = regexp.MustCompile(`^evt_[a-z2-7]{26}$`)
	reItemRef = regexp.MustCompile(`^itm_[a-z2-7]{26}$`)
)

// pushCap is the cap over a working stream or long-poll: from the change to its event's delivery to the app (the
// subscription's wake-up is inside the second).
const pushCap = time.Second

// pushTolerance is what one delivery over a working stream or long-poll may take beyond pushCap in TestPushLatency:
// the run shares the host with the other tests of the package, under the race detector, and a delivery that one of
// them delayed is a scheduling outlier, not a slower path. A path that waits
// for a poll instead takes the poll's cadence (mattermost polls at 10 s at the fastest), and a slower path moves the
// median, which keeps pushCap.
const pushTolerance = time.Second

// pushSamples is how many changes TestPushLatency times per service.
const pushSamples = 5

// unwatch deletes the watch when t ends: the shared installation's watch quota outlasts any one run (-count).
func unwatch(t *testing.T, app *exampleapp.App, id string) {
	t.Cleanup(func() {
		if err := app.Do(context.Background(), http.MethodDelete, "/v1/watches/"+url.PathEscape(id), nil, nil); err != nil {
			t.Errorf("delete watch %s: %v", id, err)
		}
	})
}

// deliveryRuns counts TestDeliveryAllConnectors' runs in this process.
var deliveryRuns atomic.Int64

// pushChange scripts s's change for a push service so that only its stream or long-poll can carry it: a mattermost
// post or a slack message is socket_only (the API never answers with it); a telegram update is shown by provePush
// afterwards.
func pushChange(env *Env, s Service, n int, tag string) fakes.Change {
	if s.Name == "mattermost" || s.Name == "slack" {
		return env.ChangeWith(s, n, tag, map[string]any{"socket_only": true})
	}
	return env.Change(s, n, tag)
}

// provePush checks that the push service's event ev came over its stream or long-poll. A socket_only mattermost post
// or slack message can come no other way (pushChange). A telegram update must have been returned to the consumer that was waiting
// for it (fakes.Telegram.Held): the getUpdates request held when it came, or the one the consumer came straight
// back with after an answer with updates or a held request's timeout; a request asked after an empty answer to one
// that didn't hold would be a poll.
func provePush(t *testing.T, env *Env, s Service, ev exampleapp.Event) {
	t.Helper()
	if s.Name != "telegram" {
		return
	}
	id, err := strconv.ParseInt(ev.SubjectID(), 10, 64)
	if err != nil {
		t.Fatalf("telegram event subject %s: %v", ev.Subject, err)
	}
	switch held, served := env.S.Fakes.Telegram.Held(id); {
	case !served:
		t.Errorf("telegram update %d reached the app but no getUpdates returned it", id)
	case !held:
		t.Errorf("telegram update %d was fetched by a getUpdates asked after it came, not by the waiting long poll", id)
	}
}

func TestDeliveryAllConnectors(t *testing.T) {
	t.Parallel()
	env := Shared(t)
	ctx := context.Background()
	app := env.App(t, "Example app", AppOptions{})
	lp, err := app.CreateSubscription(ctx, "app, long-poll")
	if err != nil {
		t.Fatal(err)
	}
	sse, err := app.CreateSubscription(ctx, "app, SSE")
	if err != nil {
		t.Fatal(err)
	}
	table, err := latency.LoadTable()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range Services() {
		if _, broken := watchBroken(s); broken {
			continue
		}
		for _, sub := range []string{lp.Id, sse.Id} {
			w, err := app.Watch(ctx, sub, env.Conn(s), s.Kind, s.Args, s.Events)
			if err != nil {
				t.Fatalf("%s: watch %s: %v", s.Name, s.Kind, err)
			}
			unwatch(t, app, w.Id)
			if w.Status != "active" || w.Subscription != sub || w.Connection != env.Conn(s) {
				t.Fatalf("%s: watch %+v", s.Name, w)
			}
		}
	}
	stopLP := app.Start(lp.Id, exampleapp.LongPoll)
	stopSSE := app.Start(sse.Id, exampleapp.SSE)
	t.Cleanup(func() {
		for name, stop := range map[string]func() error{"long-poll": stopLP, "SSE": stopSSE} {
			if err := stop(); err != nil {
				t.Errorf("the %s consumer: %v", name, err)
			}
		}
	})
	// A new source polls at once; a token or offset source (mail, bot updates) reads only what comes after that
	// first poll, so the changes are scripted once it has run.
	time.Sleep(5 * time.Second)

	run := int(deliveryRuns.Add(1) - 1) // ids stay distinct when the test runs again in this process (-count)
	for i, s := range Services() {
		t.Run(s.Name, func(t *testing.T) {
			skipWatchDefect(t, s)
			t.Parallel()
			tag := fmt.Sprintf("app-delivery-%s-%d", s.Name, time.Now().UnixNano())
			c := env.Change
			if s.Push != "" {
				c = func(s Service, n int, tag string) fakes.Change { return pushChange(env, s, n, tag) }
			}
			change := c(s, 1000*run+i, tag)
			capFor, ok := table.Cap(s.Type)
			if !ok {
				t.Fatalf("%s is not in latency-classes.json", s.Type)
			}
			wait := capFor + time.Minute
			if s.Push != "" {
				wait = 30 * time.Second
			}
			wctx, cancel := context.WithTimeout(ctx, wait)
			defer cancel()
			for _, sub := range []string{lp.Id, sse.Id} {
				ev, err := app.Wait(wctx, func(e exampleapp.Event) bool { return e.Subscription == sub && s.Matches(change, tag)(e) })
				if err != nil {
					t.Fatalf("%s: no %s event on %s within %v: %v", s.Name, s.Type, sub, wait, err)
				}
				checkServiceEvent(t, env, s, ev)
				if s.Push != "" {
					provePush(t, env, s, ev)
				}
				seen, err := time.Parse(time.RFC3339Nano, ev.Seen)
				if err != nil {
					t.Fatalf("seen %q: %v", ev.Seen, err)
				}
				took, delivered := seen.Sub(change.At), ev.Received.Sub(change.At)
				t.Logf("%s on %s: committed after %v, delivered after %v (cap %v, %s)", s.Name, sub, took.Round(time.Millisecond),
					delivered.Round(time.Millisecond), capFor, map[bool]string{true: s.Push, false: "polled"}[s.Push != ""])
				if delivered > capFor {
					t.Errorf("%s: delivered %v after the change, over its cap %v", s.Name, delivered, capFor)
				}
				if n := app.Deliveries(sub, ev.ID); n != 1 {
					t.Errorf("%s: event %s delivered %d times on %s with no fault", s.Name, ev.ID, n, sub)
				}
			}
		})
	}
}

// TestPushLatency is the second of wall time over a working stream or long-poll: each
// push service's change, made pushSamples times, reaches the app within pushCap at the median, and every one
// within pushCap + pushTolerance. The changes are pushChange's, so each sample is the push path's (provePush), never
// a poll that happened to come soon. The latency probe (TestLatency) times the same paths after an idle hour.
func TestPushLatency(t *testing.T) {
	if os.Getenv(latencyEnv) != "1" {
		t.Skipf("the push latency runs with %s=1 (make e2e-latency), on wall time: make check proves the push paths by "+
			"event order (TestDeliveryAllConnectors)", latencyEnv)
	}
	t.Parallel()
	env := Shared(t)
	ctx := context.Background()
	app := env.App(t, "Chat app", AppOptions{})
	sub, err := app.CreateSubscription(ctx, "app, SSE")
	if err != nil {
		t.Fatal(err)
	}
	var push []Service
	for _, s := range Services() {
		if _, broken := watchBroken(s); broken || s.Push == "" {
			continue
		}
		w, err := app.Watch(ctx, sub.Id, env.Conn(s), s.Kind, s.Args, s.Events)
		if err != nil {
			t.Fatalf("%s: watch %s: %v", s.Name, s.Kind, err)
		}
		unwatch(t, app, w.Id)
		push = append(push, s)
	}
	if len(push) == 0 {
		t.Fatal("no push service to time")
	}
	stop := app.Start(sub.Id, exampleapp.SSE)
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Error(err)
		}
	})
	time.Sleep(5 * time.Second) // the streams connect and the long poll reads past what came before
	for _, s := range push {
		t.Run(s.Name, func(t *testing.T) {
			skipWatchDefect(t, s)
			var ds []time.Duration
			for n := range pushSamples {
				tag := fmt.Sprintf("app-push-%s-%d-%d", s.Name, n, time.Now().UnixNano())
				start := time.Now()
				c := pushChange(env, s, 80+n, tag)
				wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				ev, err := app.Wait(wctx, s.Matches(c, tag))
				cancel()
				if err != nil {
					t.Fatalf("change %d: no %s event within 30 s: %v", n, s.Type, err)
				}
				provePush(t, env, s, ev)
				ds = append(ds, ev.Received.Sub(start))
				time.Sleep(time.Second)
			}
			sorted := slices.Clone(ds)
			mid := median(sorted)
			t.Logf("%s over its %s: %v, median %v", s.Name, s.Push, ds, mid.Round(time.Millisecond))
			if mid > pushCap {
				t.Errorf("%s over a working %s: median delivery %v after the change, want under %v", s.Name, s.Push, mid, pushCap)
			}
			if worst := sorted[len(sorted)-1]; worst > pushCap+pushTolerance {
				t.Errorf("%s over a working %s: a delivery %v after the change, over %v + %v", s.Name, s.Push, worst, pushCap,
					pushTolerance)
			}
		})
	}
}

// checkServiceEvent checks the shape of a delivered service event (api/schemas/event.v1.json) for its service.
func checkServiceEvent(t *testing.T, env *Env, s Service, ev exampleapp.Event) {
	t.Helper()
	subj, ok := ev.ServiceSubject()
	switch {
	case !reEventID.MatchString(ev.ID):
		t.Errorf("event id %q", ev.ID)
	case ev.Source == nil || ev.Source.Connection != env.Conn(s) || ev.Source.Kind != s.Kind ||
		!strings.HasPrefix(ev.Source.Watch, "wat_"):
		t.Errorf("event source %+v", ev.Source)
	case !ok || subj.ID == "" || !strings.HasPrefix(subj.Type, s.Connector+"."):
		t.Errorf("event subject %s", ev.Subject)
	case !strings.Contains(string(ev.Subject), `"ref":"itm_`):
		t.Errorf("event subject without an item reference: %s", ev.Subject)
	case subj.Version == "":
		t.Errorf("event subject without the item's version: %s", ev.Subject)
	case ev.Taint != "none" && ev.Taint != "base" && ev.Taint != "high":
		t.Errorf("event taint %q", ev.Taint)
	case len(ev.Item) == 0 || len(ev.Screening) == 0:
		t.Errorf("event without its item or screening block: %s", ev.Raw)
	}
}

// TestSlackStreaming is exit 1's slack stream: with the app-level token in the slack connection's stream slot, the
// broker holds slack's event stream, and a message reaches the app over it: the message is socket_only, so no poll
// of the channel can bring it (pushChange), where without the stream slack is polled at its class cap
// (TestDeliveryAllConnectors). How fast is the latency probe's (TestLatency, slack socket mode), on a quiet host. It runs on an installation of its own, since the stream slot
// changes how every slack source of the installation is fed.
func TestSlackStreaming(t *testing.T) {
	skipDefect(t, "slack-watch-args")
	skipDefect(t, "slack-stream-slot")
	t.Parallel()
	env := New(t, Options{SlackStream: true})
	ctx := context.Background()
	s := ServiceNamed(t, "slack")
	app := env.App(t, "Chat app", AppOptions{})
	sub, err := app.CreateSubscription(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.Watch(ctx, sub.Id, env.Conn(s), s.Kind, s.Args, s.Events); err != nil {
		t.Fatal(err)
	}
	stop := app.Start(sub.Id, exampleapp.SSE)
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Error(err)
		}
	})
	time.Sleep(5 * time.Second) // the stream connects
	tag := fmt.Sprintf("app-stream-%d", time.Now().UnixNano())
	from := time.Now()
	c := pushChange(env, s, 90, tag)
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ev, err := app.Wait(wctx, s.Matches(c, tag))
	if err != nil {
		t.Fatalf("no slack event over the stream: %v", err)
	}
	checkServiceEvent(t, env, s, ev)
	t.Logf("slack over its stream: delivered %v after the change", ev.Received.Sub(from).Round(time.Millisecond))
}
