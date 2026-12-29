// Package watch is the generic watch conformance (23 Events and watches): it runs a
// connector manifest's poll spec with pkg/pollspec against the connector's fake, applies the fake's change script
// on the fake clock, turns each poll's pages into events with the connector's normaliser, and checks that every
// scripted change arrives as its expected event exactly once and within the cap of the event's latency class
// (conformance/testkit/latency), and that no poll leaves the manifest's fence or the kind's read routes.
//
// It plays the broker's scheduler at its slowest allowed pace (every poll at the source's cap less the margin), so
// a poll spec that only works at a faster cadence fails here. The broker's own scheduler is tested in
// broker/internal/watch.
//
// The package doesn't import connectors: a connector's conformance test adapts its kit.WatchKind's Normalize to a
// Normalizer.
package watch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/latency"
	pkglatency "viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/pollspec"
	"viakelso.com/kelso/pkg/watchwire"
)

// RawPage is one page of a poll, as a connector's normaliser receives it (connectors/kit.RawPage).
type RawPage struct {
	Status int
	Header map[string][]string
	Body   []byte
}

// Event is what the conformance compares of a normalised event (connectors/kit.Event): its type, the subject's
// id and the item's version.
type Event struct {
	Type    string
	ID      string
	Version string
}

// Normalizer turns one raw page of a watch kind into events, in the service's change order.
type Normalizer func(kind string, page RawPage) ([]Event, error)

// Case is one watch kind's conformance run.
type Case struct {
	Manifest manifest.Manifest
	Config   map[string]string // the connection's config values (manifest config placeholders)
	Kind     string            // the watch kind
	Args     map[string]any    // canonical arguments
	// Client reaches the fake (fakes.Env.Client); Header carries the connection's credential for each slot ("" is
	// the default slot), as the broker would inject it.
	Client *http.Client
	Header map[string]http.Header
	Script *fakes.Script
	// Changes are scripted on Script before the first poll; Expect returns the event a change must produce, or
	// false for a change the watch must not report (another target, a kind it doesn't watch).
	Changes []fakes.Change
	Expect  func(c fakes.Change) (Event, bool)
	// During, when set, runs before each poll with the poll's index (inject faults, expire sync tokens).
	During    func(poll int)
	Normalize Normalizer
	// Tail is how long polling goes on after the last change (default twice the cap).
	Tail time.Duration
	// Prime runs one poll before the first scripted change and drops its events: the source starts after the
	// fake's fixtures exist, as a watch created on a live account does, and only the scripted changes count.
	Prime bool
	// Within, when set, replaces the latency classes' caps: every expected event must arrive within it of its
	// change (a degraded mode a test means to bound, such as a fan-out reading in turns only). Exactly once and
	// nothing unexplained hold as always.
	Within time.Duration
}

// Report is what a run saw.
type Report struct {
	Polls    int
	Requests int
	Gaps     int
	Failures int // polls that failed (faults); the next poll goes on from the same cursor
	Events   int
	Cap      time.Duration // the source's cap: the tightest class of the kind's events
	Interval time.Duration // the pace of the run
}

// Run runs c and fails t on a request outside the fence or the routes, on an expected event that never came or came
// late, on an event that came twice, and on an event no change explains.
func Run(t testing.TB, c Case) Report {
	t.Helper()
	spec, ok := c.Manifest.Watches[c.Kind]
	if !ok {
		t.Fatalf("watch: %s has no watch kind %s", c.Manifest.ID, c.Kind)
	}
	router, err := manifest.NewRouter(c.Manifest)
	if err != nil {
		t.Fatalf("watch: router: %v", err)
	}
	bound, err := router.Bind(c.Config)
	if err != nil {
		t.Fatalf("watch: bind: %v", err)
	}
	if err := pollspec.CheckArgs(spec, c.Args); err != nil {
		t.Fatalf("watch: arguments: %v", err)
	}
	capDur, err := sourceCap(spec)
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	interval := pkglatency.MaxInterval(capDur, 0)
	if spec.Cadence.MaxS > 0 {
		interval = min(interval, time.Duration(spec.Cadence.MaxS)*time.Second)
	}
	interval = max(interval, time.Duration(spec.Cadence.MinS)*time.Second, time.Second)
	retry := max(time.Duration(spec.Cadence.MinS)*time.Second, time.Second)
	rep := Report{Cap: capDur, Interval: interval}

	probe, err := latency.New()
	if err != nil {
		t.Fatal(err)
	}
	type want struct {
		ev   Event
		key  string
		done bool
		at   time.Time // the change
		got  time.Time // when the event came
	}
	var wants []*want
	last := c.Script.Clock().Now()
	for _, ch := range c.Changes {
		last = later(last, ch.At)
		if ev, ok := c.Expect(ch); ok {
			key := fmt.Sprintf("%s#%d", ch.ID, len(wants))
			wants = append(wants, &want{ev: ev, key: key, at: ch.At})
			probe.Changed(key, ch.At)
		}
	}
	c.Script.At(c.Changes...)
	tail := c.Tail
	if tail == 0 {
		tail = 2 * capDur
	}

	d := &doer{t: t, bound: bound, op: spec.Op, client: c.Client, header: c.Header, headers: c.Manifest.Headers, rep: &rep}
	if spec.Each != nil && spec.Each.First != nil {
		d.firstOp = spec.Each.First.Op
	}
	cur := pollspec.Start(spec)
	seen := pollspec.NewSeen(0)
	clk := c.Script.Clock()
	if c.Prime {
		c.Script.Tick()
		pl := pollspec.ForSpec(spec)
		pl.Args, pl.Cursor, pl.Seen, pl.Now = c.Args, cur, seen, clk.Now()
		res, err := pollspec.Run(context.Background(), d, pl)
		rep.Polls++
		if d.fatal != "" {
			t.Fatal(d.fatal)
		}
		if err != nil {
			t.Fatalf("watch: priming poll: %v", err)
		}
		cur = res.Cursor
		seen.Add(res.Items...)
		c.Script.Advance(interval)
	}
	for i := 0; !clk.Now().After(last.Add(tail)); i++ {
		if c.During != nil {
			c.During(i)
		}
		c.Script.Tick()
		pl := pollspec.ForSpec(spec)
		pl.Args, pl.Cursor, pl.Seen, pl.Now = c.Args, cur, seen, clk.Now()
		res, err := pollspec.Run(context.Background(), d, pl)
		rep.Polls++
		if d.fatal != "" {
			t.Fatal(d.fatal)
		}
		if err != nil {
			// The broker backs off from min_s (or a longer Retry-After); the run retries at min_s.
			t.Logf("watch: poll %d failed: %v", i, err)
			rep.Failures++
			c.Script.Advance(retry)
			continue
		}
		if res.Gap {
			rep.Gaps++
		}
		cur = res.Cursor
		seen.Add(res.Items...)
		now := clk.Now()
		for _, p := range res.Pages {
			evs, err := c.Normalize(c.Kind, RawPage{Status: res.Status, Header: res.Header, Body: p})
			if err != nil {
				t.Fatalf("watch: normalise: %v", err)
			}
			for _, ev := range evs {
				rep.Events++
				matched := false
				for _, w := range wants {
					if w.ev.Type == ev.Type && w.ev.ID == ev.ID && (w.ev.Version == "" || w.ev.Version == ev.Version) {
						if w.done {
							t.Errorf("watch: event %+v delivered twice", ev)
						} else {
							w.done, w.got = true, now
							probe.Committed(w.key, ev.Type, now)
						}
						matched = true
						break
					}
				}
				if !matched {
					t.Errorf("watch: event %+v explained by no scripted change", ev)
				}
			}
		}
		c.Script.Advance(interval)
	}
	if c.Within > 0 {
		for _, w := range wants {
			switch {
			case !w.done:
				t.Errorf("watch: event %+v never came", w.ev)
			case w.got.Sub(w.at) > c.Within:
				t.Errorf("watch: event %+v came after %v, more than %v", w.ev, w.got.Sub(w.at), c.Within)
			}
		}
		return rep
	}
	probe.Check(t)
	return rep
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// sourceCap returns the tightest cap of a kind's event types (23 Latency classes and caps).
func sourceCap(spec manifest.WatchSpec) (time.Duration, error) {
	var caps []time.Duration
	for typ, ec := range spec.Events {
		capS := uint32(0)
		if ec.CapS > 0 {
			capS = uint32(ec.CapS) //nolint:gosec // G115: checked positive; manifests bound it
		}
		c, err := pkglatency.Effective(typ, pkglatency.Class(ec.Class), capS)
		if err != nil {
			return 0, fmt.Errorf("event %s: %w", typ, err)
		}
		caps = append(caps, c)
	}
	if len(caps) == 0 {
		return 0, errors.New("a watch kind without events")
	}
	return pkglatency.SourceCap(caps), nil
}

// doer sends a poll's requests to the fake: each must resolve inside the slot's fence and match a route of the
// kind's read op, as the broker's steps 8 and 10 require.
type doer struct {
	t     testing.TB
	bound *manifest.Bound
	op    string
	// firstOp is the kind's recency request's op (each.first), the only other op a poll request may name.
	firstOp string
	client  *http.Client
	header  map[string]http.Header
	// headers is the manifest's header section, whose fixed headers every poll carries.
	headers *manifest.Headers
	rep     *Report
	fatal   string
}

func (d *doer) Do(ctx context.Context, r pollspec.Request) (pollspec.Response, error) {
	slot := r.Slot
	if slot == "" {
		slot = "default"
	}
	var target netguard.Target
	var err error
	if r.URL != "" {
		target, err = netguard.ParseURL(r.URL)
	} else {
		target, err = d.bound.URLAt(slot, r.Base, r.Path, r.Query)
	}
	op := d.op
	if r.Op != "" && r.Op != d.op {
		op = r.Op
		if r.Op != d.firstOp {
			err = fmt.Errorf("op %s is not the kind's recency op", r.Op)
		}
	}
	if err == nil {
		var m manifest.RouteMatch
		m, err = d.bound.MatchOp(op, r.Method, target)
		switch {
		case err != nil:
		case m.Slot != slot:
			err = fmt.Errorf("route of slot %s", m.Slot)
		case r.URL == "" && m.Route.Base != r.Base:
			err = fmt.Errorf("route of base %q", m.Route.Base)
		}
	}
	if err != nil {
		d.fatal = fmt.Sprintf("watch: a poll request leaves the fence or the routes of %s: %s %s%s: %v", op,
			r.Method, r.Path, r.URL, err)
		return pollspec.Response{}, err
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, target.String(), strings.NewReader(string(r.Body)))
	if err != nil {
		return pollspec.Response{}, err
	}
	for k, vs := range r.Header {
		req.Header[k] = vs
	}
	// The manifest's fixed headers (headers.fixed), as the broker's outbound client sets them on every poll.
	for _, kv := range manifest.FixedHeaderList(d.headers) {
		req.Header.Set(kv[0], kv[1])
	}
	key := r.Slot
	for k, vs := range d.header[key] {
		req.Header[k] = vs
	}
	d.rep.Requests++
	resp, err := d.client.Do(req)
	if err != nil {
		return pollspec.Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, watchwire.MaxPageBytes+1))
	if err != nil {
		return pollspec.Response{}, err
	}
	if len(body) > watchwire.MaxPageBytes {
		return pollspec.Response{}, pollspec.ErrTooLarge
	}
	return pollspec.Response{Status: resp.StatusCode, Header: resp.Header, Body: body, URL: target.String()}, nil
}
