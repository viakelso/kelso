package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
)

// The latency probe: every event type of every watch kind reaches the app within its
// cap, measured on the fake clock after an idle hour: the change is made at one fake instant, the clock then moves
// a second at a time and each event's arrival is read off it. Then the ~1 s paths (the telegram long poll, the
// mattermost WebSocket and slack's socket mode) on wall time, mattermost again with its stream down, and slack with
// its stream removed while it runs (the stream slot's credential deleted), so the poll alone carries the kind.
// Kinds and types that a known defect stops skip through the defect registry (latency_gate_test.go).
func TestLatency(t *testing.T) {
	if os.Getenv(latencyEnv) != "1" {
		t.Skipf("the latency probe runs with %s=1 (make e2e-latency), before tagging a milestone", latencyEnv)
	}
	slackStream := !known("slack-stream-slot")
	r := newRig(t, rigOptions{fakeClock: true, slackStream: slackStream})
	env := r.env
	release := env.HoldClock()
	defer release()
	sub := r.subscription("latency")

	// The watches, each with every event type its manifest lists.
	caps := map[string]time.Duration{}   // kind + " " + type → the type's cap
	srcCap := map[string]time.Duration{} // kind → the watch's cap (cap_s)
	steps := probeSteps()
	covered := map[string]bool{}
	refused := map[string]string{} // kind → the known defect that refused its watch
	for _, s := range steps {
		covered[s.key()] = true
	}
	for _, k := range probeKinds() {
		evs := manifestEvents(t, k.kind)
		var types []string
		for typ, ec := range evs {
			types = append(types, typ)
			c, err := latency.Effective(typ, latency.Class(ec.Class), uint32(max(ec.CapS, 0)))
			if err != nil {
				t.Fatalf("%s %s: %v", k.kind, typ, err)
			}
			caps[k.kind+" "+typ] = c
			if !covered[k.kind+" "+typ] {
				t.Errorf("%s %s: no probe step", k.kind, typ)
			}
		}
		sort.Strings(types)
		var w watchInfo
		err := r.do(http.MethodPost, "/v1/watches", map[string]any{"connection": r.conn(k.connector), "kind": k.kind,
			"args": k.args, "events": types, "subscription": sub}, &w)
		if d, ok := kindDefect(k.kind); ok && err != nil {
			refused[k.kind] = d // its steps skip as the defect below
			continue
		}
		if err != nil {
			t.Fatalf("watch %s: %v", k.kind, err)
		}
		if w.CapS <= 0 {
			t.Fatalf("watch %s: cap_s %d", k.kind, w.CapS)
		}
		srcCap[k.kind] = time.Duration(w.CapS) * time.Second
	}
	measured := slices.DeleteFunc(slices.Clone(steps), func(s probeStep) bool { return refused[s.kind] != "" })
	for _, s := range steps {
		if _, ok := caps[s.key()]; !ok {
			t.Fatalf("step %s: not an event type of a watched kind", s.key())
		}
	}

	// moveFor moves the fake clock by total in steps of step, at most probeSpeed times as fast as wall time, and
	// pulls what came in after each step; got sees every event with the clock's time after the step that brought it.
	moveFor := func(total, step time.Duration, got func(e event, at time.Time) bool) {
		start := time.Now()
		for moved := time.Duration(0); moved < total; {
			env.Advance(step)
			moved += step
			time.Sleep(time.Until(start.Add(moved / probeSpeed)))
			if r.pullAll(sub, func(e event) bool { return got(e, env.Now()) }) {
				return
			}
		}
	}
	discard := func(event, time.Time) bool { return false }

	// The sources start and catch up; then the items the measured changes act on; then an idle hour.
	moveFor(10*time.Minute, 2*time.Second, discard)
	for i, s := range measured {
		if cs := s.setup(probeTag(i)); len(cs) > 0 {
			for j := range cs {
				cs[j].At = env.Now()
			}
			env.script(s.script).At(cs...)
		}
	}
	moveFor(16*time.Minute, 2*time.Second, discard)
	moveFor(time.Hour, 2*time.Second, discard)

	// Every measured change at T0.
	t0 := env.Now()
	for i, s := range measured {
		c := s.change(probeTag(i))
		c.At = t0
		env.script(s.script).At(c)
	}
	arrived := make([]time.Duration, len(measured))
	for i := range arrived {
		arrived[i] = -1
	}
	var longest time.Duration
	for _, c := range caps {
		longest = max(longest, c)
	}
	moveFor(longest+time.Minute, time.Second, func(e event, at time.Time) bool {
		kind := eventKind(e)
		for i, s := range measured {
			if arrived[i] >= 0 || s.kind != kind || s.typ != e.Type || (s.byTag && !strings.Contains(string(e.Raw), probeTag(i))) {
				continue
			}
			arrived[i] = at.Sub(t0)
		}
		return !slices.Contains(arrived, -1)
	})
	for kind, d := range refused {
		t.Run(kind+" watch", func(t *testing.T) {
			skipDefect(t, d)
			t.Errorf("the %s watch was refused, though %s is no longer listed", kind, d)
		})
	}
	var report strings.Builder
	fmt.Fprintf(&report, "%-36s %-32s %8s %8s %8s\n", "kind", "type", "latency", "cap", "src cap")
	for i, s := range measured {
		c, sc := caps[s.key()], srcCap[s.kind]
		lat := "missing"
		if arrived[i] >= 0 {
			lat = arrived[i].String()
		}
		fmt.Fprintf(&report, "%-36s %-32s %8s %8s %8s\n", s.kind, s.typ, lat, c, sc)
		t.Run(s.key(), func(t *testing.T) {
			if d, ok := kindDefect(s.kind); ok {
				t.Logf("measured %s, cap %v", lat, c)
				skipDefect(t, d)
			}
			// A cap defect covers an arrival at most capDefectSlack past the cap; later is a failure all the same.
			if d, ok := capDefects[s.kind]; ok && known(d) && arrived[i] > min(c, sc) && arrived[i] <= min(c, sc)+capDefectSlack {
				t.Logf("measured %s, cap %v, source cap %v", lat, c, sc)
				skipDefect(t, d)
			}
			switch {
			case arrived[i] < 0:
				t.Errorf("no event within %v of the change", longest+time.Minute)
			case arrived[i] > c:
				t.Errorf("arrived after %v, over its cap of %v", arrived[i], c)
			case arrived[i] > sc:
				t.Errorf("arrived after %v, over its source's cap of %v", arrived[i], sc)
			}
		})
	}
	if t.Failed() {
		r.logSources(t, "")
	}
	t.Logf("after an idle hour, on the fake clock:\n%s", report.String())

	// The ~1 s paths on wall time, their streams up. The clock follows wall time again.
	release()
	for _, w := range []struct {
		name, script string
		change       func(tag string) fakes.Change
	}{
		{"telegram long poll", "telegram", func(tag string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: fmt.Sprint(fakes.TelegramSupergroup),
				Data: map[string]any{"text": tag, "from": fakes.TelegramCarol}}
		}},
		{"mattermost websocket", "mattermost", func(tag string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare, Data: map[string]any{"message": tag}}
		}},
		{"slack socket mode", "slack", func(tag string) fakes.Change {
			return fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, Data: map[string]any{"text": tag}}
		}},
	} {
		if w.script == "slack" && (!slackStream || refused["slack.message.created"] != "") {
			t.Run("slack socket mode", func(t *testing.T) {
				skipDefect(t, "slack-stream-slot")
				skipDefect(t, "slack-watch-args")
			})
			continue
		}
		tag := "wall" + strings.ReplaceAll(w.script, "-", "") + "tag"
		d := r.wallLatency(sub, tag, func() {
			c := w.change(tag)
			c.At = env.Now()
			env.script(w.script).At(c)
		}, 10*time.Second)
		t.Logf("%s: %v on wall time", w.name, d)
		if d > time.Second {
			t.Errorf("%s: %v on wall time, want under 1 s while the stream is up", w.name, d)
		}
	}

	// The mattermost stream down: the socket drops and every reconnect fails, so the poll carries the kind at its
	// cap. Last, as the dropped reconnects aren't undone.
	release = env.HoldClock()
	defer release()
	env.S.Fakes.Mattermost.DropSockets()
	for range 200 {
		env.S.Front.DropNext("GET", fakes.HostMattermost, "/api/v4/websocket")
	}
	moveFor(time.Minute, time.Second, discard)
	tag := "downmattermosttag"
	t1 := env.Now()
	env.script("mattermost").At(fakes.Change{Kind: fakes.ChangeMessage, At: t1, Target: fakes.MattermostTownSquare,
		Data: map[string]any{"message": tag}})
	got := time.Duration(-1)
	moveFor(2*time.Minute, time.Second, func(e event, at time.Time) bool {
		if got < 0 && strings.Contains(string(e.Raw), tag) {
			got = at.Sub(t1)
		}
		return got >= 0
	})
	c := caps["mattermost.post.created message.created"]
	t.Logf("mattermost with its stream down: %v (cap %v)", got, c)
	switch {
	case got < 0:
		t.Errorf("mattermost with its stream down: no event within 2 min")
	case got > c:
		t.Errorf("mattermost with its stream down: %v, over its cap of %v", got, c)
	}

	// Slack's stream removed while it runs: the stream slot's credential is deleted, so the poll alone carries
	// slack.message.created at its cap.
	t.Run("slack with its stream removed", func(t *testing.T) {
		skipDefect(t, "slack-stream-slot")
		skipDefect(t, "slack-watch-args")
		if !slackStream || refused["slack.message.created"] != "" {
			t.Fatal("the slack stream or watch is off although no defect stops it")
		}
		if _, err := env.S.Broker.Cmd(r.ctx, "", "credential", "delete", "--connection", r.conn("slack"), "--slot",
			"stream"); err != nil {
			t.Fatalf("delete the stream slot: %v", err)
		}
		moveFor(time.Minute, time.Second, discard)
		tag := "removedslacktag"
		t2 := env.Now()
		env.script("slack").At(fakes.Change{Kind: fakes.ChangeMessage, At: t2, Target: fakes.SlackGeneral,
			Data: map[string]any{"text": tag}})
		got := time.Duration(-1)
		moveFor(2*time.Minute, time.Second, func(e event, at time.Time) bool {
			if got < 0 && strings.Contains(string(e.Raw), tag) {
				got = at.Sub(t2)
			}
			return got >= 0
		})
		c := caps["slack.message.created message.created"]
		t.Logf("slack with its stream removed: %v (cap %v)", got, c)
		switch {
		case got < 0:
			t.Errorf("no event within 2 min")
		case got > c:
			t.Errorf("%v, over its cap of %v", got, c)
		}
	})
}

// latencyEnv turns the latency probe on: it takes about 6 minutes under -race, so make check leaves it out.
const latencyEnv = "KELSO_E2E_LATENCY"

// kindDefects name, by kind prefix, the known defect (knownDefects) that keeps a kind from being watched or from its
// caps. A kind's steps skip only while the defect is listed; once its entry goes, they run (and a refused watch
// fails).
var kindDefects = map[string]string{} // slack.dm.: slack-dm-poll-budget, fixed

// capDefectSlack bounds what a cap defect excuses: the scheduler's margin under the cap (latency.Margin), which
// latency-headroom is about.
const capDefectSlack = latency.Margin

// capDefects name, by kind, the known defect that lets a kind's change arrive past its cap. Unlike kindDefects it
// skips only an arrival past the cap, by at most capDefectSlack: a refused watch, a missing event or a later arrival
// still fails.
var capDefects = map[string]string{} // the kinds at their cap had latency-headroom, fixed

// kindDefect returns the known defect that stops kind, while knownDefects lists it.
func kindDefect(kind string) (string, bool) {
	for prefix, d := range kindDefects {
		if strings.HasPrefix(kind, prefix) && known(d) {
			return d, true
		}
	}
	return "", false
}

// The probe watches every kind of every manifest, but for the ones probeExcluded names with a reason; a kind added
// to a manifest fails here until the probe has steps for it or an exclusion says why not. It needs no stack.
func TestLatencyProbeCoversEveryKind(t *testing.T) {
	probed := map[string]bool{}
	for _, k := range probeKinds() {
		probed[k.kind] = true
	}
	inManifests := map[string]bool{}
	for _, m := range manifests.All() {
		var doc struct {
			Watches map[string]json.RawMessage `json:"watches"`
		}
		if err := json.Unmarshal(m.JSON, &doc); err != nil {
			t.Fatalf("%s v%d: %v", m.ID, m.Major, err)
		}
		for kind := range doc.Watches {
			inManifests[kind] = true
			_, excluded := probeExcluded[kind]
			switch {
			case probed[kind] && excluded:
				t.Errorf("%s is both probed and excluded", kind)
			case !probed[kind] && !excluded:
				t.Errorf("%s (%s v%d) is not in the latency probe: add its kind and steps, or exclude it with a reason",
					kind, m.ID, m.Major)
			}
		}
	}
	for kind := range probed {
		if !inManifests[kind] {
			t.Errorf("the probe watches %s, which no manifest has", kind)
		}
	}
	for kind := range probeExcluded {
		if !inManifests[kind] {
			t.Errorf("the probe excludes %s, which no manifest has", kind)
		}
	}
	for kind, d := range capDefects {
		if !probed[kind] {
			t.Errorf("capDefects names %s, which the probe doesn't watch", kind)
		}
		if _, ok := knownDefects[d]; !ok {
			t.Errorf("capDefects names %s for %s, which the registry doesn't list: drop the line", d, kind)
		}
	}
}

// probeSpeed bounds how much faster than wall time the probe moves the fake clock. Only the watch scheduler and
// the stream host follow the fake clock; the ceiling's call limiter (5 requests a second per connection by default)
// stays on wall time, so a faster clock would turn the polls the scheduler asks for into limiter refusals and
// backoff that no real hour has. 20 keeps the busiest connection (gitlab's four sources, linear's two-request
// polls) well under it.
const probeSpeed = 20

// manifestEvents reads a watch kind's event types from its connector's manifest (the kind's first segment).
func manifestEvents(t *testing.T, kind string) map[string]manifest.EventClass {
	t.Helper()
	connector, _, _ := strings.Cut(kind, ".")
	m, err := manifests.Get(connector, 1)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Watches map[string]manifest.WatchSpec `json:"watches"`
	}
	if err := json.Unmarshal(m.JSON, &doc); err != nil {
		t.Fatal(err)
	}
	w, ok := doc.Watches[kind]
	if !ok || len(w.Events) == 0 {
		t.Fatalf("%s: no watch kind %s", connector, kind)
	}
	return w.Events
}

// eventKind is the watch kind an event came from.
func eventKind(e event) string {
	var v struct {
		Source struct {
			Kind string `json:"kind"`
		} `json:"source"`
	}
	_ = json.Unmarshal(e.Raw, &v)
	return v.Source.Kind
}

// pullAll pulls and acks until the subscription is empty, handing each event to got; true when got said stop.
func (r *rig) pullAll(sub string, got func(event) bool) bool {
	r.t.Helper()
	for {
		evs, cur, _, err := r.poll(sub, "", 500, 0)
		if err != nil {
			r.t.Fatalf("pull: %v", err)
		}
		if len(evs) == 0 {
			return false
		}
		r.ack(sub, cur)
		stop := false
		for _, e := range evs {
			if got(e) {
				stop = true
			}
		}
		if stop {
			return true
		}
	}
}

// wallLatency makes a change and long-polls until the event with tag arrives; it returns the wall time taken.
func (r *rig) wallLatency(sub, tag string, change func(), timeout time.Duration) time.Duration {
	r.t.Helper()
	start := time.Now()
	change()
	for time.Since(start) < timeout {
		evs, cur, _, err := r.poll(sub, "", 500, 1)
		if err != nil {
			r.t.Fatalf("pull: %v", err)
		}
		if len(evs) > 0 {
			r.ack(sub, cur)
		}
		for _, e := range evs {
			if strings.Contains(string(e.Raw), tag) {
				return time.Since(start)
			}
		}
	}
	r.t.Fatalf("%s: no event within %v", tag, timeout)
	return 0
}

// logSources logs the state of the watches whose kind starts with prefix ("" for all), as the gateway reports it.
func (r *rig) logSources(t *testing.T, prefix string) {
	t.Helper()
	var out struct {
		Items []struct {
			Kind             string          `json:"kind"`
			SourceStatus     string          `json:"source_status"`
			SourceReason     string          `json:"source_reason"`
			ExpectedLatencyS int             `json:"expected_latency_s"`
			LastBatchAt      string          `json:"last_batch_at"`
			Cadence          json.RawMessage `json:"cadence"`
		} `json:"items"`
	}
	if err := r.do(http.MethodGet, "/v1/watches?limit=100", nil, &out); err != nil {
		t.Fatalf("list watches: %v", err)
	}
	for _, w := range out.Items {
		if strings.HasPrefix(w.Kind, prefix) {
			t.Logf("%s: source %s %s, expected %ds, last batch %s, cadence %s", w.Kind, w.SourceStatus, w.SourceReason,
				w.ExpectedLatencyS, w.LastBatchAt, w.Cadence)
		}
	}
}
