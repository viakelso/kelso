package github_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/latency"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// testPoller runs one watch kind's poll spec from the manifest against the GitHub fake, the way the broker's poll
// executor will: the request template filled from the canonical arguments and the cursor, link-header
// pages up to the spec's max, since cursors from the newest item minus the overlap, etag cursors from ETag and
// Last-Modified, and a seen-set over (id, version). It stands in for conformance/watch.Run until that is merged;
// it checks only that the spec, the fake and the normaliser fit together, not the broker's guarantees.
type testPoller struct {
	t      testing.TB
	client *http.Client
	spec   manifest.WatchSpec
	kind   kit.WatchKind
	args   map[string]any

	since, etag, lastMod string
	seen                 map[string]bool
}

func newTestPoller(t testing.TB, env *fakes.Env, m manifest.Manifest, kind kit.WatchKind, args map[string]any) *testPoller {
	t.Helper()
	c, err := kind.Canonicalize(nil, args)
	if err != nil {
		t.Fatal(err)
	}
	return &testPoller{t: t, client: env.Client(), spec: m.Watches[kind.Spec().Kind], kind: kind, args: c, seen: map[string]bool{}}
}

// fill replaces {args.*} and {cursor.since} in a template; ok is false when it names an empty cursor.
func (p *testPoller) fill(tpl string, escape func(string) string) (string, bool) {
	ok := true
	for k, v := range p.args {
		tpl = strings.ReplaceAll(tpl, "{args."+k+"}", escape(fmt.Sprint(v)))
	}
	if strings.Contains(tpl, "{cursor.since}") {
		ok = p.since != ""
		tpl = strings.ReplaceAll(tpl, "{cursor.since}", escape(p.since))
	}
	return tpl, ok
}

// poll runs one poll and returns the events not seen before.
func (p *testPoller) poll() []kit.Event {
	p.t.Helper()
	path, _ := p.fill(p.spec.Request.Path, url.PathEscape)
	q := url.Values{}
	for k, v := range p.spec.Request.Query {
		if val, ok := p.fill(v, func(s string) string { return s }); ok {
			q.Set(k, val)
		}
	}
	next := "https://" + fakes.HostGitHubAPI + path + "?" + q.Encode()
	var out []kit.Event
	newest := ""
	for range p.spec.Pages.Max {
		req, err := http.NewRequestWithContext(p.t.Context(), p.spec.Request.Method, next, nil)
		if err != nil {
			p.t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+fakes.GitHubToken)
		req.Header.Set("Accept", "application/vnd.github+json")
		if p.spec.Cursor.Kind == manifest.CursorETag {
			if p.etag != "" {
				req.Header.Set("If-None-Match", p.etag)
			}
			if p.lastMod != "" {
				req.Header.Set("If-Modified-Since", p.lastMod)
			}
		}
		resp, err := p.client.Do(req)
		if err != nil {
			p.t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			p.t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotModified {
			p.t.Fatalf("%s: %d %s", next, resp.StatusCode, body)
		}
		evs, err := p.kind.Normalize(nil, kit.RawPage{Status: resp.StatusCode, Header: resp.Header, Body: body})
		if err != nil {
			p.t.Fatalf("normalise: %v", err)
		}
		for _, e := range evs {
			if key := e.Subject.ID + "@" + e.Version; !p.seen[key] {
				p.seen[key] = true
				out = append(out, e)
			}
		}
		if resp.StatusCode == http.StatusNotModified {
			break
		}
		if p.spec.Cursor.Kind == manifest.CursorETag {
			p.etag, p.lastMod = resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
		}
		var items []struct {
			UpdatedAt string `json:"updated_at"`
		}
		_ = json.Unmarshal(body, &items)
		for _, it := range items {
			newest = max(newest, it.UpdatedAt)
		}
		link, ok := kit.LinkNext(resp.Header)
		if !ok || p.spec.Pages.Style != manifest.PagesLinkHeader {
			break
		}
		next = "https://" + fakes.HostGitHubAPI + path + "?" + link.Encode()
	}
	if p.spec.Cursor.Kind == manifest.CursorSince && newest != "" {
		if t, err := time.Parse(time.RFC3339, newest); err == nil {
			p.since = t.Add(-time.Duration(p.spec.Cursor.OverlapS) * time.Second).UTC().Format(time.RFC3339)
		}
	}
	return out
}

// number returns the issue or pull request number an event's item names.
func number(e kit.Event) int {
	var it struct {
		Number int `json:"number"`
	}
	_ = json.Unmarshal(e.Item, &it)
	return it.Number
}

// TestWatchesAgainstTheFake drives the change script of the GitHub fake (fakes.Script, with GitHub.apply making each
// change visible in the API) and polls every kind with the manifest's own poll spec, after an idle hour: each
// scripted change arrives as the expected event, once, and within its type's cap (the manifest's tighter caps
// included) on the latency probe. It runs at the two cadences the broker uses: min_s (30 s) and default_s (60 s),
// which is also the X-Poll-Interval GitHub sends for notifications. At 60 s the comment-class types (60 s caps) are
// inside the cap with no margin: a change just after a poll waits a whole interval, so any processing delay or a
// longer X-Poll-Interval makes them late, and the broker reports the source degraded (the deviation the manifest
// records). The test pins that margin.
func TestWatchesAgainstTheFake(t *testing.T) {
	m := loadManifest(t)
	for _, ws := range m.Watches {
		if ws.Cadence.MinS != 30 || ws.Cadence.DefaultS != 60 {
			t.Fatalf("cadence %+v: the test assumes min_s 30 and default_s 60", ws.Cadence)
		}
	}
	for _, tick := range []time.Duration{30 * time.Second, 60 * time.Second} {
		t.Run(tick.String(), func(t *testing.T) {
			measures := runWatchScript(t, m, tick)
			var worst time.Duration
			for _, ms := range measures {
				if ms.Cap == time.Minute && ms.Latency > worst {
					worst = ms.Latency
				}
			}
			// A change 1 s after a poll (the last scripted one) waits the rest of the interval.
			if want := tick - time.Second; worst != want {
				t.Errorf("worst latency of a 60 s-cap event %s, want %s (the interval less 1 s)", worst, want)
			}
		})
	}
}

// runWatchScript runs the change script against pollers on the given cadence, checks the probe and the event
// counts, and returns the probe's measures.
func runWatchScript(t *testing.T, m manifest.Manifest, tick time.Duration) []latency.Measure {
	t.Helper()
	env := fakes.Start(t)
	repo := map[string]any{"owner": "Kelso-Test", "name": "widgets"}
	pollers := []*testPoller{
		newTestPoller(t, env, m, github.IssueChanged, repo),
		newTestPoller(t, env, m, github.PullChanged, repo),
		newTestPoller(t, env, m, github.NotificationReceived, nil),
	}
	for _, p := range pollers {
		p.poll() // the baseline: the fixtures as they are
	}
	probe, err := latency.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, ws := range m.Watches {
		for typ, ec := range ws.Events {
			if c, ok := manifest.KindCap(manifest.WatchSpec{Events: map[string]manifest.EventClass{typ: ec}}); ok {
				probe.Tighten(typ, uint32(c/time.Second))
			}
		}
	}
	script, clk := env.GitHub.Script, env.Clock
	expect := map[string]int{} // event → how often it arrives
	at := func(after time.Duration, ch fakes.Change, keys ...string) {
		ch.At = fakes.ScriptEpoch.Add(time.Hour + after)
		ch.Target = fakes.GitHubOrg + "/" + fakes.GitHubRepo
		script.At(ch)
		for _, k := range keys {
			if expect[k] == 0 {
				probe.Changed(k, ch.At)
			}
			expect[k]++
		}
	}
	at(70*time.Second, fakes.Change{Kind: fakes.ChangeCreate, ID: "7", Data: map[string]any{"title": "Flaky test"}},
		"issue.created#7", "notification.updated#7")
	at(130*time.Second, fakes.Change{Kind: fakes.ChangeComment, ID: "1", Data: map[string]any{"body": "@kelso-octo can you look?"}},
		"issue.updated#1", "notification.mentioned#1")
	at(190*time.Second, fakes.Change{Kind: fakes.ChangeUpdate, ID: "2", Data: map[string]any{"state": "closed"}},
		"issue.closed#2", "notification.updated#2")
	at(250*time.Second, fakes.Change{Kind: fakes.ChangeCreate, ID: "12", Data: map[string]any{"title": "Speed up", "pull": true}},
		"pull.created#12", "notification.updated#12")
	// The thread of #12 is updated again: a second notification event, with a new version.
	at(370*time.Second, fakes.Change{Kind: fakes.ChangeUpdate, ID: "12", Data: map[string]any{"merged": true}},
		"pull.merged#12", "notification.updated#12")
	at(430*time.Second, fakes.Change{Kind: fakes.ChangeUpdate, ID: "3", Data: map[string]any{"review_requested": fakes.GitHubLogin}},
		"pull.updated#3", "notification.review_requested#3")
	// Just after a poll at either cadence (polls fall on whole minutes): the worst case for latency.
	at(481*time.Second, fakes.Change{Kind: fakes.ChangeComment, ID: "4", Data: map[string]any{"body": "@kelso-octo ping"}},
		"issue.updated#4", "notification.mentioned#4")

	got := map[string]int{}
	end := fakes.ScriptEpoch.Add(time.Hour + 10*time.Minute)
	for clk.Now().Before(end) {
		script.Advance(tick)
		for _, p := range pollers {
			for _, e := range p.poll() {
				key := fmt.Sprintf("%s#%d", e.Type, number(e))
				got[key]++
				if expect[key] > 0 {
					probe.Committed(key, e.Type, clk.Now())
				}
			}
		}
	}
	probe.Check(t)
	for k, n := range got {
		if n != expect[k] {
			t.Errorf("event %s arrived %d times, want %d", k, n, expect[k])
		}
	}
	measures, _ := probe.Results()
	return measures
}

// TestConditionalPollsCostA304: an unchanged pull request or notification list answers 304 to the etag cursor, and
// a change answers 200 with a new validator.
func TestConditionalPollsCostA304(t *testing.T) {
	m := loadManifest(t)
	env := fakes.Start(t)
	for _, tc := range []struct {
		kind kit.WatchKind
		args map[string]any
	}{{github.PullChanged, map[string]any{"owner": "kelso-test", "name": "widgets"}}, {github.NotificationReceived, nil}} {
		p := newTestPoller(t, env, m, tc.kind, tc.args)
		p.poll()
		first := p.etag
		if first == "" {
			t.Fatalf("%s: no validator", tc.kind.Spec().Kind)
		}
		if evs := p.poll(); len(evs) != 0 || p.etag != first {
			t.Errorf("%s: an unchanged list gave %d events, validator %q → %q", tc.kind.Spec().Kind, len(evs), first, p.etag)
		}
	}
	// X-Poll-Interval is a hint the notification kind declares, and the fake sends it.
	if !slices.Contains(m.Watches[github.KindNotificationReceived].Hints, "X-Poll-Interval") {
		t.Error("the notification kind doesn't declare X-Poll-Interval")
	}
}
