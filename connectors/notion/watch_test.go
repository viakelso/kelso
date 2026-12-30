package notion_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/schemas"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/watch"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/pollspec"
)

// TestWatchLint: the manifest's watch section passes the manifest lint (the poll is a read_post route of its op
// inside the fence, the item pointers are the op's identity, the classes and the rate group's budget hold), and the
// kind's cap is the document class's.
func TestWatchLint(t *testing.T) {
	m := loadManifest(t)
	if fs := manifest.Lint(m); len(fs) != 0 {
		t.Fatalf("%v", fs)
	}
	w, ok := m.Watches[notion.KindPageChanged]
	if !ok {
		t.Fatal("no notion.page.changed")
	}
	c, ok := manifest.KindCap(w)
	if !ok || c != 900*time.Second {
		t.Fatalf("cap %v, want 900 s", c)
	}
	g := m.RateGroups[w.RateGroup]
	need := float64(g.SourcesAtCap) * float64(w.RequestsPerPoll) / c.Seconds()
	if budget := g.PollShare * g.RPS; need > budget || !manifest.SourcesAtCapFits(m, w.RateGroup) {
		t.Fatalf("%d sources need %.2f requests/s, the poll share is %.2f", g.SourcesAtCap, need, budget)
	}
	if w.Deletions {
		t.Error("search lists no page in the trash; the kind must not claim deletions")
	}
	if w.Cursor.Order != manifest.OrderDescending || w.Cursor.StartS < 1 || w.Pages.Style != manifest.PagesCursor {
		t.Errorf("cursor %+v pages %+v: a descending since listing with start_s, paged by next_cursor", w.Cursor, w.Pages)
	}
}

// TestWatchSpecs: the registered Go watch kinds equal the manifest's (kind, op, item type, event types), every event
// type is in the latency vocabulary, and the kind's op declares the item type the kind's noun names.
func TestWatchSpecs(t *testing.T) {
	m := loadManifest(t)
	if ws := notion.Connector().Watches; len(ws) != 1 || ws[0] != notion.Watches()[0] {
		t.Fatalf("registered kinds %v", ws)
	}
	var vocab struct {
		EventTypes map[string]string `json:"event_types"`
	}
	if err := json.Unmarshal(schemas.LatencyClasses, &vocab); err != nil {
		t.Fatal(err)
	}
	for _, w := range notion.Watches() {
		s := w.Spec()
		ms, ok := m.Watches[s.Kind]
		if !ok || len(m.Watches) != 1 {
			t.Fatalf("%s: manifest watches %v", s.Kind, m.Watches)
		}
		if s.Op != ms.Op || s.Item != manifest.ItemType(s.Kind) {
			t.Errorf("%s: op %s item %s; manifest op %s", s.Kind, s.Op, s.Item, ms.Op)
		}
		if want := slices.Sorted(maps.Keys(ms.Events)); !slices.Equal(slices.Sorted(slices.Values(s.Events)), want) {
			t.Errorf("%s: events %v, manifest %v", s.Kind, s.Events, want)
		}
		for e, c := range ms.Events {
			if vocab.EventTypes[e] != c.Class {
				t.Errorf("%s: %s is %s, the vocabulary says %q", s.Kind, e, c.Class, vocab.EventTypes[e])
			}
		}
		var schema map[string]any
		if err := json.Unmarshal(s.Args, &schema); err != nil || schema["type"] != "object" {
			t.Errorf("%s: args schema %s", s.Kind, s.Args)
		}
	}
}

// TestPollBody: the poll body holds no {args.*} placeholder (the kind takes none) and {cursor.page} only as the
// whole start_cursor value, which the broker leaves out of the first page's body.
func TestPollBody(t *testing.T) {
	w := loadManifest(t).Watches[notion.KindPageChanged]
	var body map[string]any
	if err := json.Unmarshal(w.Request.Body, &body); err != nil {
		t.Fatal(err)
	}
	if body["start_cursor"] != "{cursor.page}" || strings.Count(string(w.Request.Body), "{") != 4 {
		t.Fatalf("body %s", w.Request.Body)
	}
	if strings.Contains(string(w.Request.Body), "{args.") {
		t.Fatal("the poll takes no arguments")
	}
}

// TestCanonicalize: the kind takes no arguments; the canonical form is the empty object, idempotently.
func TestCanonicalize(t *testing.T) {
	w := notion.PageChanged{}
	got, err := w.Canonicalize(nil, map[string]any{})
	if err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
	if again, err := w.Canonicalize(nil, got); err != nil || len(again) != 0 {
		t.Fatalf("not idempotent: %v %v", again, err)
	}
	for _, args := range []map[string]any{{"database": fakes.NotionDBTasks}, {"page": "x"}} {
		if _, err := w.Canonicalize(nil, args); errClass(err) != "invalid_input" {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func rawPage(t *testing.T, file string) kit.RawPage {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "pages", file))
	if err != nil {
		t.Fatal(err)
	}
	return kit.RawPage{Status: 200, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: b}
}

// TestNormalizeGolden runs the normaliser on a fixture search page (testdata/pages/search.json) against golden
// events (testdata/events/search.golden): a created page (creation time = last edit time), an updated one, a page in
// the trash (an update with archived set, never an invented deletion), a property type the projection doesn't read
// (kept with its name and type), a database skipped, an item without a valid id or edit time and a non-object marked unusable, an
// actor id that isn't an id dropped, and the events oldest first although the search answers newest first.
func TestNormalizeGolden(t *testing.T) {
	evs, err := notion.PageChanged{}.Normalize(nil, rawPage(t, "search.json"))
	if err != nil {
		t.Fatal(err)
	}
	evs, lost := conformance.Usable(t, evs)
	if lost != 3 {
		t.Errorf("%d unusable items, want 3", lost)
	}
	testkit.GoldenJSON(t, "events/search", evs)
	var types []string
	for _, e := range evs {
		types = append(types, e.Type)
	}
	if !slices.Equal(types, []string{"page.updated", "page.updated", "page.created"}) {
		t.Errorf("types %v", types)
	}
}

// TestNormalizeFailures: a non-2xx page fails like a call (classified, quoting nothing from the page), a page that
// is not JSON is an upstream error, and an empty search answers no events.
func TestNormalizeFailures(t *testing.T) {
	w := notion.PageChanged{}
	body := []byte(`{"object":"error","status":429,"code":"rate_limited","message":"` + fakes.NotionToken + `"}`)
	if _, err := w.Normalize(nil, kit.RawPage{Status: 429, Body: body}); errClass(err) != "rate_limited" || strings.Contains(err.Error(), fakes.NotionToken) {
		t.Errorf("429 page: %v", err)
	}
	unauth := []byte(`{"object":"error","status":401,"code":"unauthorized","message":"` + fakes.NotionToken + `"}`)
	if _, err := w.Normalize(nil, kit.RawPage{Status: 401, Body: unauth}); errClass(err) != "auth_invalid" || strings.Contains(err.Error(), fakes.NotionToken) {
		t.Errorf("401 page: %v", err)
	}
	if _, err := w.Normalize(nil, kit.RawPage{Status: 200, Body: []byte(`<html>`)}); errClass(err) != "upstream_error" {
		t.Errorf("html page: %v", err)
	}
	if evs, err := w.Normalize(nil, kit.RawPage{Status: 200, Body: []byte(`{"object":"list","results":[]}`)}); err != nil || len(evs) != 0 {
		t.Errorf("empty page: %v %v", evs, err)
	}
}

// FuzzNormalize: any page normalises without panicking; every event is a page event with a canonical id, a valid
// edit time as its version, and JSON as its item.
func FuzzNormalize(f *testing.F) {
	b, err := os.ReadFile(filepath.Join("testdata", "pages", "search.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(200, b)
	f.Add(200, []byte(`{"results":[{"object":"page","id":"7a5c0000-0000-4000-8000-000000000001","last_edited_time":"2026-01-15T09:40:00Z","properties":{"x":{"type":"title","title":null}}}]}`))
	f.Add(400, []byte(`{"object":"error"}`))
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		evs, err := notion.PageChanged{}.Normalize(nil, kit.RawPage{Status: status, Body: body})
		if err != nil {
			return
		}
		evs, _ = conformance.Usable(t, evs)
		for _, e := range evs {
			if _, err := notion.CanonicalID(nil, e.Subject.ID); err != nil || e.Subject.Type != notion.ItemPage {
				t.Fatalf("subject %+v", e.Subject)
			}
			if _, err := time.Parse(time.RFC3339Nano, e.Version); err != nil || !json.Valid(e.Item) {
				t.Fatalf("event %+v", e)
			}
			if e.Type != notion.EventCreated && e.Type != notion.EventUpdated {
				t.Fatalf("type %s", e.Type)
			}
		}
	})
}

// fakeDoer sends a poll's requests to the Notion fake as the broker does: the credential and the manifest's fixed
// headers on every request.
type fakeDoer struct {
	t   *testing.T
	env *fakes.Env
	m   manifest.Manifest
}

func (d fakeDoer) Do(ctx context.Context, r pollspec.Request) (pollspec.Response, error) {
	u := "https://" + fakes.HostNotion + "/v1" + r.Path
	if r.Query != "" {
		u += "?" + r.Query
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u, bytes.NewReader(r.Body))
	if err != nil {
		return pollspec.Response{}, err
	}
	for k, vs := range r.Header {
		req.Header[k] = vs
	}
	for _, kv := range manifest.FixedHeaderList(d.m.Headers) {
		req.Header.Set(kv[0], kv[1])
	}
	req.Header.Set("Authorization", "Bearer "+fakes.NotionToken)
	resp, err := d.env.Client().Do(req)
	if err != nil {
		return pollspec.Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return pollspec.Response{}, err
	}
	return pollspec.Response{Status: resp.StatusCode, Header: resp.Header, Body: b, URL: u}, nil
}

// source is a poll source as the broker keeps it: the cursor and the seen-set.
type source struct {
	cur  pollspec.Cursor
	seen *pollspec.Seen
	gap  bool
	init bool
}

// poll runs one poll of the manifest's notion.page.changed with the broker's poll executor (pkg/pollspec) against
// the fake, and normalises its pages.
func poll(t *testing.T, env *fakes.Env, src *source) []kit.Event {
	t.Helper()
	m := loadManifest(t)
	spec := m.Watches[notion.KindPageChanged]
	if !src.init {
		src.cur, src.seen, src.init = pollspec.Start(spec), pollspec.NewSeen(0), true
	}
	pl := pollspec.ForSpec(spec)
	pl.Args, pl.Cursor, pl.Seen, pl.Now = map[string]any{}, src.cur, src.seen, env.Clock.Now()
	res, err := pollspec.Run(t.Context(), fakeDoer{t: t, env: env, m: m}, pl)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	src.cur, src.gap = res.Cursor, src.gap || res.Gap
	src.seen.Add(res.Items...)
	var evs []kit.Event
	for _, p := range res.Pages {
		got, err := notion.PageChanged{}.Normalize(nil, kit.RawPage{Status: res.Status, Header: res.Header, Body: p})
		if err != nil {
			t.Fatalf("normalise: %v (%s)", err, p)
		}
		evs = append(evs, got...)
	}
	slices.SortStableFunc(evs, func(a, b kit.Event) int { return a.Time.Compare(b.Time) })
	return evs
}

// TestPollsAgainstTheScript drives the fake's change script and polls it with the broker's poll executor: the first
// poll starts at now minus start_s, so the pages edited before are not replayed; each scripted change arrives once
// as the expected event, oldest first; a comment moves no page and gives no event; a page moved to the trash leaves
// the search, so no deletion is invented; the minute overlap re-reads without duplicates; every request carried the
// fixed version header, and no first page carried a null start_cursor (the fake refuses both).
func TestPollsAgainstTheScript(t *testing.T) {
	env := fakes.Start(t)
	s := env.Notion.Script
	at := func(d time.Duration, k fakes.ChangeKind, id string, data map[string]any) fakes.Change {
		return fakes.Change{At: fakes.ScriptEpoch.Add(d), Kind: k, Target: fakes.NotionDBTasks, ID: id, Data: data}
	}
	s.At(
		at(2*time.Minute, fakes.ChangeCreate, "new", map[string]any{"title": "Scripted task", "status": "Not started"}),
		at(4*time.Minute, fakes.ChangeUpdate, fakes.NotionTask1, map[string]any{"status": "Done"}),
		at(6*time.Minute, fakes.ChangeComment, fakes.NotionTask3, map[string]any{"body": "looks good"}),
		at(8*time.Minute, fakes.ChangeUpdate, "new", map[string]any{"title": "Scripted task, renamed"}),
		at(9*time.Minute, fakes.ChangeDelete, fakes.NotionTask2, nil),
	)
	src := &source{}
	var got []string
	for range 12 {
		s.Advance(time.Minute)
		for _, e := range poll(t, env, src) {
			got = append(got, e.Type+" "+e.Subject.Title)
		}
	}
	want := []string{"page.created Scripted task", "page.updated Fix login", "page.updated Scripted task, renamed"}
	if !slices.Equal(got, want) {
		t.Errorf("events %q, want %q", got, want)
	}
	if src.gap {
		t.Error("a poll reported a gap")
	}
	if evs := poll(t, env, src); len(evs) != 0 {
		t.Errorf("after the cursor: %v", evs)
	}
	for _, r := range env.Requests(fakes.HostNotion) {
		if r.Header.Get("Notion-Version") != fakes.NotionVersion {
			t.Fatalf("a poll without the version header: %s %s", r.Method, r.Path)
		}
	}
}

// TestPollBurst: more edits within the overlap than a page all arrive through the body paging, and a burst beyond
// pages.max pages is reported as a gap, never skipped silently.
func TestPollBurst(t *testing.T) {
	env := fakes.Start(t)
	s := env.Notion.Script
	var changes []fakes.Change
	for i := range 230 {
		changes = append(changes, fakes.Change{At: fakes.ScriptEpoch.Add(2 * time.Minute), Kind: fakes.ChangeCreate,
			Target: fakes.NotionDBTasks, ID: "bulk" + itoaT(i)})
	}
	s.At(changes...)
	src := &source{}
	s.Advance(time.Minute)
	poll(t, env, src) // starts the cursor
	s.Advance(2 * time.Minute)
	if evs := poll(t, env, src); len(evs) != 230 || src.gap {
		t.Fatalf("burst: %d events, gap %v", len(evs), src.gap)
	}
	more := make([]fakes.Change, 0, 600)
	for i := range 600 {
		more = append(more, fakes.Change{At: fakes.ScriptEpoch.Add(5 * time.Minute), Kind: fakes.ChangeCreate,
			Target: fakes.NotionDBTasks, ID: "wave" + itoaT(i)})
	}
	s.At(more...)
	s.Advance(3 * time.Minute)
	if evs := poll(t, env, src); len(evs) != 500 || !src.gap {
		t.Fatalf("over pages.max: %d events, gap %v", len(evs), src.gap)
	}
}

func itoaT(i int) string {
	return string(rune('0'+i/100%10)) + string(rune('0'+i/10%10)) + string(rune('0'+i%10))
}

// TestGenericWatchConformance runs notion.page.changed's poll spec (descending since, start_s, body paging through
// {cursor.page}) through the generic watch conformance against the fake, at the slowest pace the document cap
// allows: each scripted page creation and edit arrives once within the cap; a comment, which doesn't move a page's
// edit time, and a page moved to the trash give no event; no request leaves the fence or the read routes, and every
// poll carries the fixed version header (the fake refuses one without it).
func TestGenericWatchConformance(t *testing.T) {
	env := fakes.Start(t)
	s := env.Notion.Script
	t0 := s.Clock().Now()
	const newPage = "c0f00000-0000-4000-8000-000000000001"
	ch := func(d time.Duration, k fakes.ChangeKind, id string, data map[string]any) fakes.Change {
		return fakes.Change{At: t0.Add(d), Kind: k, Target: fakes.NotionDBTasks, ID: id, Data: data}
	}
	changes := []fakes.Change{
		ch(2*time.Minute, fakes.ChangeCreate, "conf-new", map[string]any{"title": "Created in the run", "id": newPage}),
		ch(5*time.Minute, fakes.ChangeUpdate, fakes.NotionTask1, map[string]any{"status": "Done"}),
		ch(7*time.Minute, fakes.ChangeComment, fakes.NotionTask3, map[string]any{"body": "no event"}),
		ch(20*time.Minute, fakes.ChangeUpdate, "conf-new", map[string]any{"title": "Renamed in the run"}),
		ch(31*time.Minute, fakes.ChangeDelete, fakes.NotionTask2, nil),
	}
	// A created page's id is fixed by the change (Data["id"]), so the expected events name it before the run.
	ids := map[string]string{"conf-new": newPage}
	created := map[string]bool{}
	rep := watch.Run(t, watch.Case{Manifest: loadManifest(t), Kind: notion.KindPageChanged, Args: map[string]any{},
		Client: env.Client(), Header: map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.NotionToken}}},
		Script: s, Changes: changes, Prime: true,
		Expect: func(c fakes.Change) (watch.Event, bool) {
			id := c.ID
			if v, ok := ids[id]; ok {
				id = v
			}
			switch c.Kind {
			case fakes.ChangeCreate:
				created[id] = true
				return watch.Event{Type: notion.EventCreated, ID: id}, true
			case fakes.ChangeUpdate:
				return watch.Event{Type: notion.EventUpdated, ID: id}, true
			}
			return watch.Event{}, false
		},
		Normalize: func(_ string, p watch.RawPage) ([]watch.Event, error) {
			evs, err := notion.PageChanged{}.Normalize(nil, kit.RawPage{Status: p.Status, Header: p.Header, Body: p.Body})
			if err != nil {
				return nil, err
			}
			out := make([]watch.Event, 0, len(evs))
			for _, e := range evs {
				out = append(out, watch.Event{Type: e.Type, ID: e.Subject.ID})
			}
			return out, nil
		}})
	if rep.Gaps != 0 || rep.Failures != 0 || rep.Events != 3 || len(created) != 1 {
		t.Fatalf("report %+v", rep)
	}
	for _, r := range env.Requests(fakes.HostNotion) {
		if r.Header.Get("Notion-Version") != fakes.NotionVersion {
			t.Fatalf("a poll without the version header: %s %s", r.Method, r.Path)
		}
	}
}
