package github_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"pgregory.net/rapid"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
)

// kindOf returns a watch kind of the connector by name.
func kindOf(t testing.TB, name string) kit.WatchKind {
	t.Helper()
	for _, w := range github.Connector().Watches {
		if w.Spec().Kind == name {
			return w
		}
	}
	t.Fatalf("no watch kind %s", name)
	return nil
}

// opOf returns an op of the connector by id@version.
func opOf(t testing.TB, ref string) kit.AnyOp {
	t.Helper()
	for _, op := range github.Ops() {
		d := op.Definition()
		if d.ID+"@1" == ref && d.Version == 1 {
			return op
		}
	}
	t.Fatalf("no op %s", ref)
	return nil
}

// TestWatchKindsMatchTheManifest: the Go kinds are exactly the manifest's watches, each with its read op, its item
// type (the op's identity type and the kind's noun) and its event types; the argument schema compiles.
func TestWatchKindsMatchTheManifest(t *testing.T) {
	m := loadManifest(t)
	var goKinds []string
	for _, w := range github.Connector().Watches {
		s := w.Spec()
		goKinds = append(goKinds, s.Kind)
		ws, ok := m.Watches[s.Kind]
		if !ok {
			t.Errorf("%s: not in the manifest", s.Kind)
			continue
		}
		if s.Op != ws.Op {
			t.Errorf("%s: op %s, manifest %s", s.Kind, s.Op, ws.Op)
		}
		var mo *manifest.Op
		for i := range m.Ops {
			if manifest.OpRef(m.Ops[i]) == ws.Op {
				mo = &m.Ops[i]
			}
		}
		if mo == nil || mo.Identity == nil || mo.Identity.Type != s.Item || manifest.ItemType(s.Kind) != s.Item ||
			mo.Identity.ID != ws.Item.ID {
			t.Errorf("%s: item %s, op identity %+v", s.Kind, s.Item, mo)
		}
		if want := slices.Sorted(maps.Keys(ws.Events)); !slices.Equal(s.Events, want) {
			t.Errorf("%s: events %v, manifest %v", s.Kind, s.Events, want)
		}
		for _, e := range s.Events {
			if _, err := latency.ClassOf(e); err != nil {
				t.Errorf("%s: event type %s: %v", s.Kind, e, err)
			}
		}
		if ws.Deletions {
			t.Errorf("%s: GitHub's listings report no deletions", s.Kind)
		}
		c := jsonschema.NewCompiler()
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(s.Args))
		if err == nil {
			err = c.AddResource("args.json", doc)
		}
		if err == nil {
			_, err = c.Compile("args.json")
		}
		if err != nil {
			t.Errorf("%s: args schema: %v", s.Kind, err)
		}
	}
	if want := slices.Sorted(maps.Keys(m.Watches)); !slices.Equal(goKinds, want) {
		t.Errorf("Go kinds %v, manifest %v (same order expected)", goKinds, want)
	}
}

// TestWatchCanonicalize: repository arguments canonicalise to lower case, so Acme/API and acme/api share one source;
// anything but a valid owner and name is refused with invalid_input; notifications take no arguments.
func TestWatchCanonicalize(t *testing.T) {
	for _, kind := range []string{github.KindIssueChanged, github.KindPullChanged} {
		w := kindOf(t, kind)
		got, err := w.Canonicalize(nil, map[string]any{"owner": "Kelso-Test", "name": "Widgets"})
		if err != nil || !maps.Equal(got, map[string]any{"owner": "kelso-test", "name": "widgets"}) {
			t.Errorf("%s: %v, %v", kind, got, err)
		}
		for _, bad := range []map[string]any{
			nil, {}, {"owner": "kelso-test"}, {"owner": "kelso-test", "name": "widgets", "state": "open"},
			{"owner": "kelso-test", "name": 3}, {"owner": "..", "name": "widgets"}, {"owner": "kelso-test", "name": ".."},
			{"owner": "kelso-test", "name": "a/b"}, {"owner": "-x", "name": "widgets"}, {"owner": "kelso-test", "name": ""},
		} {
			_, err := w.Canonicalize(nil, bad)
			var ce *kit.CallError
			if !errors.As(err, &ce) || ce.Code != problem.InvalidInput {
				t.Errorf("%s: %v → %v, want invalid_input", kind, bad, err)
			}
		}
	}
	w := kindOf(t, github.KindNotificationReceived)
	if got, err := w.Canonicalize(nil, nil); err != nil || len(got) != 0 || got == nil {
		t.Errorf("notifications: %v, %v", got, err)
	}
	if _, err := w.Canonicalize(nil, map[string]any{"participating": true}); err == nil {
		t.Error("notifications took an argument")
	}
}

// TestWatchArgsDescribeTheOp: a repository kind's canonical arguments are a valid input of its read op, idempotent,
// and give the op's canonical targets, so the gateway can build the watch's request descriptor from them and a
// policy rule on the repository applies to the watch as to a call.
func TestWatchArgsDescribeTheOp(t *testing.T) {
	m := loadManifest(t)
	for _, kind := range []string{github.KindIssueChanged, github.KindPullChanged} {
		w := kindOf(t, kind)
		op := opOf(t, w.Spec().Op)
		rapid.Check(t, func(rt *rapid.T) {
			owner := rapid.StringMatching(`[A-Za-z0-9][A-Za-z0-9-]{0,10}`).Draw(rt, "owner")
			name := rapid.StringMatching(`[A-Za-z0-9_][A-Za-z0-9._-]{0,10}`).Draw(rt, "name")
			c, err := w.Canonicalize(nil, map[string]any{"owner": owner, "name": name})
			if err != nil {
				rt.Fatalf("%s/%s: %v", owner, name, err)
			}
			again, err := w.Canonicalize(nil, c)
			if err != nil || !maps.Equal(again, c) {
				rt.Fatalf("not idempotent: %v → %v (%v)", c, again, err)
			}
			in, _ := json.Marshal(c)
			d, err := op.Describe(newStub(t, m, op.Definition().ID, nil), in)
			if err != nil {
				rt.Fatalf("%s rejects the canonical args %s: %v", op.Definition().ID, in, err)
			}
			if want := strings.ToLower(owner + "/" + name); !slices.Equal(d.Targets["repo"], []string{want}) {
				rt.Fatalf("targets %v, want repo %s", d.Targets, want)
			}
		})
	}
}

// TestNormalizeGolden: each kind's normaliser on a fixture page (testdata/watch/<page>.json) gives the events in
// testdata/watch/<kind>.golden: every event type of the kind, an unknown notification reason kept in changes, pull
// requests skipped by the issue kind, and unusable items (no id, bad time, no repository, wrong shape) marked so.
func TestNormalizeGolden(t *testing.T) {
	m := loadManifest(t)
	unusable := map[string]int{github.KindIssueChanged: 5, github.KindPullChanged: 1, github.KindNotificationReceived: 2}
	for kind, page := range map[string]string{
		github.KindIssueChanged:         "issues",
		github.KindPullChanged:          "pulls",
		github.KindNotificationReceived: "notifications",
	} {
		t.Run(kind, func(t *testing.T) {
			w := kindOf(t, kind)
			body, err := os.ReadFile(filepath.Join("testdata", "watch", page+".json"))
			if err != nil {
				t.Fatal(err)
			}
			evs, err := w.Normalize(nil, kit.RawPage{Status: 200, Body: body})
			if err != nil {
				t.Fatal(err)
			}
			evs, lost := conformance.Usable(t, evs)
			if lost != unusable[kind] {
				t.Errorf("%d unusable items, want %d", lost, unusable[kind])
			}
			seen := map[string]bool{}
			for _, e := range evs {
				seen[e.Type] = true
			}
			for _, typ := range w.Spec().Events {
				if !seen[typ] {
					t.Errorf("the fixture page has no %s event", typ)
				}
			}
			checkEvents(t, m, w, body, evs)
			testkit.GoldenJSON(t, filepath.Join("watch", kind), evs)
		})
	}
}

// checkEvents checks what every event of a kind must satisfy: a declared type, ascending times, a subject of the
// kind's item type whose id is the item's identity id (in the event's item and in the raw page), a version, an
// item in the op's output shape that names its repository, and an event id the gateway can derive.
func checkEvents(t testing.TB, m manifest.Manifest, w kit.WatchKind, page []byte, evs []kit.Event) {
	t.Helper()
	s := w.Spec()
	ws := m.Watches[s.Kind]
	rawIDs, _ := manifest.ItemIDs(page, ws.Item.List, ws.Item.ID)
	for i, e := range evs {
		if !slices.Contains(s.Events, e.Type) {
			t.Errorf("event %d: type %s not declared", i, e.Type)
		}
		if i > 0 && e.Time.Before(evs[i-1].Time) {
			t.Errorf("event %d: out of change order", i)
		}
		if e.Subject.Type != s.Item || e.Subject.ID == "" || !ws.VersionShown(e.Version, e.Subject.ID) || e.Deleted {
			t.Errorf("event %d: subject %+v version %q deleted %v", i, e.Subject, e.Version, e.Deleted)
		}
		ids, err := manifest.ItemIDs(e.Item, "", ws.Item.ID)
		if err != nil || len(ids) != 1 || ids[0] != e.Subject.ID {
			t.Errorf("event %d: item ids %v (%v), subject %s", i, ids, err, e.Subject.ID)
		}
		if !slices.Contains(rawIDs, e.Subject.ID) {
			t.Errorf("event %d: subject %s is not an item of the page", i, e.Subject.ID)
		}
		var item struct {
			Repo string `json:"repo"`
		}
		if json.Unmarshal(e.Item, &item) != nil || item.Repo == "" || item.Repo != strings.ToLower(item.Repo) {
			t.Errorf("event %d: item repo %q", i, item.Repo)
		}
		if _, err := eventref.EventID(eventref.Item{Connection: "con_test", Type: e.Subject.Type, ID: e.Subject.ID, Version: e.Version}); err != nil {
			t.Errorf("event %d: event id: %v", i, err)
		}
	}
}

// TestNormalizeStatusesAndShapes: a 304 has no events; another status, a body that isn't a JSON array, trailing
// data and an oversized page are refused; an empty array has no events.
func TestNormalizeStatusesAndShapes(t *testing.T) {
	for _, w := range github.Connector().Watches {
		if evs, err := w.Normalize(nil, kit.RawPage{Status: 304}); err != nil || len(evs) != 0 {
			t.Errorf("%s: 304 → %v, %v", w.Spec().Kind, evs, err)
		}
		if evs, err := w.Normalize(nil, kit.RawPage{Status: 200, Body: []byte(" [ ] \n")}); err != nil || len(evs) != 0 {
			t.Errorf("%s: [] → %v, %v", w.Spec().Kind, evs, err)
		}
		for _, p := range []kit.RawPage{
			{Status: 500, Body: []byte(`[]`)}, {Status: 200, Body: []byte(`{"items":[]}`)}, {Status: 200, Body: []byte(`[] []`)},
			{Status: 200, Body: []byte(`null`)}, {Status: 200, Body: []byte(`[`)},
			{Status: 200, Body: []byte("[" + strings.Repeat("{},", 1000) + "{}]")},
		} {
			_, err := w.Normalize(nil, p)
			var se *kit.Error
			if !errors.As(err, &se) || se.Class != kit.ErrInvalidInput || strings.Contains(se.Message, string(p.Body)) {
				t.Errorf("%s: %d %.20q → %v", w.Spec().Kind, p.Status, p.Body, err)
			}
		}
	}
}

// FuzzNormalize: no page makes a normaliser panic, and every event it returns satisfies checkEvents.
func FuzzNormalize(f *testing.F) {
	for _, page := range []string{"issues", "pulls", "notifications"} {
		b, err := os.ReadFile(filepath.Join("testdata", "watch", page+".json"))
		if err != nil {
			f.Fatal(err)
		}
		for k := range uint8(3) {
			f.Add(k, b)
		}
	}
	f.Add(uint8(0), []byte(`[{"id":1,"number":1,"repository_url":"https://x/repos/a/b","updated_at":"2026-01-01T00:00:00+01:00","created_at":"2026-01-01T00:00:00Z"}]`))
	f.Add(uint8(2), []byte(`[{"id":"1","reason":"mention","updated_at":"2026-01-01T00:00:00Z","repository":{"full_name":"a/b"},"subject":{"url":"https://x/repos/a/b/pulls/007"}}]`))
	m := loadManifestF(f)
	kinds := github.Connector().Watches
	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		w := kinds[int(which)%len(kinds)]
		evs, err := w.Normalize(nil, kit.RawPage{Status: 200, Body: body})
		if err != nil {
			return
		}
		evs, _ = conformance.Usable(t, evs)
		checkEvents(t, m, w, body, evs)
	})
}
