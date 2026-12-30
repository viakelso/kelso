package linear_test

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/schemas"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/watch"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/pkg/manifest"
)

// TestWatchSpecs: the Go watch kinds equal the manifest's watches section (kind, op, item type, event types), every
// event type is in the latency vocabulary, and each kind's op declares the item type the kind's noun names.
func TestWatchSpecs(t *testing.T) {
	m := pendingManifest(t)
	var vocab struct {
		EventTypes map[string]string `json:"event_types"`
	}
	if err := json.Unmarshal(schemas.LatencyClasses, &vocab); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, w := range linear.Watches() {
		s := w.Spec()
		got[s.Kind] = true
		ms, ok := m.Watches[s.Kind]
		if !ok {
			t.Errorf("%s: not in the manifest", s.Kind)
			continue
		}
		if s.Op != ms.Op || s.Item != manifest.ItemType(s.Kind) {
			t.Errorf("%s: op %s item %s; manifest op %s", s.Kind, s.Op, s.Item, ms.Op)
		}
		if want := slices.Sorted(maps.Keys(ms.Events)); !slices.Equal(slices.Sorted(slices.Values(s.Events)), want) {
			t.Errorf("%s: events %v, manifest %v", s.Kind, s.Events, want)
		}
		for _, e := range s.Events {
			if vocab.EventTypes[e] == "" {
				t.Errorf("%s: event type %s is not in the vocabulary", s.Kind, e)
			}
		}
		var schema map[string]any
		if err := json.Unmarshal(s.Args, &schema); err != nil || schema["type"] != "object" {
			t.Errorf("%s: args schema %s", s.Kind, s.Args)
		}
	}
	for k := range m.Watches {
		if !got[k] {
			t.Errorf("manifest watch kind %s has no Go side", k)
		}
	}
}

// TestCanonicalize: a team watch takes one argument, the team key, in any case; the canonical form is upper case,
// and canonicalising again gives the same value. The notification watch takes none.
func TestCanonicalize(t *testing.T) {
	notif := kind("linear.notification.received")
	if got, err := notif.Canonicalize(nil, map[string]any{}); err != nil || len(got) != 0 {
		t.Errorf("notifications: %v %v", got, err)
	}
	for _, args := range []map[string]any{{"team": "ENG"}, {"user": fakes.LinearAlice}} {
		if _, err := notif.Canonicalize(nil, args); errClass(err) != "invalid_input" {
			t.Errorf("notifications took %v: %v", args, err)
		}
	}
	for _, w := range linear.Watches() {
		if w == notif {
			continue
		}
		for _, tc := range []struct {
			args map[string]any
			want string // "" means invalid_input
		}{
			{map[string]any{"team": "eng"}, "ENG"},
			{map[string]any{"team": "Ops2"}, "OPS2"},
			{map[string]any{"team": "ENG"}, "ENG"},
			{map[string]any{}, ""},
			{map[string]any{"team": 7}, ""},
			{map[string]any{"team": "ENG-1"}, ""},
			{map[string]any{"team": "2X"}, ""},
			{map[string]any{"team": strings.Repeat("A", 17)}, ""},
			{map[string]any{"team": "ENG", "state": "done"}, ""},
		} {
			got, err := w.Canonicalize(nil, tc.args)
			if tc.want == "" {
				if errClass(err) != "invalid_input" {
					t.Errorf("%s %v: %v %v, want invalid_input", w.Spec().Kind, tc.args, got, err)
				}
				continue
			}
			if err != nil || got["team"] != tc.want || len(got) != 1 {
				t.Errorf("%s %v: %v %v", w.Spec().Kind, tc.args, got, err)
				continue
			}
			if again, err := w.Canonicalize(nil, got); err != nil || again["team"] != tc.want {
				t.Errorf("%s: not idempotent on %v", w.Spec().Kind, got)
			}
		}
	}
}

func kind(name string) kit.WatchKind {
	for _, w := range linear.Watches() {
		if w.Spec().Kind == name {
			return w
		}
	}
	return nil
}

func page(t *testing.T, file string) kit.RawPage {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "pages", file))
	if err != nil {
		t.Fatal(err)
	}
	return kit.RawPage{Status: 200, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: b}
}

// TestNormalizeGolden runs each kind's normaliser on fixture pages (testdata/pages) against golden events
// (testdata/events): every event type of linear.issue.changed (created, updated, closed, reopened, deleted, a
// closed issue without a history entry of its version), a change without an event type of its own kept in
// changes (a cycle move, an SLA field), several changes at once, items it can't read marked unusable, and the events in
// change order; for linear.comment.created, one issue.commented per comment, with the creation time as its
// version; for linear.notification.received, a mention (by category, and by type without one), other categories
// with the category in changes (an unknown one kept), a notification not about an issue skipped, and marked unusable: one whose
// identifier's key is not its issue's team, a type that is not a type's shape, a bad time and a node that is not an
// object; an actor without a valid id and a reaction that is not an emoji name are dropped from the item.
func TestNormalizeGolden(t *testing.T) {
	for _, tc := range []struct {
		kind, file, golden string
		unusable           int
	}{
		{"linear.issue.changed", "issues.json", "events/issues", 3},
		{"linear.comment.created", "comments.json", "events/comments", 1},
		{"linear.notification.received", "notifications.json", "events/notifications", 4},
	} {
		evs, err := kind(tc.kind).Normalize(nil, page(t, tc.file))
		if err != nil {
			t.Fatalf("%s: %v", tc.kind, err)
		}
		evs, lost := conformance.Usable(t, evs)
		if lost != tc.unusable {
			t.Errorf("%s: %d unusable items, want %d", tc.kind, lost, tc.unusable)
		}
		testkit.GoldenJSON(t, tc.golden, evs)
	}
	evs, _ := kind("linear.issue.changed").Normalize(nil, page(t, "issues.json"))
	evs, _ = conformance.Usable(t, evs)
	var types []string
	for _, e := range evs {
		types = append(types, e.Type)
		if e.Deleted != (e.Type == "issue.deleted") {
			t.Errorf("%s: deleted %v", e.Type, e.Deleted)
		}
	}
	want := []string{"issue.created", "issue.updated", "issue.closed", "issue.reopened", "issue.deleted",
		"issue.updated", "issue.closed", "issue.updated"}
	if !slices.Equal(types, want) {
		t.Fatalf("types %v, want %v", types, want)
	}
	if c := evs[1].Changes; !slices.Equal(c, []string{"cycle"}) {
		t.Errorf("unknown change: %v", c)
	}
	if c := evs[5].Changes; !slices.Equal(c, []string{"assignee", "description", "due_date", "labels", "priority", "sla_started_at", "title"}) {
		t.Errorf("changes: %v", c)
	}
	evs, _ = kind("linear.notification.received").Normalize(nil, page(t, "notifications.json"))
	evs, _ = conformance.Usable(t, evs)
	var got []string
	for _, e := range evs {
		got = append(got, e.Type+":"+strings.Join(e.Changes, ","))
		if e.Deleted || e.Version == "" || e.Subject.Type != "linear.notification" {
			t.Errorf("notification event %+v", e)
		}
	}
	want = []string{"notification.mentioned:", "notification.mentioned:", "notification.updated:assignments",
		"notification.updated:some_new_category", "notification.updated:comments_and_replies",
		"notification.updated:reactions"}
	if !slices.Equal(got, want) {
		t.Errorf("notification events %v, want %v", got, want)
	}
	// The reaction's comment is attributed to its author, not to the guest who reacted.
	var reacted linear.Notification
	if err := json.Unmarshal(evs[5].Item, &reacted); err != nil || reacted.Comment == nil ||
		reacted.Comment.User != fakes.LinearAlice || evs[5].Actor == nil || evs[5].Actor.ID != fakes.LinearOutsider ||
		reacted.Creator != fakes.LinearBob {
		t.Errorf("reaction: %s, actor %+v", evs[5].Item, evs[5].Actor)
	}
	if evs[0].Actor != nil || strings.Contains(string(evs[0].Item), "tada") || strings.Contains(string(evs[0].Item), "Spoofed") {
		t.Errorf("an unchecked actor or emoji in %s", evs[0].Item)
	}
}

// TestNormalizeFailures: a page with GraphQL errors, a non-2xx page and a page that is not GraphQL fail like a call
// (classified), and quote nothing from the page.
func TestNormalizeFailures(t *testing.T) {
	w := kind("linear.issue.changed")
	if _, err := w.Normalize(nil, page(t, "ratelimited.json")); errClass(err) != "rate_limited" {
		t.Errorf("errors page: %v", err)
	}
	if _, err := w.Normalize(nil, kit.RawPage{Status: 401, Body: []byte(`{"secret":"` + fakes.LinearToken + `"}`)}); errClass(err) != "auth_invalid" ||
		strings.Contains(err.Error(), fakes.LinearToken) {
		t.Errorf("401 page: %v", err)
	}
	if _, err := w.Normalize(nil, kit.RawPage{Status: 200, Body: []byte(`<html>`)}); errClass(err) != "upstream_error" {
		t.Errorf("html page: %v", err)
	}
	if evs, err := w.Normalize(nil, kit.RawPage{Status: 200, Body: []byte(`{"data":{"issues":{"nodes":[]}}}`)}); err != nil || len(evs) != 0 {
		t.Errorf("empty page: %v %v", evs, err)
	}
}

// pending is a watch kind of the manifest with the fields the tests' hand-run poller reads.
type pending struct {
	spec   manifest.WatchSpec
	startS int    // cursor.start_s
	next   string // pages.next (style cursor, the token into {cursor.page})
	max    int    // pages.max
}

// pendingWatches returns the manifest's watch kinds.
func pendingWatches(t testing.TB) map[string]pending {
	t.Helper()
	out := map[string]pending{}
	for k, w := range loadManifest(t).Watches {
		p := pending{spec: w, startS: w.Cursor.StartS, next: w.Pages.Next, max: w.Pages.Max}
		if w.Pages.Style != manifest.PagesCursor || p.next == "" || p.max < 1 || p.startS < 1 {
			t.Fatalf("%s: pages %+v start_s %d", k, w.Pages, p.startS)
		}
		out[k] = p
	}
	return out
}

// pendingManifest is the Linear manifest, with its watches section and the kinds registered.
func pendingManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	m := loadManifest(t)
	if len(m.Watches) != 3 || !linear.WatchesEnabled || len(linear.Connector().Watches) != 3 {
		t.Fatal("the Linear watches are on: the manifest's watches section and the registered kinds")
	}
	return m
}

// TestPendingWatchesLint: the manifest with its watches section passes the manifest lint, so each
// poll query is one of the documents its op's route pins (watch_request_document) and the rate group's budget
// holds.
func TestPendingWatchesLint(t *testing.T) {
	if fs := manifest.Lint(pendingManifest(t)); len(fs) != 0 {
		t.Fatalf("%v", fs)
	}
}

// TestWatchDocuments: each poll body is one named query operation whose document holds no placeholder: {args.*}
// and {cursor.*} appear only as whole string values of variables (JSON escaping doesn't stop GraphQL injection
// inside the document text).
func TestWatchDocuments(t *testing.T) {
	for k, p := range pendingWatches(t) {
		var body struct {
			OperationName string            `json:"operationName"`
			Query         string            `json:"query"`
			Variables     map[string]string `json:"variables"`
		}
		dec := json.NewDecoder(bytes.NewReader(p.spec.Request.Body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		head := opHead.FindStringSubmatch(body.Query)
		if head == nil || head[1] != "query" || head[2] != body.OperationName || len(nameTok.FindAllString(body.Query, -1)) != 1 {
			t.Errorf("%s: not one query named %q", k, body.OperationName)
		}
		if strings.Contains(body.Query, "{args.") || strings.Contains(body.Query, "{cursor.") || strings.Contains(body.Query, `"`) {
			t.Errorf("%s: a placeholder or a string literal in the document", k)
		}
		for name, v := range body.Variables {
			if !wholePlaceholder.MatchString(v) || !strings.Contains(body.Query, "$"+name+":") {
				t.Errorf("%s: variable %s = %q", k, name, v)
			}
		}
	}
}

var wholePlaceholder = regexp.MustCompile(`^\{(args|cursor)\.[a-z_]+\}$`)

// source is a poll source as broker/internal/watch keeps it: a since cursor and the seen-set of the overlap.
type source struct {
	kind  string
	team  string
	since string // "" before the first poll
	seen  map[string]bool
	polls int // requests sent
}

// pollBody fills a watch kind's poll body from the manifest with the canonical arguments, the since cursor and
// the page token, as broker/internal/watch fills {args.*}, {cursor.since} and {cursor.page} (a missing page token is
// null; TestEmptyPageToken checks the omitted form too).
func pollBody(t *testing.T, p pending, args map[string]string, since, page string) []byte {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(p.spec.Request.Body, &body); err != nil {
		t.Fatal(err)
	}
	vars := body["variables"].(map[string]any)
	for k, v := range vars {
		s := v.(string)
		for a, val := range args {
			s = strings.ReplaceAll(s, "{args."+a+"}", val)
		}
		switch s {
		case "{cursor.since}":
			vars[k] = since
		case "{cursor.page}":
			vars[k] = nil
			if page != "" {
				vars[k] = page
			}
		default:
			vars[k] = s
		}
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// post sends a poll body to the fake and returns the raw page.
func post(t *testing.T, env *fakes.Env, body []byte) kit.RawPage {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), "POST", "https://"+fakes.HostLinear+"/graphql", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+fakes.LinearToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return kit.RawPage{Status: resp.StatusCode, Header: resp.Header, Body: b}
}

// poll runs one poll of a source as broker/internal/watch does: the first poll's since is now minus start_s (RFC 3339
// UTC, never null); pages follow the next token into {cursor.page} up to pages.max; the events are those of items not
// in the seen-set; the cursor becomes the newest timestamp seen minus the overlap.
func poll(t *testing.T, env *fakes.Env, src *source) []kit.Event {
	t.Helper()
	p := pendingWatches(t)[src.kind]
	if src.since == "" {
		src.since = env.Clock.Now().Add(-time.Duration(p.startS) * time.Second).UTC().Format(time.RFC3339Nano)
	}
	var evs []kit.Event
	newest := time.Time{}
	token := ""
	for range p.max {
		pg := post(t, env, pollBody(t, p, map[string]string{"team": src.team}, src.since, token))
		src.polls++
		got, err := kind(src.kind).Normalize(nil, pg)
		if err != nil {
			t.Fatalf("%s: %v (%s)", src.kind, err, pg.Body)
		}
		for _, e := range got {
			if key := e.Subject.ID + "@" + e.Version; !src.seen[key] {
				src.seen[key] = true
				evs = append(evs, e)
			}
		}
		var doc any
		if err := json.Unmarshal(pg.Body, &doc); err != nil {
			t.Fatal(err)
		}
		for _, v := range pointerAll(doc, p.spec.Cursor.From) {
			if ts, err := time.Parse(time.RFC3339Nano, v); err == nil && ts.After(newest) {
				newest = ts
			}
		}
		token = pointerString(doc, p.next)
		if token == "" {
			break
		}
	}
	if !newest.IsZero() {
		src.since = newest.Add(-time.Duration(p.spec.Cursor.OverlapS) * time.Second).UTC().Format(time.RFC3339Nano)
	}
	return evs
}

// pointerAll resolves a JSON pointer with "*" over arrays to the string values it reaches.
func pointerAll(doc any, ptr string) []string {
	cur := []any{doc}
	for _, seg := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		var next []any
		for _, c := range cur {
			switch x := c.(type) {
			case map[string]any:
				if v, ok := x[seg]; ok {
					next = append(next, v)
				}
			case []any:
				if seg == "*" {
					next = append(next, x...)
				}
			}
		}
		cur = next
	}
	var out []string
	for _, c := range cur {
		if s, ok := c.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func pointerString(doc any, ptr string) string {
	if v := pointerAll(doc, ptr); len(v) == 1 {
		return v[0]
	}
	return ""
}

// TestPollsAgainstTheScript drives the fake's change script and polls it with the manifest's queries as
// broker/internal/watch would: the first poll starts at now minus start_s, so the fixtures' history is not replayed;
// each scripted change arrives once as the expected event, in change order, while the cursor moves forward poll by
// poll; the overlap re-reads nothing new; changes in another team are not in the page.
func TestPollsAgainstTheScript(t *testing.T) {
	env := fakes.Start(t)
	s := env.Linear.Script
	at := func(d time.Duration, k fakes.ChangeKind, target, id string, data map[string]any) fakes.Change {
		return fakes.Change{At: fakes.ScriptEpoch.Add(d), Kind: k, Target: target, ID: id, Data: data}
	}
	s.At(
		at(10*time.Second, fakes.ChangeCreate, "ENG", "new", map[string]any{"title": "Scripted bug"}),
		at(20*time.Second, fakes.ChangeComment, "ENG", "new", map[string]any{"body": "first look"}),
		at(30*time.Second, fakes.ChangeUpdate, "ENG", "new", map[string]any{"state": "completed"}),
		at(40*time.Second, fakes.ChangeUpdate, "ENG", "new", map[string]any{"state": "started"}),
		at(45*time.Second, fakes.ChangeCreate, "OPS", "other", nil),
		at(50*time.Second, fakes.ChangeUpdate, "ENG", "ENG-1", map[string]any{"title": "Renamed", "priority": float64(1)}),
		at(60*time.Second, fakes.ChangeDelete, "ENG", "ENG-2", nil),
	)
	issues := &source{kind: "linear.issue.changed", team: "ENG", seen: map[string]bool{}}
	comments := &source{kind: "linear.comment.created", team: "ENG", seen: map[string]bool{}}
	var issueTypes, commentTypes, cursors []string
	for range 8 {
		s.Advance(10 * time.Second)
		for _, src := range []*source{issues, comments} {
			for _, e := range poll(t, env, src) {
				if src == issues {
					issueTypes = append(issueTypes, e.Type)
				} else {
					commentTypes = append(commentTypes, e.Type)
				}
				if !strings.Contains(string(e.Item), `"team":"ENG"`) {
					t.Errorf("%s: an item of another team: %s", src.kind, e.Item)
				}
			}
		}
		if len(cursors) == 0 || cursors[len(cursors)-1] != issues.since {
			cursors = append(cursors, issues.since)
		}
	}
	want := []string{"issue.created", "issue.closed", "issue.reopened", "issue.updated", "issue.deleted"}
	if !slices.Equal(issueTypes, want) {
		t.Errorf("issue events %v, want %v", issueTypes, want)
	}
	if !slices.Equal(commentTypes, []string{"issue.commented"}) {
		t.Errorf("comment events %v", commentTypes)
	}
	// The cursor moved with the changes, never back, and ends at the last change minus the overlap.
	if len(cursors) < 5 || !slices.IsSorted(cursors) {
		t.Errorf("cursor positions %v", cursors)
	}
	if want := fakes.ScriptEpoch.Add(55 * time.Second).Format(time.RFC3339Nano); issues.since != want {
		t.Errorf("final cursor %s, want %s", issues.since, want)
	}
	// Polling again from there re-reads the overlap and yields nothing new.
	if evs := poll(t, env, issues); len(evs) != 0 {
		t.Errorf("after the cursor: %v", evs)
	}
	if id, ok := env.Linear.LinearScripted("new"); !ok || !issues.seen[id+"@"+fakes.ScriptEpoch.Add(10*time.Second).Format("2006-01-02T15:04:05.000Z")] {
		t.Errorf("the scripted create is not the event's subject (%s)", id)
	}
}

// TestPollBursts: more items than a page within the overlap window (a bulk change, an import) all arrive, through
// the body paging, and the cursor moves past them: 120 issues and 230 comments created at one instant.
func TestPollBursts(t *testing.T) {
	env := fakes.Start(t)
	s := env.Linear.Script
	var changes []fakes.Change
	for i := range 120 {
		changes = append(changes, fakes.Change{At: fakes.ScriptEpoch.Add(10 * time.Second), Kind: fakes.ChangeCreate,
			Target: "ENG", ID: "bulk" + strconv.Itoa(i), Data: map[string]any{"title": "Imported"}})
	}
	for i := range 230 {
		changes = append(changes, fakes.Change{At: fakes.ScriptEpoch.Add(20 * time.Second), Kind: fakes.ChangeComment,
			Target: "ENG", ID: "bulk" + strconv.Itoa(i%120), Data: map[string]any{"body": "+1"}})
	}
	s.At(changes...)
	issues := &source{kind: "linear.issue.changed", team: "ENG", seen: map[string]bool{}}
	comments := &source{kind: "linear.comment.created", team: "ENG", seen: map[string]bool{}}
	n := map[*source]int{}
	for range 4 {
		s.Advance(10 * time.Second)
		for _, src := range []*source{issues, comments} {
			n[src] += len(poll(t, env, src))
		}
	}
	if n[issues] != 120 || n[comments] != 230 {
		t.Fatalf("events: %d issues, %d comments; want 120 and 230", n[issues], n[comments])
	}
	if want := fakes.ScriptEpoch.Add(5 * time.Second).Format(time.RFC3339Nano); issues.since != want {
		t.Errorf("issue cursor %s, want %s", issues.since, want)
	}
}

// TestNullSince: the poll queries' $since is non-null, so the fake (like Linear) refuses a null, missing or empty
// one as a validation error; the broker's start_s means a poll never sends one.
func TestNullSince(t *testing.T) {
	env := fakes.Start(t)
	for k, p := range pendingWatches(t) {
		for _, since := range []any{nil, ""} {
			var body map[string]any
			_ = json.Unmarshal(pollBody(t, p, map[string]string{"team": "ENG"}, "x", ""), &body)
			body["variables"].(map[string]any)["since"] = since
			b, _ := json.Marshal(body)
			pg := post(t, env, b)
			if _, err := kind(k).Normalize(nil, pg); pg.Status != 400 || errClass(err) != "invalid_input" {
				t.Errorf("%s since %v: %d %v", k, since, pg.Status, err)
			}
		}
	}
}

// FuzzNormalize: the normalisers never panic on untrusted pages, and every event they return has an item type,
// an id and a version, a type of its kind, and an item that is JSON.
func FuzzNormalize(f *testing.F) {
	for _, p := range []string{"issues.json", "comments.json", "notifications.json", "ratelimited.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", "pages", p))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(200, b)
	}
	f.Add(200, []byte(`{"data":{"issues":{"nodes":[{"history":{"nodes":[1,null,{"fromX":{}}]}}]}}}`))
	f.Add(400, []byte(`{"errors":[{"extensions":{"code":"`+strings.Repeat("A", 100)+`"}}]}`))
	watches := loadManifest(f).Watches
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		for _, w := range linear.Watches() {
			evs, err := w.Normalize(nil, kit.RawPage{Status: status, Body: body})
			if err != nil {
				continue
			}
			spec := w.Spec()
			evs, _ = conformance.Usable(t, evs)
			for _, e := range evs {
				if e.Subject.Type != spec.Item || e.Subject.ID == "" || !watches[spec.Kind].VersionShown(e.Version, e.Subject.ID) || !slices.Contains(spec.Events, e.Type) || !json.Valid(e.Item) {
					t.Fatalf("%s: bad event %+v", spec.Kind, e)
				}
				for _, c := range e.Changes {
					if c == "" || strings.ToLower(c) != c || len(c) > 40 {
						t.Fatalf("change name %q", c)
					}
				}
			}
		}
	})
}

// TestGenericWatchConformance runs both watch kinds' poll specs (exclusive since, start_s, the body's {cursor.page})
// through the broker's poll executor (pkg/pollspec) against the fake, at the slowest pace the caps allow: each
// scripted change of the team arrives once, as its event, within its class's cap; a change in another team is not
// reported; no request leaves the fence or the kind's read routes.
func TestGenericWatchConformance(t *testing.T) {
	m := loadManifest(t)
	type change struct {
		fc   fakes.Change
		kind string // the watch kind that reports it ("" for none)
		ev   string
		id   string // the event's id as the normaliser below names it
	}
	cs := []change{
		{fakes.Change{Kind: fakes.ChangeCreate, Target: "ENG", ID: "new", Data: map[string]any{"title": "Uploads stall"}}, "linear.issue.changed", "issue.created", "new"},
		{fakes.Change{Kind: fakes.ChangeComment, Target: "ENG", ID: "new", Data: map[string]any{"body": "Same here."}}, "linear.comment.created", "issue.commented", "comment:new"},
		{fakes.Change{Kind: fakes.ChangeUpdate, Target: "ENG", ID: "ENG-1", Data: map[string]any{"title": "Renamed"}}, "linear.issue.changed", "issue.updated", "ENG-1"},
		{fakes.Change{Kind: fakes.ChangeCreate, Target: "OPS", ID: "other"}, "", "", ""},
		{fakes.Change{Kind: fakes.ChangeDelete, Target: "ENG", ID: "ENG-2"}, "linear.issue.changed", "issue.deleted", "ENG-2"},
	}
	for _, k := range []string{"linear.issue.changed", "linear.comment.created"} {
		t.Run(k, func(t *testing.T) {
			env := fakes.Start(t)
			s := env.Linear.Script
			t0 := s.Clock().Now()
			var changes []fakes.Change
			want := map[time.Time]change{}
			for i, c := range cs {
				c.fc.At = t0.Add(time.Duration(40+70*i) * time.Second)
				changes = append(changes, c.fc)
				want[c.fc.At] = c
			}
			// label names the item an event is about by the test's ids: a scripted item's change id, or a fixture's
			// identifier.
			label := func(id string) string {
				for _, c := range cs {
					if c.id == "" {
						continue
					}
					if sid, ok := env.Linear.LinearScripted(c.id); ok && sid == id {
						return c.id
					}
					if is, ok := env.Linear.Issue(c.id); ok && is.ID == id {
						return c.id
					}
				}
				return id
			}
			rep := watch.Run(t, watch.Case{Manifest: m, Kind: k, Args: map[string]any{"team": "ENG"}, Client: env.Client(),
				Header: map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.LinearToken}}}, Script: s,
				Changes: changes, Prime: true,
				Expect: func(fc fakes.Change) (watch.Event, bool) {
					c := want[fc.At]
					return watch.Event{Type: c.ev, ID: c.id}, c.kind == k
				},
				Normalize: func(_ string, p watch.RawPage) ([]watch.Event, error) {
					evs, err := kind(k).Normalize(nil, kit.RawPage{Status: p.Status, Header: p.Header, Body: p.Body})
					if err != nil {
						return nil, err
					}
					out := make([]watch.Event, 0, len(evs))
					for _, ev := range evs {
						out = append(out, watch.Event{Type: ev.Type, ID: label(ev.Subject.ID)})
					}
					return out, nil
				}})
			if rep.Gaps != 0 || rep.Failures != 0 {
				t.Fatalf("report %+v", rep)
			}
		})
	}
}

// TestEmptyPageToken: a first page asks with no page token, which the broker sends either as a null variable or, once
// pollspec omits a body member whose whole value is an empty {cursor.*} placeholder, without the variable; the fake
// (like Linear, where after and before are nullable) answers both the same, so the watches hold either way.
func TestEmptyPageToken(t *testing.T) {
	env := fakes.Start(t)
	s := env.Linear.Script
	s.At(
		fakes.Change{At: fakes.ScriptEpoch.Add(10 * time.Second), Kind: fakes.ChangeCreate, Target: "ENG", ID: "new",
			Data: map[string]any{"title": "Scripted bug"}},
		fakes.Change{At: fakes.ScriptEpoch.Add(20 * time.Second), Kind: fakes.ChangeComment, Target: "ENG", ID: "new",
			Data: map[string]any{"body": "first look"}},
		fakes.Change{At: fakes.ScriptEpoch.Add(25 * time.Second), Kind: fakes.ChangeComment, Target: "ENG", ID: "ENG-1",
			Data: map[string]any{"body": "@alice a look?"}},
	)
	s.Advance(30 * time.Second)
	since := fakes.ScriptEpoch.Format(time.RFC3339Nano)
	for k, p := range pendingWatches(t) {
		null := pollBody(t, p, map[string]string{"team": "ENG"}, since, "")
		var body map[string]any
		if err := json.Unmarshal(null, &body); err != nil {
			t.Fatal(err)
		}
		vars := body["variables"].(map[string]any)
		n := len(vars)
		maps.DeleteFunc(vars, func(_ string, v any) bool { return v == nil })
		if len(vars) != n-1 {
			t.Fatalf("%s: %d null variables, want the page token alone", k, n-len(vars))
		}
		omitted, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		a, b := post(t, env, null), post(t, env, omitted)
		if a.Status != http.StatusOK || b.Status != a.Status || !bytes.Equal(a.Body, b.Body) {
			t.Errorf("%s: null %d %s, omitted %d %s", k, a.Status, a.Body, b.Status, b.Body)
		}
		evs, err := kind(k).Normalize(nil, b)
		if err != nil || len(evs) == 0 {
			t.Errorf("%s: %d events, %v", k, len(evs), err)
		}
	}
}

// notifLabel names a notification event by what the test scripted: the issue's identifier and Linear's type.
func notifLabel(item json.RawMessage) string {
	var n linear.Notification
	_ = json.Unmarshal(item, &n)
	return n.Issue + ":" + n.Type
}

// TestNotificationPolls drives the fake's change script and polls the inbox with the manifest's query as
// broker/internal/watch would: the first poll starts at now minus start_s, so the fixtures' notifications are not
// replayed; what others do to the account's issues arrives once, in order (a mention, an assignment, a status change,
// a comment on an issue it created); what the account does itself and changes on issues it has no part in notify
// nothing; reading or archiving a notification is not a new event (its version is its creation time).
func TestNotificationPolls(t *testing.T) {
	env := fakes.Start(t)
	s := env.Linear.Script
	at := func(d time.Duration, k fakes.ChangeKind, target, id string, data map[string]any) fakes.Change {
		return fakes.Change{At: fakes.ScriptEpoch.Add(d), Kind: k, Target: target, ID: id, Data: data}
	}
	s.At(
		at(10*time.Second, fakes.ChangeComment, "ENG", "ENG-1", map[string]any{"body": "@alice can you take this?"}),
		at(20*time.Second, fakes.ChangeUpdate, "ENG", "ENG-2", map[string]any{"assignee": fakes.LinearAlice}),
		at(30*time.Second, fakes.ChangeUpdate, "ENG", "ENG-1", map[string]any{"state": "started"}),
		at(40*time.Second, fakes.ChangeComment, "ENG", "ENG-1", map[string]any{"body": "self note", "user": fakes.LinearAlice}),
		at(45*time.Second, fakes.ChangeComment, "OPS", "OPS-1", map[string]any{"body": "rotated"}),
		at(50*time.Second, fakes.ChangeComment, "ENG", "ENG-3", map[string]any{"body": "Still failing.", "user": fakes.LinearOutsider}),
	)
	src := &source{kind: "linear.notification.received", seen: map[string]bool{}}
	var got []string
	for range 8 {
		s.Advance(10 * time.Second)
		for _, e := range poll(t, env, src) {
			got = append(got, e.Type+" "+notifLabel(e.Item))
		}
	}
	want := []string{"notification.mentioned ENG-1:issueCommentMention", "notification.updated ENG-2:issueAssignedToYou",
		"notification.updated ENG-1:issueStatusChanged", "notification.updated ENG-3:issueNewComment"}
	if !slices.Equal(got, want) {
		t.Errorf("events %v, want %v", got, want)
	}
	if want := fakes.ScriptEpoch.Add(45 * time.Second).Format(time.RFC3339Nano); src.since != want {
		t.Errorf("final cursor %s, want %s", src.since, want)
	}
	if evs := poll(t, env, src); len(evs) != 0 {
		t.Errorf("after the cursor: %v", evs)
	}
	// Bob's inbox got the comments on what he made or is assigned, never the account's own notifications.
	for _, n := range env.Linear.Notifications(fakes.LinearBob) {
		if n.Actor == fakes.LinearBob {
			t.Errorf("Bob notified of his own change: %+v", n)
		}
	}
}

// TestNotificationConformance runs linear.notification.received's poll spec (no arguments, exclusive since,
// start_s, the body's {cursor.page}) through the broker's poll executor (pkg/pollspec) against the fake, at the
// slowest pace the caps allow: each notification the script makes for the account arrives once, as its event,
// within its class's cap (a mention 60 s, the rest 300 s); changes that notify only others are not reported.
func TestNotificationConformance(t *testing.T) {
	m := loadManifest(t)
	env := fakes.Start(t)
	s := env.Linear.Script
	t0 := s.Clock().Now()
	type change struct {
		fc fakes.Change
		ev watch.Event // zero: no event
	}
	cs := []change{
		{fakes.Change{Kind: fakes.ChangeComment, Target: "ENG", ID: "ENG-1", Data: map[string]any{"body": "@alice please check"}},
			watch.Event{Type: "notification.mentioned", ID: "ENG-1:issueCommentMention"}},
		{fakes.Change{Kind: fakes.ChangeCreate, Target: "ENG", ID: "new"}, watch.Event{}},
		{fakes.Change{Kind: fakes.ChangeUpdate, Target: "ENG", ID: "ENG-2", Data: map[string]any{"assignee": fakes.LinearAlice}},
			watch.Event{Type: "notification.updated", ID: "ENG-2:issueAssignedToYou"}},
		{fakes.Change{Kind: fakes.ChangeComment, Target: "OPS", ID: "OPS-1", Data: map[string]any{"body": "@bob done"}}, watch.Event{}},
		{fakes.Change{Kind: fakes.ChangeUpdate, Target: "ENG", ID: "ENG-1", Data: map[string]any{"state": "completed"}},
			watch.Event{Type: "notification.updated", ID: "ENG-1:issueStatusChanged"}},
	}
	var changes []fakes.Change
	want := map[time.Time]watch.Event{}
	for i, c := range cs {
		c.fc.At = t0.Add(time.Duration(40+70*i) * time.Second)
		changes = append(changes, c.fc)
		want[c.fc.At] = c.ev
	}
	rep := watch.Run(t, watch.Case{Manifest: m, Kind: "linear.notification.received", Args: map[string]any{},
		Client: env.Client(), Header: map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.LinearToken}}},
		Script: s, Changes: changes, Prime: true,
		Expect: func(fc fakes.Change) (watch.Event, bool) {
			ev := want[fc.At]
			return ev, ev.Type != ""
		},
		Normalize: func(_ string, p watch.RawPage) ([]watch.Event, error) {
			evs, err := kind("linear.notification.received").Normalize(nil, kit.RawPage{Status: p.Status, Header: p.Header, Body: p.Body})
			if err != nil {
				return nil, err
			}
			out := make([]watch.Event, 0, len(evs))
			for _, ev := range evs {
				out = append(out, watch.Event{Type: ev.Type, ID: notifLabel(ev.Item)})
			}
			return out, nil
		}})
	if rep.Gaps != 0 || rep.Failures != 0 || rep.Events != 3 {
		t.Fatalf("report %+v", rep)
	}
}
