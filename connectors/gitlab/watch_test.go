package gitlab_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/watch"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/pollspec"
)

func kind(t testing.TB, name string) kit.WatchKind {
	t.Helper()
	for _, k := range gitlab.Watches() {
		if k.Spec().Kind == name {
			return k
		}
	}
	t.Fatalf("no watch kind %s", name)
	return nil
}

// goldenEvent is an event as the normaliser goldens show it.
type goldenEvent struct {
	Type    string `json:"type"`
	Subject struct {
		Type  string `json:"type"`
		ID    string `json:"id"`
		URL   string `json:"url,omitempty"`
		Title string `json:"title,omitempty"`
	} `json:"subject"`
	Version string `json:"version"`
	Time    string `json:"time"`
	Actor   *struct {
		ID   string `json:"id"`
		Name string `json:"name,omitempty"`
	} `json:"actor,omitempty"`
	Changes []string        `json:"changes,omitempty"`
	Deleted bool            `json:"deleted,omitempty"`
	Item    json.RawMessage `json:"item"`
}

func golden(evs []kit.Event) []goldenEvent {
	out := make([]goldenEvent, 0, len(evs))
	for _, e := range evs {
		g := goldenEvent{Type: e.Type, Version: e.Version, Time: e.Time.Format(time.RFC3339Nano), Changes: e.Changes,
			Deleted: e.Deleted, Item: e.Item}
		g.Subject.Type, g.Subject.ID, g.Subject.URL, g.Subject.Title = e.Subject.Type, e.Subject.ID, e.Subject.URL, e.Subject.Title
		if e.Actor != nil {
			g.Actor = &struct {
				ID   string `json:"id"`
				Name string `json:"name,omitempty"`
			}{e.Actor.ID, e.Actor.Name}
		}
		out = append(out, g)
	}
	return out
}

// TestNormalizeGolden: each kind's normaliser on fixture pages (testdata/pages) gives the events in
// testdata/events: every event type of the kind, a state the vocabulary doesn't know kept as an update with "state"
// in changes, and items that don't parse marked unusable. No kind reports deletions.
func TestNormalizeGolden(t *testing.T) {
	m := loadManifest(t)
	for _, tc := range []struct {
		kind, page string
		unusable   int
	}{
		{gitlab.KindIssueChanged, "issues", 6},
		{gitlab.KindMRChanged, "mrs", 2},
		{gitlab.KindNoteCreated, "notes", 2},
		{gitlab.KindTodoChanged, "todos", 4},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join("testdata", "pages", tc.page+".json"))
			if err != nil {
				t.Fatal(err)
			}
			k := kind(t, tc.kind)
			evs, err := k.Normalize(nil, kit.RawPage{Status: 200, Body: body})
			if err != nil {
				t.Fatal(err)
			}
			evs, lost := conformance.Usable(t, evs)
			if lost != tc.unusable {
				t.Errorf("%d unusable items, want %d", lost, tc.unusable)
			}
			checkEvents(t, m, k, evs)
			seen := map[string]bool{}
			for _, e := range evs {
				seen[e.Type] = true
			}
			for _, typ := range k.Spec().Events {
				if !seen[typ] {
					t.Errorf("no fixture gives %s", typ)
				}
			}
			testkit.GoldenJSON(t, "events/"+tc.page, golden(evs))
		})
	}
}

// checkEvents holds for every event of every kind: a type the kind declares, in the latency vocabulary; the kind's
// item type; a numeric subject id; a version; a time; an item that is a JSON object; no deletion.
func checkEvents(t testing.TB, m manifest.Manifest, k kit.WatchKind, evs []kit.Event) {
	t.Helper()
	s := k.Spec()
	for _, e := range evs {
		if !slices.Contains(s.Events, e.Type) {
			t.Errorf("%s emitted %s", s.Kind, e.Type)
		}
		if _, err := latency.ClassOf(e.Type); err != nil {
			t.Errorf("%s: %v", e.Type, err)
		}
		if e.Subject.Type != s.Item || !m.Watches[s.Kind].VersionShown(e.Version, e.Subject.ID) || e.Time.IsZero() || e.Deleted {
			t.Errorf("event %+v", e)
		}
		if n, err := strconv.ParseInt(e.Subject.ID, 10, 64); err != nil || n <= 0 {
			t.Errorf("subject id %q", e.Subject.ID)
		}
		var obj map[string]any
		if err := json.Unmarshal(e.Item, &obj); err != nil {
			t.Errorf("item %s: %v", e.Item, err)
		}
		if _, err := eventref.EventID(eventref.Item{Connection: "con_x", Type: e.Subject.Type, ID: e.Subject.ID, Version: e.Version}); err != nil {
			t.Errorf("event id: %v", err)
		}
	}
}

// TestNormalizePages: a 304 is no change; a failed or non-list page is ErrPage; an empty list is no events.
func TestNormalizePages(t *testing.T) {
	for _, k := range gitlab.Watches() {
		for _, tc := range []struct {
			page kit.RawPage
			err  bool
		}{
			{kit.RawPage{Status: 304}, false},
			{kit.RawPage{Status: 200, Body: []byte(`[]`)}, false},
			{kit.RawPage{Status: 200, Body: []byte(" [ ] \n")}, false},
			{kit.RawPage{Status: 500, Body: []byte(`[]`)}, true},
			{kit.RawPage{Status: 200, Body: []byte(`{"message":"x"}`)}, true},
			{kit.RawPage{Status: 200, Body: []byte(`[`)}, true},
			{kit.RawPage{Status: 200}, true},
		} {
			evs, err := k.Normalize(nil, tc.page)
			if (err != nil) != tc.err || len(evs) != 0 || (err != nil && !errors.Is(err, gitlab.ErrPage)) {
				t.Errorf("%s %d %q: %v, %v", k.Spec().Kind, tc.page.Status, tc.page.Body, evs, err)
			}
		}
	}
}

// TestItemIdentityAgrees (23 Taint): the item ids the manifest's poll spec finds on a raw page
// (manifest.ItemIDs with the kind's item pointers) are the events' subject ids, and the ids the read op's identity
// finds in the op's output for the same service answer are the same ids, so an item named after an event and the
// same item read through the op have one item reference.
func TestItemIdentityAgrees(t *testing.T) {
	m := loadManifest(t)
	ops := map[string]manifest.Op{}
	for _, o := range m.Ops {
		ops[manifest.OpRef(o)] = o
	}
	for _, tc := range []struct {
		kind, page string
		op         kit.AnyOp
		input      string
	}{
		{gitlab.KindIssueChanged, "issues", gitlab.IssueList, `{"project":42,"state":"all"}`},
		{gitlab.KindMRChanged, "mrs", gitlab.MRList, `{"project":42,"state":"all"}`},
		{gitlab.KindNoteCreated, "notes", gitlab.NoteList, `{"project":42}`},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join("testdata", "pages", tc.page+".json"))
			if err != nil {
				t.Fatal(err)
			}
			w := m.Watches[tc.kind]
			pageIDs, err := manifest.ItemIDs(body, w.Item.List, w.Item.ID)
			if err != nil {
				t.Fatal(err)
			}
			evs, err := kind(t, tc.kind).Normalize(nil, kit.RawPage{Status: 200, Body: body})
			if err != nil {
				t.Fatal(err)
			}
			evs, _ = conformance.Usable(t, evs)
			var subjects []string
			for _, e := range evs {
				subjects = append(subjects, e.Subject.ID)
			}
			// Every event's subject is an id the poll spec finds; skipped items are the rest.
			for _, s := range subjects {
				if !slices.Contains(pageIDs, s) {
					t.Errorf("subject %s is not among the page's item ids %v", s, pageIDs)
				}
			}
			// The op reads the same answer without the items the normaliser skipped (an op refuses a page whose
			// items don't decode; a poll page is the service's answer as it came).
			var raws []json.RawMessage
			if err := json.Unmarshal(body, &raws); err != nil {
				t.Fatal(err)
			}
			var kept []json.RawMessage
			for i, r := range raws {
				if slices.Contains(subjects, pageIDs[i]) {
					kept = append(kept, r)
				}
			}
			clean, _ := json.Marshal(kept)
			op := ops[w.Op]
			ctx := newStub(t, m, op.ID, func(*kit.Prepared) *kit.Response { return jsonResp(200, string(clean)) })
			out, err := tc.op.Invoke(ctx, json.RawMessage(tc.input))
			if err != nil {
				t.Fatal(err)
			}
			doc, _ := json.Marshal(out)
			opIDs, err := manifest.ItemIDs(doc, op.Identity.List, op.Identity.ID)
			if err != nil {
				t.Fatal(err)
			}
			opIDs = slices.DeleteFunc(opIDs, func(s string) bool { return s == "" })
			if !slices.Equal(opIDs, subjects) {
				t.Errorf("op item ids %v, event subjects %v", opIDs, subjects)
			}
		})
	}
}

// TestCanonicalize: the watch arguments are {"project": id}; the id may come as a JSON number or a decimal string
// and canonicalises to an int64; canonicalisation is idempotent; anything else is invalid_input.
func TestCanonicalize(t *testing.T) {
	good := []map[string]any{
		{"project": float64(42)}, {"project": json.Number("42")}, {"project": "42"}, {"project": "042"},
		{"project": int64(42)}, {"project": 42},
	}
	for _, k := range gitlab.Watches() {
		if k.Spec().Kind == gitlab.KindTodoChanged {
			continue
		}
		for _, args := range good {
			got, err := k.Canonicalize(nil, args)
			if err != nil || !reflect.DeepEqual(got, map[string]any{"project": int64(42)}) {
				t.Errorf("%s: Canonicalize(%v) = %v, %v", k.Spec().Kind, args, got, err)
				continue
			}
			again, err := k.Canonicalize(nil, got)
			if err != nil || !reflect.DeepEqual(again, got) {
				t.Errorf("%s: not idempotent: %v → %v, %v", k.Spec().Kind, got, again, err)
			}
		}
		for _, args := range []map[string]any{
			nil, {}, {"project": 42.5}, {"project": float64(-1)}, {"project": 0}, {"project": "kelso-test/widgets"},
			{"project": true}, {"project": nil}, {"project": float64(1 << 60)}, {"project": 42, "labels": []any{"x"}},
			{"project": []any{42}},
		} {
			_, err := k.Canonicalize(nil, args)
			if class(err) != kit.ErrInvalidInput {
				t.Errorf("%s: Canonicalize(%v) = %v, want invalid_input", k.Spec().Kind, args, err)
			}
		}
	}
}

// TestCanonicalizeInvolvement: the issue and merge request kinds take a project, an involvement, or both;
// involvement reviewer (merge requests only) carries the connection's pinned account, filled in when absent and
// refused when it names another user or isn't known; the to-do kind takes no arguments.
func TestCanonicalizeInvolvement(t *testing.T) {
	m := loadManifest(t)
	ctx := newStub(t, m, "gitlab.mr.list", nil)
	ctx.account = "7001"
	issue, mr, todo := watchKind(t, gitlab.KindIssueChanged), watchKind(t, gitlab.KindMRChanged), watchKind(t, gitlab.KindTodoChanged)
	good := []struct {
		k        kit.WatchKind
		in, want map[string]any
	}{
		{issue, map[string]any{"involvement": "assignee"}, map[string]any{"involvement": "assignee"}},
		{issue, map[string]any{"involvement": "author", "project": "42"}, map[string]any{"involvement": "author", "project": int64(42)}},
		{mr, map[string]any{"involvement": "assignee"}, map[string]any{"involvement": "assignee"}},
		{mr, map[string]any{"involvement": "reviewer"}, map[string]any{"involvement": "reviewer", "account": int64(7001)}},
		{mr, map[string]any{"involvement": "reviewer", "account": float64(7001), "project": 42},
			map[string]any{"involvement": "reviewer", "account": int64(7001), "project": int64(42)}},
		{todo, map[string]any{}, map[string]any{}},
	}
	for _, tt := range good {
		got, err := tt.k.Canonicalize(ctx, tt.in)
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: Canonicalize(%v) = %v, %v; want %v", tt.k.Spec().Kind, tt.in, got, err, tt.want)
			continue
		}
		if again, err := tt.k.Canonicalize(ctx, got); err != nil || !reflect.DeepEqual(again, got) {
			t.Errorf("%s: not idempotent: %v → %v, %v", tt.k.Spec().Kind, got, again, err)
		}
	}
	bad := []struct {
		k  kit.WatchKind
		in map[string]any
	}{
		{issue, map[string]any{"involvement": "reviewer"}},
		{issue, map[string]any{"involvement": "watcher"}},
		{issue, map[string]any{"involvement": "assignee", "account": 7001}},
		{mr, map[string]any{"involvement": []any{"assignee"}}},
		{mr, map[string]any{"involvement": "reviewer", "account": 7002}},
		{mr, map[string]any{"involvement": "reviewer", "account": "x"}},
		{mr, map[string]any{"account": 7001}},
		{mr, map[string]any{"involvement": "assignee", "jql": "x"}},
		{todo, map[string]any{"project": 42}},
	}
	for _, tt := range bad {
		if got, err := tt.k.Canonicalize(ctx, tt.in); class(err) != kit.ErrInvalidInput {
			t.Errorf("%s: Canonicalize(%v) = %v, %v; want invalid_input", tt.k.Spec().Kind, tt.in, got, err)
		}
	}
	// Without a pinned account, reviews can't be watched: the account is never guessed.
	ctx.account = ""
	var ce *kit.CallError
	if _, err := mr.Canonicalize(ctx, map[string]any{"involvement": "reviewer"}); !errorsAs(err, &ce) || ce.Code != problem.TargetUnresolved {
		t.Errorf("reviewer without an account: %v", err)
	}
}

func watchKind(t *testing.T, kind string) kit.WatchKind {
	t.Helper()
	for _, k := range gitlab.Watches() {
		if k.Spec().Kind == kind {
			return k
		}
	}
	t.Fatalf("no watch kind %s", kind)
	return nil
}

// FuzzNormalize: any page gives events that hold checkEvents, or ErrPage, without a panic; the same page gives the
// same events.
func FuzzNormalize(f *testing.F) {
	for _, p := range []string{"issues", "mrs", "notes", "todos"} {
		b, err := os.ReadFile(filepath.Join("testdata", "pages", p+".json"))
		if err != nil {
			f.Fatal(err)
		}
		for k := range uint8(4) {
			f.Add(k, b)
		}
	}
	f.Add(uint8(0), []byte(`[{"id":1,"state":"closed","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","closed_at":"2026-01-01T00:00:00Z"}]`))
	f.Add(uint8(2), []byte(`[{"action_name":"commented on","created_at":"2026-01-01T00:00:00Z","note":{"id":1,"noteable_type":"MergeRequest"}}]`)) //nolint:misspell // GitLab's field name
	m := loadManifestF(f)
	kinds := gitlab.Watches()
	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		k := kinds[int(which)%len(kinds)]
		evs, err := k.Normalize(nil, kit.RawPage{Status: 200, Body: body})
		if err != nil {
			if !errors.Is(err, gitlab.ErrPage) || len(evs) != 0 {
				t.Fatalf("%v with %d events", err, len(evs))
			}
			return
		}
		again, _ := k.Normalize(nil, kit.RawPage{Status: 200, Body: body})
		if !reflect.DeepEqual(evs, again) {
			t.Fatal("not deterministic")
		}
		evs, _ = conformance.Usable(t, evs)
		checkEvents(t, m, k, evs)
	})
}

// poll sends one poll of a watch kind to the fake as the broker would build it from the manifest's poll spec: the
// request template with {args.project} and {cursor.since} filled, the token as a Bearer credential. (It stands
// in for the broker's poll executor, broker/internal/watch.)
func poll(t *testing.T, env *fakes.Env, m manifest.Manifest, kindName string, since time.Time) []byte {
	t.Helper()
	w := m.Watches[kindName]
	base, err := kit.BaseURL(m, connection.Config, "")
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{}
	for k, v := range w.Request.Query {
		v = strings.ReplaceAll(v, "{cursor.since}", since.UTC().Format(time.RFC3339))
		if strings.Contains(v, "{") {
			t.Fatalf("unfilled placeholder in %s=%s", k, v)
		}
		q.Set(k, v)
	}
	path := strings.ReplaceAll(w.Request.Path, "{args.project}", strconv.Itoa(fakes.GitLabProject))
	req, err := http.NewRequestWithContext(t.Context(), w.Request.Method, base+path+"?"+q.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+fakes.GitLabToken)
	resp, err := env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll %s: %d %s", kindName, resp.StatusCode, body)
	}
	return body
}

// TestWatchAgainstFake drives the fake's change script through each kind's poll spec and normaliser: a created
// issue, a closed issue, a comment on an issue and on a merge request, a new and a merged merge request each arrive
// as the expected event; a re-poll over the overlap gives the same event ids (the queue keeps one copy); a change
// before the cursor doesn't come back.
func TestWatchAgainstFake(t *testing.T) {
	m := loadManifest(t)
	env := fakes.Start(t)
	s := env.GitLab.Script
	start := fakes.ScriptEpoch
	at := func(sec int) time.Time { return start.Add(time.Duration(sec) * time.Second) }
	target := strconv.Itoa(fakes.GitLabProject)
	s.At(
		fakes.Change{At: at(10), Kind: fakes.ChangeCreate, Target: target, ID: "20", Data: map[string]any{"title": "Uploads stall"}},
		fakes.Change{At: at(20), Kind: fakes.ChangeUpdate, Target: target, ID: "2", Data: map[string]any{"state": "closed"}},
		fakes.Change{At: at(30), Kind: fakes.ChangeComment, Target: target, ID: "1", Data: map[string]any{"body": "Same here.", "author": "alice-dev"}},
		fakes.Change{At: at(40), Kind: fakes.ChangeComment, Target: target, ID: "1", Data: map[string]any{"type": "merge_request", "body": "Rebased."}},
		fakes.Change{At: at(50), Kind: fakes.ChangeCreate, Target: target, ID: "30", Data: map[string]any{"type": "merge_request", "title": "Faster uploads"}},
		fakes.Change{At: at(60), Kind: fakes.ChangeUpdate, Target: target, ID: "1", Data: map[string]any{"type": "merge_request", "state": "merged"}},
		fakes.Change{At: at(70), Kind: fakes.ChangeComment, Target: "999", ID: "1", Data: map[string]any{"body": "unknown project: ignored"}},
	)
	s.Advance(90 * time.Second)

	type got struct{ typ, title string }
	events := func(kindName string, since time.Time) ([]got, []string) {
		k := kind(t, kindName)
		evs, err := k.Normalize(nil, kit.RawPage{Status: 200, Body: poll(t, env, m, kindName, since)})
		if err != nil {
			t.Fatal(err)
		}
		checkEvents(t, m, k, evs)
		var out []got
		var ids []string
		for _, e := range evs {
			out = append(out, got{e.Type, e.Subject.Title})
			id, err := eventref.EventID(eventref.Item{Connection: connection.ID, Type: e.Subject.Type, ID: e.Subject.ID, Version: e.Version})
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		return out, ids
	}

	// Issues since the epoch, oldest change first: issue 20 created, issue 2 closed, issue 1 commented (an update).
	issues, issueIDs := events(gitlab.KindIssueChanged, start)
	want := []got{{"issue.created", "Uploads stall"}, {"issue.closed", "Docs typo"}, {"issue.updated", "Crash on start when config is empty"}}
	if !slices.Equal(issues, want) {
		t.Errorf("issue events %v, want %v", issues, want)
	}
	// A re-poll with the cursor 5 s back (the overlap) gives the same events and ids: one copy in the queue.
	again, againIDs := events(gitlab.KindIssueChanged, start.Add(-5*time.Second))
	if !slices.Equal(again, issues) || !slices.Equal(againIDs, issueIDs) {
		t.Errorf("re-poll gave %v %v", again, againIDs)
	}
	// A cursor after the last change sees nothing.
	if late, _ := events(gitlab.KindIssueChanged, at(31)); len(late) != 0 {
		t.Errorf("after the cursor: %v", late)
	}

	mrs, _ := events(gitlab.KindMRChanged, start)
	wantMR := []got{{"pull.created", "Faster uploads"}, {"pull.merged", "Add retry to the uploader"}}
	if !slices.Equal(mrs, wantMR) {
		t.Errorf("merge request events %v, want %v", mrs, wantMR)
	}

	// Notes: the newest first, then the fixtures' older notes (the broker's cursor and seen-set decide what is new;
	// TestNoteWatchDescending runs that part).
	notes, _ := events(gitlab.KindNoteCreated, start)
	if len(notes) < 2 || notes[0] != (got{"pull.commented", "Add retry to the uploader"}) ||
		notes[1] != (got{"issue.commented", "Crash on start when config is empty"}) {
		t.Errorf("note events %v", notes)
	}
}

// descBroker runs gitlab.note.created's poll spec (a declared descending since listing) through the broker's poll
// executor (pkg/pollspec) against the fake, from a new source's cursor (pollspec.Start): it keeps the cursor and the
// seen-set between polls as the broker does, committing each poll at once.
type descBroker struct {
	t    *testing.T
	env  *fakes.Env
	m    manifest.Manifest
	w    manifest.WatchSpec
	cur  pollspec.Cursor
	seen *pollspec.Seen
}

type delivery struct {
	pages [][]byte
	gap   bool
}

func (b *descBroker) Do(ctx context.Context, r pollspec.Request) (pollspec.Response, error) {
	u := r.URL
	if u == "" {
		base, err := kit.BaseURL(b.m, connection.Config, "")
		if err != nil {
			return pollspec.Response{}, err
		}
		u = strings.TrimSuffix(base, "/") + "/" + strings.TrimPrefix(r.Path, "/") + "?" + r.Query
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u, nil)
	if err != nil {
		return pollspec.Response{}, err
	}
	req.Header.Set("Authorization", "Bearer "+fakes.GitLabToken)
	resp, err := b.env.Client().Do(req)
	if err != nil {
		return pollspec.Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return pollspec.Response{Status: resp.StatusCode, Header: resp.Header, Body: body, URL: u}, err
}

func (b *descBroker) poll() delivery {
	t := b.t
	t.Helper()
	pl := pollspec.ForSpec(b.w)
	pl.Args = map[string]any{"project": fakes.GitLabProject}
	pl.Cursor, pl.Seen, pl.Now = b.cur, b.seen, b.env.GitLab.Script.Clock().Now()
	res, err := pollspec.Run(t.Context(), b, pl)
	if err != nil {
		t.Fatal(err)
	}
	b.cur = res.Cursor
	b.seen.Add(res.Items...)
	pollspec.PruneSeen(b.w, b.cur, b.seen)
	return delivery{pages: res.Pages, gap: res.Gap}
}

// TestNoteWatchDescending: gitlab.note.created under the descending-listing rule. A new note
// is reported once; idle re-polls, right away and through an idle hour, report nothing; a burst that fits in
// pages.max is reported in full with no gap; a burst beyond pages.max reports the newest notes and a gap, never a
// silent loss.
func TestNoteWatchDescending(t *testing.T) {
	m := loadManifest(t)
	env := fakes.Start(t)
	s := env.GitLab.Script
	k := kind(t, gitlab.KindNoteCreated)
	w := m.Watches[gitlab.KindNoteCreated]
	b := &descBroker{t: t, env: env, m: m, w: w, cur: pollspec.Start(w), seen: pollspec.NewSeen(0)}
	if b.w.Request.Query["sort"] != "desc" || b.w.Pages.Style != manifest.PagesLinkHeader || b.w.Pages.Max < 2 {
		t.Fatalf("the note poll isn't a paged descending listing: %+v", b.w)
	}
	target := strconv.Itoa(fakes.GitLabProject)
	comments := func(n int) {
		var cs []fakes.Change
		for i := range n {
			cs = append(cs, fakes.Change{At: s.Clock().Now().Add(time.Duration(i+1) * 200 * time.Millisecond),
				Kind: fakes.ChangeComment, Target: target, ID: "1", Data: map[string]any{"body": "note " + strconv.Itoa(i)}})
		}
		s.At(cs...)
		s.Advance(time.Duration(n+1) * 200 * time.Millisecond)
	}
	pollOnce := func() (int, bool) {
		t.Helper()
		d := b.poll()
		n := 0
		for _, pg := range d.pages {
			evs, err := k.Normalize(nil, kit.RawPage{Status: 200, Body: pg})
			if err != nil {
				t.Fatal(err)
			}
			n += len(evs)
		}
		return n, d.gap
	}
	// A new watch on a project with history older than start_s: its first poll reads down to now less start_s
	// and reports nothing.
	if b.w.Cursor.StartS <= 0 {
		t.Fatal("the note watch has no start_s: a new watch would replay the project's history")
	}
	comments(30)
	s.Advance(time.Duration(b.w.Cursor.StartS)*time.Second + time.Minute)
	if n, gap := pollOnce(); n != 0 || gap {
		t.Fatalf("first poll of a new watch: %d events, gap %v; want no history", n, gap)
	}
	for i := range 3 {
		s.Advance(45 * time.Second)
		if n, gap := pollOnce(); n != 0 || gap {
			t.Fatalf("idle re-poll %d: %d events, gap %v", i, n, gap)
		}
	}
	comments(2)
	if n, gap := pollOnce(); n != 2 || gap {
		t.Fatalf("two new notes: %d, gap %v", n, gap)
	}
	// A note committed after a poll but stamped before that poll's newest note (GitLab stamps created_at at insert,
	// it becomes visible at commit) is read on the next poll: the poll reads down to cursor minus overlap_s.
	late := s.Clock().Now().Add(-time.Second)
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeComment, Target: target, ID: "1", Data: map[string]any{"body": "late"}})
	s.Advance(time.Second)
	env.GitLab.Backdate(fakes.GitLabProject, late)
	if n, gap := pollOnce(); n != 1 || gap {
		t.Fatalf("a late-committed note: %d, gap %v", n, gap)
	}
	for range 80 { // an idle hour at the 45 s cadence
		s.Advance(45 * time.Second)
		if n, gap := pollOnce(); n != 0 || gap {
			t.Fatalf("idle re-poll at %s: %d, gap %v", s.Clock().Now(), n, gap)
		}
	}
	comments(150) // two pages: within pages.max
	if n, gap := pollOnce(); n != 150 || gap {
		t.Fatalf("150 notes: %d, gap %v", n, gap)
	}
	if n, gap := pollOnce(); n != 0 || gap {
		t.Fatalf("re-poll after the burst: %d, gap %v", n, gap)
	}
	// More than pages.max pages, spread over more than overlap_s (520 notes 200 ms apart): the next poll reaches the
	// floor again. (A burst of more than pages.max pages inside overlap_s keeps the floor out of reach; pollspec
	// reports that gap once per cursor value, TestDeclaredDescending.)
	burst := b.w.Pages.Max*100 + 20
	comments(burst)
	if n, gap := pollOnce(); n != b.w.Pages.Max*100 || !gap {
		t.Fatalf("%d notes: %d reported, gap %v; want the newest %d and a gap", burst, n, gap, b.w.Pages.Max*100)
	}
	if n, gap := pollOnce(); n != 0 || gap {
		t.Fatalf("re-poll after the gap: %d, gap %v", n, gap)
	}
}

// TestNoteCursorOrderDeclared: the note watch declares cursor.order descending, as GitLab lists notes newest first.
func TestNoteCursorOrderDeclared(t *testing.T) {
	m := loadManifest(t)
	c := reflect.ValueOf(m.Watches[gitlab.KindNoteCreated].Cursor)
	f := c.FieldByName("Order")
	if !f.IsValid() {
		t.Skip("pkg/manifest has no cursor order yet")
	}
	if got := f.String(); got != "descending" {
		t.Fatalf("gitlab.note.created cursor order %q: add order: descending to its cursor in api/manifests/gitlab/v1.yaml", got)
	}
}

// glNormalizer adapts a watch kind's Normalize to the generic conformance: an event's id is the iid of the issue
// or merge request it is about (the scripted change's ID), so the run can match it with its change.
func glNormalizer(t *testing.T, m manifest.Manifest) watch.Normalizer {
	return func(kindName string, p watch.RawPage) ([]watch.Event, error) {
		k := kind(t, kindName)
		evs, err := k.Normalize(nil, kit.RawPage{Status: p.Status, Header: p.Header, Body: p.Body})
		if err != nil {
			return nil, err
		}
		checkEvents(t, m, k, evs)
		out := make([]watch.Event, 0, len(evs))
		for _, e := range evs {
			var it struct {
				IID  int64 `json:"iid"`
				Note *struct {
					IID int64 `json:"iid"` // a note activity: the iid of the issue or merge request it is on
				} `json:"note"`
				Target *struct {
					IID int64 `json:"iid"` // a to-do: the iid of the issue or merge request it is about
				} `json:"target"`
			}
			_ = json.Unmarshal(e.Item, &it)
			id := it.IID
			switch {
			case it.Note != nil:
				id = it.Note.IID
			case it.Target != nil:
				id = it.Target.IID
			}
			out = append(out, watch.Event{Type: e.Type, ID: strconv.FormatInt(id, 10)})
		}
		return out, nil
	}
}

// TestGenericWatchConformance runs every GitLab watch kind's poll spec through the broker's poll executor
// (pkg/pollspec) against the fake, at the slowest pace the caps allow: each scripted change arrives once, as its
// event, within its class's cap, and no request leaves the fence or the kind's read routes.
func TestGenericWatchConformance(t *testing.T) {
	m := loadManifest(t)
	target := strconv.Itoa(fakes.GitLabProject)
	header := map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.GitLabToken}}}
	type change struct {
		kind fakes.ChangeKind
		id   string
		data map[string]any
		ev   string // the event, "" for none of this watch kind
	}
	project := map[string]any{"project": int64(fakes.GitLabProject)}
	me := []any{fakes.GitLabUsername}
	cases := []struct {
		name    string
		kind    string
		args    map[string]any
		changes []change
	}{
		{gitlab.KindIssueChanged, gitlab.KindIssueChanged, project, []change{
			{fakes.ChangeCreate, "20", map[string]any{"title": "Uploads stall"}, "issue.created"},
			{fakes.ChangeUpdate, "2", map[string]any{"state": "closed"}, "issue.closed"},
			{fakes.ChangeCreate, "21", map[string]any{"title": "Second"}, "issue.created"},
			{fakes.ChangeCreate, "31", map[string]any{"type": "merge_request", "title": "not an issue"}, ""},
		}},
		// The account's involvement across its projects (a variant of the kind's request): only items assigned to it.
		{"issue_assignee", gitlab.KindIssueChanged, map[string]any{"involvement": "assignee"}, []change{
			{fakes.ChangeCreate, "20", map[string]any{"title": "Mine", "assignees": me}, "issue.created"},
			{fakes.ChangeCreate, "21", map[string]any{"title": "Not mine"}, ""},
			{fakes.ChangeUpdate, "2", map[string]any{"assignees": me}, "issue.updated"},
		}},
		// Reviews of the account, by its pinned id (filled in by Canonicalize).
		{"mr_reviewer", gitlab.KindMRChanged, map[string]any{"involvement": "reviewer", "account": int64(fakes.GitLabUserID)}, []change{
			{fakes.ChangeCreate, "30", map[string]any{"type": "merge_request", "title": "Review me", "reviewers": me}, "pull.created"},
			{fakes.ChangeCreate, "31", map[string]any{"type": "merge_request", "title": "Someone else's review", "reviewers": []any{"alice-dev"}}, ""},
			{fakes.ChangeUpdate, "31", map[string]any{"type": "merge_request", "reviewers": []any{"alice-dev", fakes.GitLabUsername}}, "pull.updated"},
		}},
		{"mr_assignee_in_project", gitlab.KindMRChanged, map[string]any{"involvement": "assignee", "project": int64(fakes.GitLabProject)}, []change{
			{fakes.ChangeCreate, "30", map[string]any{"type": "merge_request", "title": "Mine", "assignees": me}, "pull.created"},
			{fakes.ChangeCreate, "31", map[string]any{"type": "merge_request", "title": "Unassigned"}, ""},
		}},
		// The account's to-dos: a review request, a mention, an assignment; a comment without a mention raises none.
		{gitlab.KindTodoChanged, gitlab.KindTodoChanged, map[string]any{}, []change{
			{fakes.ChangeCreate, "30", map[string]any{"type": "merge_request", "title": "Review me", "reviewers": me}, "notification.review_requested"},
			{fakes.ChangeComment, "1", map[string]any{"body": "@" + fakes.GitLabUsername + " can you look?", "author": "alice-dev"}, "notification.mentioned"},
			{fakes.ChangeComment, "2", map[string]any{"body": "No mention here.", "author": "alice-dev"}, ""},
			{fakes.ChangeUpdate, "2", map[string]any{"assignees": me}, "notification.updated"},
		}},
		{gitlab.KindMRChanged, gitlab.KindMRChanged, project, []change{
			{fakes.ChangeCreate, "30", map[string]any{"type": "merge_request", "title": "Faster uploads"}, "pull.created"},
			{fakes.ChangeUpdate, "1", map[string]any{"type": "merge_request", "state": "merged"}, "pull.merged"},
			{fakes.ChangeCreate, "22", map[string]any{"title": "not a merge request"}, ""},
		}},
		{gitlab.KindNoteCreated, gitlab.KindNoteCreated, project, []change{
			{fakes.ChangeComment, "1", map[string]any{"body": "Same here."}, "issue.commented"},
			{fakes.ChangeComment, "1", map[string]any{"type": "merge_request", "body": "Rebased."}, "pull.commented"},
			{fakes.ChangeComment, "2", map[string]any{"body": "Again."}, "issue.commented"},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := fakes.Start(t)
			s := env.GitLab.Script
			t0 := s.Clock().Now()
			var changes []fakes.Change
			events := map[string]string{}
			for i, ch := range c.changes {
				fc := fakes.Change{At: t0.Add(time.Duration(40+70*i) * time.Second), Kind: ch.kind, Target: target, ID: ch.id, Data: ch.data}
				changes = append(changes, fc)
				events[fc.At.String()] = ch.ev
			}
			rep := watch.Run(t, watch.Case{Manifest: m, Config: connection.Config, Kind: c.kind,
				Args: c.args, Client: env.Client(), Header: header, Script: s,
				Changes: changes, Prime: true, Normalize: glNormalizer(t, m),
				Expect: func(fc fakes.Change) (watch.Event, bool) {
					ev := events[fc.At.String()]
					return watch.Event{Type: ev, ID: fc.ID}, ev != ""
				}})
			if rep.Gaps != 0 || rep.Failures != 0 {
				t.Fatalf("report %+v", rep)
			}
		})
	}
}

// FuzzCanonicalize: any argument object (as JSON decodes it) is canonicalised by every kind without a panic, or
// refused; what is accepted canonicalises to itself, and a reviewer's account is always the connection's.
func FuzzCanonicalize(f *testing.F) {
	for _, s := range []string{`{}`, `{"project":42}`, `{"project":"042"}`, `{"involvement":"assignee"}`,
		`{"involvement":"reviewer"}`, `{"involvement":"reviewer","account":7001,"project":42}`, `{"involvement":"reviewer","account":7002}`,
		`{"involvement":["author"]}`, `{"account":1e300}`, `{"project":-0}`} {
		f.Add(uint8(0), s)
		f.Add(uint8(1), s)
		f.Add(uint8(3), s)
	}
	m := loadManifestF(f)
	kinds := gitlab.Watches()
	f.Fuzz(func(t *testing.T, which uint8, raw string) {
		var args map[string]any
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&args) != nil {
			return
		}
		k := kinds[int(which)%len(kinds)]
		ctx := newStub(t, m, "gitlab.mr.list", nil)
		ctx.account = "7001"
		got, err := k.Canonicalize(ctx, args)
		if err != nil {
			return
		}
		if a, ok := got["account"]; ok && a != int64(7001) {
			t.Fatalf("account %v", a)
		}
		again, err := k.Canonicalize(ctx, got)
		if err != nil || !reflect.DeepEqual(again, got) {
			t.Fatalf("not idempotent: %v → %v, %v", got, again, err)
		}
	})
}
