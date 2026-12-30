package mattermost_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
)

// goldenEvent is an event as the normaliser goldens show it.
type goldenEvent struct {
	Type    string `json:"type"`
	Subject struct {
		Type string `json:"type"`
		ID   string `json:"id"`
		URL  string `json:"url,omitempty"`
	} `json:"subject"`
	Version string          `json:"version"`
	Time    string          `json:"time"`
	Actor   string          `json:"actor,omitempty"`
	Changes []string        `json:"changes,omitempty"`
	Item    json.RawMessage `json:"item"`
}

func golden(evs []kit.Event) []goldenEvent {
	out := make([]goldenEvent, 0, len(evs))
	for _, e := range evs {
		g := goldenEvent{Type: e.Type, Version: e.Version, Time: e.Time.Format(time.RFC3339Nano), Changes: e.Changes, Item: e.Item}
		g.Subject.Type, g.Subject.ID, g.Subject.URL = e.Subject.Type, e.Subject.ID, e.Subject.URL
		if e.Actor != nil {
			g.Actor = e.Actor.ID
		}
		out = append(out, g)
	}
	return out
}

// watchCtx is the Ctx Normalize gets: the connection only; it can't send.
func watchCtx(t testing.TB) *stubCtx {
	t.Helper()
	return newStub(t, loadManifest(t), "mattermost.post.list", func(*kit.Prepared) *kit.Response {
		t.Error("Normalize sent a request")
		return nil
	})
}

// checkEvents holds for every event: the kind's type, in the latency vocabulary; the post item type; a valid post id
// as the subject id; a version that is the creation time in milliseconds; an item that is a JSON object of the read
// op's shape; no deletion.
func checkEvents(t testing.TB, evs []kit.Event) {
	t.Helper()
	for _, e := range evs {
		if e.Type != "message.created" {
			t.Errorf("emitted %s", e.Type)
		}
		if c, err := latency.ClassOf(e.Type); err != nil || c != latency.Chat {
			t.Errorf("%s: class %v %v", e.Type, c, err)
		}
		var item mattermost.Post
		dec := json.NewDecoder(bytes.NewReader(e.Item))
		dec.DisallowUnknownFields()
		if e.Subject.Type != mattermost.ItemPost || !mattermost.ValidID(e.Subject.ID) || e.Deleted ||
			dec.Decode(&item) != nil || item.ID != e.Subject.ID || item.ChannelID != sq || e.Version != strconv.FormatInt(e.Time.UnixMilli(), 10) {
			t.Errorf("event %+v", e)
		}
		if _, err := eventref.EventID(eventref.Item{Connection: "con_x", Type: e.Subject.Type, ID: e.Subject.ID, Version: e.Version}); err != nil {
			t.Errorf("event id: %v", err)
		}
	}
}

// srcArgs are the source's canonical arguments, as the intake passes them with every page.
var srcArgs = map[string]any{"channel_id": sq}

// streamed returns the fixture WebSocket events, each one page.
func streamed(t testing.TB) []json.RawMessage {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "pages", "websocket.json"))
	if err != nil {
		t.Fatal(err)
	}
	var evs []json.RawMessage
	if err := json.Unmarshal(b, &evs); err != nil {
		t.Fatal(err)
	}
	return evs
}

// TestNormalizeGolden: the normaliser on fixture pages gives the events in testdata/events: from a since listing,
// every new live post oldest first (a reply, a system post with "type" in changes, a post edited seconds after it
// was made); deleted posts and old posts back in the listing because they were edited or reacted to are skipped, posts
// that don't parse or are filed under another id marked unusable; from the WebSocket, one event per "posted" (unusable
// for a post that doesn't parse) and nothing for hello, typing, edits or reactions.
func TestNormalizeGolden(t *testing.T) {
	k := mattermost.PostCreated
	body, err := os.ReadFile(filepath.Join("testdata", "pages", "since.json"))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := k.Normalize(watchCtx(t), kit.RawPage{Args: srcArgs, Status: 200, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	evs, lost := conformance.Usable(t, evs)
	checkEvents(t, evs)
	if len(evs) != 4 || lost != 3 {
		t.Errorf("%d events and %d unusable posts from the since listing", len(evs), lost)
	}
	testkit.GoldenJSON(t, "events/since", golden(evs))

	var all []kit.Event
	for i, page := range streamed(t) {
		evs, err := k.Normalize(watchCtx(t), kit.RawPage{Args: srcArgs, Status: 200, Body: page, Streamed: i%2 == 0})
		if err != nil {
			t.Fatalf("event %d: %v", i, err)
		}
		all = append(all, evs...)
	}
	all, lost = conformance.Usable(t, all)
	checkEvents(t, all)
	if len(all) != 2 || lost != 1 {
		t.Errorf("%d events and %d unusable posts from the WebSocket", len(all), lost)
	}
	testkit.GoldenJSON(t, "events/websocket", golden(all))
}

// TestPolledAndStreamedAgree: the same post polled and streamed gives the same subject, version and time, so its
// event id is one and the queue keeps one copy; the item is a snapshot as observed (here the poll already counts a
// reply), the same post either way.
func TestPolledAndStreamedAgree(t *testing.T) {
	k := mattermost.PostCreated
	body, _ := os.ReadFile(filepath.Join("testdata", "pages", "since.json"))
	polled, _ := k.Normalize(watchCtx(t), kit.RawPage{Args: srcArgs, Status: 200, Body: body})
	stream, _ := k.Normalize(watchCtx(t), kit.RawPage{Args: srcArgs, Status: 200, Body: streamed(t)[2], Streamed: true})
	if len(polled) == 0 || len(stream) != 1 {
		t.Fatalf("%d polled, %d streamed", len(polled), len(stream))
	}
	s := stream[0]
	i := slices.IndexFunc(polled, func(e kit.Event) bool { return e.Subject.ID == s.Subject.ID })
	if i < 0 {
		t.Fatalf("%s not polled", s.Subject.ID)
	}
	p := polled[i]
	if p.Subject != s.Subject || p.Version != s.Version || !p.Time.Equal(s.Time) || !sameMessage(p.Item, s.Item) {
		t.Errorf("polled %+v\nstreamed %+v", p, s)
	}
}

// sameMessage reports whether two items are the same post with the same text.
func sameMessage(a, b json.RawMessage) bool {
	var x, y mattermost.Post
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && x.ID == y.ID && x.Message == y.Message
}

// TestNormalizeRefuses: pages neither the poll nor the stream can have produced, and pages without the source's
// arguments, are ErrPage; a post of another channel than the source's, or a streamed post whose channel isn't its
// broadcast channel (or without one), is ErrForeignChannel, and carries no content out.
func TestNormalizeRefuses(t *testing.T) {
	k := mattermost.PostCreated
	for _, tc := range []struct {
		name string
		page kit.RawPage
		want error
	}{
		{"failed status", kit.RawPage{Args: srcArgs, Status: 500, Body: []byte(`{"posts":{}}`)}, mattermost.ErrPage},
		{"not json", kit.RawPage{Args: srcArgs, Status: 200, Body: []byte(`<html>`)}, mattermost.ErrPage},
		{"an array", kit.RawPage{Args: srcArgs, Status: 200, Body: []byte(`[]`)}, mattermost.ErrPage},
		{"an error object", kit.RawPage{Args: srcArgs, Status: 200, Body: []byte(`{"id":"api.x","message":"y"}`)}, mattermost.ErrPage},
		{"posts not an object", kit.RawPage{Args: srcArgs, Status: 200, Body: []byte(`{"order":[],"posts":[1]}`)}, mattermost.ErrPage},
		{"streamed, broadcast elsewhere", kit.RawPage{Args: srcArgs, Status: 200, Streamed: true, Body: []byte(`{"event":"posted","data":{"post":` +
			mustQuote(`{"id":"kelsopost0000000000000000a","channel_id":"`+sq+`","create_at":1,"message":"secret"}`) +
			`},"broadcast":{"channel_id":"` + prv + `"}}`)}, mattermost.ErrForeignChannel},
		{"streamed, no broadcast", kit.RawPage{Args: srcArgs, Status: 200, Body: []byte(`{"event":"posted","data":{"post":` +
			mustQuote(`{"id":"kelsopost0000000000000000a","channel_id":"`+sq+`","create_at":1,"message":"secret"}`) + `},"broadcast":{}}`)}, mattermost.ErrForeignChannel},
		{"streamed, another source's channel", kit.RawPage{Args: map[string]any{"channel_id": prv}, Status: 200, Streamed: true,
			Body: []byte(`{"event":"posted","data":{"post":` +
				mustQuote(`{"id":"kelsopost0000000000000000a","channel_id":"`+sq+`","create_at":1,"message":"secret"}`) +
				`},"broadcast":{"channel_id":"` + sq + `"}}`)}, mattermost.ErrForeignChannel},
		{"polled, another channel's post", kit.RawPage{Args: srcArgs, Status: 200, Body: []byte(`{"order":["kelsopost0000000000000000a"],` +
			`"posts":{"kelsopost0000000000000000a":{"id":"kelsopost0000000000000000a","channel_id":"` + prv +
			`","create_at":1,"update_at":1,"message":"secret"}}}`)}, mattermost.ErrForeignChannel},
		{"no arguments", kit.RawPage{Status: 200, Body: streamed(t)[2], Streamed: true}, mattermost.ErrPage},
		{"no arguments, polled", kit.RawPage{Status: 200, Body: []byte(`{"order":[],"posts":{}}`)}, mattermost.ErrPage},
		{"a channel name as argument", kit.RawPage{Args: map[string]any{"channel_id": "town-square"}, Status: 200,
			Body: []byte(`{"order":[],"posts":{}}`)}, mattermost.ErrPage},
	} {
		evs, err := k.Normalize(watchCtx(t), tc.page)
		if !errors.Is(err, tc.want) || len(evs) != 0 {
			t.Errorf("%s: %v %v", tc.name, evs, err)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: content in the error", tc.name)
		}
	}
	// No ctx (as the intake may call it without a connection): no permalink, the same events otherwise.
	evs, err := k.Normalize(nil, kit.RawPage{Args: srcArgs, Status: 200, Body: streamed(t)[2], Streamed: true})
	if err != nil || len(evs) != 1 || evs[0].Subject.URL != "" {
		t.Errorf("without ctx: %+v %v", evs, err)
	}
}

// TestCanonicalize: the channel id is the canonical form, idempotently; names, other arguments and other types are
// invalid_input.
func TestCanonicalize(t *testing.T) {
	k := mattermost.PostCreated
	got, err := k.Canonicalize(nil, map[string]any{"channel_id": sq})
	if err != nil || !maps.Equal(got, map[string]any{"channel_id": sq}) {
		t.Fatalf("%v %v", got, err)
	}
	if again, err := k.Canonicalize(nil, got); err != nil || !maps.Equal(again, got) {
		t.Errorf("not idempotent: %v %v", again, err)
	}
	for _, bad := range []map[string]any{
		{}, {"channel_id": "town-square"}, {"channel_id": strings.ToUpper(sq)}, {"channel_id": 42},
		{"channel_id": sq, "team_id": fakes.MattermostTeamID}, {"channel": sq},
	} {
		if _, err := k.Canonicalize(nil, bad); classOf(err) != "invalid_input" {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

// TestWatchSpec: the Go kind names the manifest's read op, its identity type, the event types of its watches section
// and an arguments schema that is a closed JSON object schema; it is registered with the section enabled.
func TestWatchSpec(t *testing.T) {
	m := loadManifest(t)
	s := mattermost.PostCreated.Spec()
	sec := watchSection(t)
	w, ok := sec[s.Kind]
	if !ok || s.Op != w.Op || manifest.ItemType(s.Kind) != s.Item {
		t.Fatalf("spec %+v, section %+v", s, sec)
	}
	for _, o := range m.Ops {
		if manifest.OpRef(o) == s.Op && (o.Identity == nil || o.Identity.Type != s.Item || o.Identity.ID != w.Item.ID) {
			t.Errorf("op identity %+v", o.Identity)
		}
	}
	if got, want := slices.Sorted(slices.Values(s.Events)), slices.Sorted(maps.Keys(w.Events)); !slices.Equal(got, want) {
		t.Errorf("events %v, section %v", got, want)
	}
	var schema map[string]any
	if err := json.Unmarshal(s.Args, &schema); err != nil || schema["type"] != "object" || schema["additionalProperties"] != false {
		t.Errorf("args schema %s", s.Args)
	}
	if ws := mattermost.Connector().Watches; len(ws) != len(m.Watches) || ws[0].Spec().Kind != s.Kind ||
		ws[1].Spec().Kind != mattermost.KindPostMentioned || ws[2].Spec().Kind != mattermost.KindPostDMCreated ||
		ws[3].Spec().Kind != mattermost.KindPostMentionCreated {
		t.Error("the kind and the manifest's watches section are registered together")
	}
}

// watchSection decodes testdata/watch_section.json strictly: the section the manifest carries, with the poll
// contract's render unix_ms and item.order (pkg/manifest).
func watchSection(t testing.TB) map[string]manifest.WatchSpec {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "watch_section.json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var sec map[string]manifest.WatchSpec
	if err := dec.Decode(&sec); err != nil {
		t.Fatal(err)
	}
	w := sec[mattermost.KindPostCreated]
	if w.Cursor.Render != manifest.RenderUnixMs || w.Item.Order != "/order" {
		t.Errorf("the section's contract fields: cursor %+v item %+v", w.Cursor, w.Item)
	}
	return sec
}

// TestWatchSectionLints: the manifest as loaded carries the section of testdata/watch_section.json, and it passes
// the manifest lint with no finding (route of its op, item identity, cursor, item order, cadence, events and classes,
// stream, rate group budget).
func TestWatchSectionLints(t *testing.T) {
	m := loadManifest(t)
	sec := watchSection(t)
	if !reflect.DeepEqual(m.Watches, sec) {
		t.Errorf("the manifest's watches section isn't testdata/watch_section.json:\n%+v\n%+v", m.Watches, sec)
	}
	for _, f := range manifest.Lint(m) {
		t.Error(f.String())
	}
	if !manifest.SourcesAtCapFits(m, "rest") {
		t.Error("sources_at_cap doesn't fit at the kind's cap")
	}
}

// TestWatchAgainstFake: scripted posts reach the WebSocket, which pushes every channel the account is in; filtered
// on the stream's target pointer as the broker does, the watched channel's "posted" events normalise to the same
// events as the since listing the reconcile poll reads (thread replies included), and typing, edits and other
// channels give none. After an idle hour the next post still arrives on both paths.
func TestWatchAgainstFake(t *testing.T) {
	m := loadManifest(t)
	env := fakes.Start(t)
	mm := env.Mattermost
	sock, err := fakes.DialMattermost(env, fakes.MattermostToken, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sock.Close() }()
	if _, err := sock.Next(); err != nil { // hello
		t.Fatal(err)
	}
	k := mattermost.PostCreated
	args, err := k.Canonicalize(nil, map[string]any{"channel_id": sq})
	if err != nil {
		t.Fatal(err)
	}
	target := m.Streams[0].Targets["channel_id"]
	start := env.Clock.Now()
	at := func(d time.Duration) time.Time { return start.Add(d) }
	mm.Script.At(
		fakes.Change{At: at(time.Second), Kind: fakes.ChangeMessage, Target: sq, ID: "kelsopost00000000000000101", Data: map[string]any{"message": "first"}},
		fakes.Change{At: at(2 * time.Second), Kind: fakes.ChangeComment, Target: sq, Data: map[string]any{"event": "typing"}},
		fakes.Change{At: at(3 * time.Second), Kind: fakes.ChangeMessage, Target: prv, ID: "kelsopost00000000000000102", Data: map[string]any{"message": "other channel"}},
		fakes.Change{At: at(4 * time.Second), Kind: fakes.ChangeMessage, Target: sq, ID: "kelsopost00000000000000103",
			Data: map[string]any{"message": "a reply", "root_id": "kelsopost00000000000000101", "user": fakes.MattermostUserID}},
		fakes.Change{At: at(5 * time.Second), Kind: fakes.ChangeUpdate, Target: sq, ID: "kelsopost00000000000000101", Data: map[string]any{"message": "first, edited"}},
		fakes.Change{At: at(time.Hour + 6*time.Second), Kind: fakes.ChangeMessage, Target: sq, ID: "kelsopost00000000000000104", Data: map[string]any{"message": "after an idle hour"}},
	)
	mm.Script.Advance(time.Hour + 10*time.Second)

	// The stream: read the frames the six changes produced for this socket (five; the private channel's message
	// comes too, since the account is a member), filter by the target pointer, normalise.
	var streamedEvs []kit.Event
	dropped := 0
	for range 6 {
		frame, err := sock.Next()
		if err != nil {
			t.Fatal(err)
		}
		var v any
		_ = json.Unmarshal(frame, &v)
		if ch, _ := pointer(v, target).(string); ch != args["channel_id"] {
			dropped++
			continue
		}
		evs, err := k.Normalize(watchCtx(t), kit.RawPage{Args: srcArgs, Status: 200, Body: frame, Streamed: true})
		if err != nil {
			t.Fatal(err)
		}
		streamedEvs = append(streamedEvs, evs...)
	}
	if dropped != 1 {
		t.Errorf("%d frames dropped by the target filter", dropped)
	}

	// The reconcile poll: the since listing from the start, as the section's request renders it.
	polled := pollSince(t, env, sq, start)
	if ids(streamedEvs) != "kelsopost00000000000000101 kelsopost00000000000000103 kelsopost00000000000000104" || ids(polled) != ids(streamedEvs) {
		t.Errorf("streamed %s, polled %s", ids(streamedEvs), ids(polled))
	}
	for i := range polled {
		if polled[i].Version != streamedEvs[i].Version || polled[i].Subject != streamedEvs[i].Subject {
			t.Errorf("event %d: polled %+v streamed %+v", i, polled[i], streamedEvs[i])
		}
	}
	// The post after the idle hour carries its scripted time, so the latency probe measures from it.
	if last := polled[len(polled)-1]; !last.Time.Equal(at(time.Hour + 6*time.Second)) {
		t.Errorf("time %v", last.Time)
	}
}

func pollSince(t *testing.T, env *fakes.Env, channel string, since time.Time) []kit.Event {
	t.Helper()
	req, err := newRequest("https://"+fakes.HostMattermost+"/api/v4/channels/"+channel+"/posts?since="+strconv.FormatInt(since.UnixMilli(), 10), fakes.MattermostToken)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	evs, err := mattermost.PostCreated.Normalize(watchCtx(t), kit.RawPage{Args: srcArgs, Status: resp.StatusCode, Header: resp.Header, Body: buf.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	checkEvents(t, evs)
	return evs
}

func ids(evs []kit.Event) string {
	var out []string
	for _, e := range evs {
		out = append(out, e.Subject.ID)
	}
	return strings.Join(out, " ")
}

// pointer resolves a JSON pointer in a decoded value (the broker's target filter, for the test).
func pointer(v any, p string) any {
	for _, tok := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[tok]
	}
	return v
}

// FuzzNormalize: any page, polled or streamed, gives events that pass checkEvents or an error, never a panic; an
// error carries no page content.
func FuzzNormalize(f *testing.F) {
	body, _ := os.ReadFile(filepath.Join("testdata", "pages", "since.json"))
	f.Add(body, false)
	for _, e := range streamed(f) {
		f.Add([]byte(e), true)
	}
	f.Add([]byte(`{"order":["a"],"posts":{"a":{"id":"a"}}}`), false)
	f.Add([]byte(`{"event":"posted","data":{"post":"{\"id\":1}"},"broadcast":{"channel_id":5}}`), true)
	f.Fuzz(func(t *testing.T, body []byte, isStream bool) {
		evs, err := mattermost.PostCreated.Normalize(nil, kit.RawPage{Args: srcArgs, Status: 200, Body: body, Streamed: isStream})
		if err != nil {
			if len(evs) != 0 || (!errors.Is(err, mattermost.ErrPage) && !errors.Is(err, mattermost.ErrForeignChannel)) {
				t.Fatalf("%v %v", evs, err)
			}
			return
		}
		evs, _ = conformance.Usable(t, evs)
		checkEvents(t, evs)
	})
}

// TestOldPostTouchedIsNoNewMessage: a post edited and reacted to an hour after it was made comes back in the since
// listing (Mattermost moves its update_at), but it is not announced again as a new message; the stream pushes no
// "posted" for either change.
func TestOldPostTouchedIsNoNewMessage(t *testing.T) {
	env := fakes.Start(t)
	mm := env.Mattermost
	start := env.Clock.Now()
	const id = "kelsopost00000000000000201"
	mm.Script.At(fakes.Change{At: start.Add(time.Second), Kind: fakes.ChangeMessage, Target: sq, ID: id,
		Data: map[string]any{"message": "first", "user": fakes.MattermostUserID}})
	mm.Script.Advance(10 * time.Second)
	if got := ids(pollSince(t, env, sq, start)); got != id {
		t.Fatalf("first poll: %q", got)
	}
	sock, err := fakes.DialMattermost(env, fakes.MattermostToken, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sock.Close() }()
	if _, err := sock.Next(); err != nil { // hello
		t.Fatal(err)
	}
	cursor := env.Clock.Now()
	mm.Script.At(fakes.Change{At: start.Add(time.Hour), Kind: fakes.ChangeUpdate, Target: sq, ID: id, Data: map[string]any{"message": "first, edited"}})
	mm.Script.Advance(time.Hour)
	react, err := http.NewRequest(http.MethodPost, "https://"+fakes.HostMattermost+"/api/v4/reactions",
		strings.NewReader(`{"user_id":"`+fakes.MattermostUserID+`","post_id":"`+id+`","emoji_name":"eyes"}`))
	if err != nil {
		t.Fatal(err)
	}
	react.Header.Set("Authorization", "Bearer "+fakes.MattermostToken)
	react.Header.Set("Content-Type", "application/json")
	resp, err := env.Client().Do(react)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("reaction: %d", resp.StatusCode)
	}

	// The listing since the last poll has the post again; the normaliser gives nothing for it.
	listing, err := newRequest("https://"+fakes.HostMattermost+"/api/v4/channels/"+sq+"/posts?since="+
		strconv.FormatInt(cursor.Add(-5*time.Second).UnixMilli(), 10), fakes.MattermostToken)
	if err != nil {
		t.Fatal(err)
	}
	lr, err := env.Client().Do(listing)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(lr.Body)
	_ = lr.Body.Close()
	if !bytes.Contains(buf.Bytes(), []byte(id)) {
		t.Fatalf("the listing doesn't return the touched post, so this test proves nothing: %s", buf.String())
	}
	if evs := pollSince(t, env, sq, cursor.Add(-5*time.Second)); len(evs) != 0 {
		t.Errorf("polled after the edit and reaction: %s", ids(evs))
	}
	// The stream: the edit's frame (post_edited) gives nothing either.
	frame, err := sock.Next()
	if err != nil {
		t.Fatal(err)
	}
	if evs, err := mattermost.PostCreated.Normalize(watchCtx(t), kit.RawPage{Args: srcArgs, Status: 200, Body: frame, Streamed: true}); err != nil || len(evs) != 0 {
		t.Errorf("streamed edit: %v %v", evs, err)
	}
}
