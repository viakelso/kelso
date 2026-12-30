package telegram_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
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
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
)

func updateKind() kit.WatchKind { return telegram.Watches()[0] }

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

// checkEvents holds for every event: a type the kind declares, in the latency vocabulary (class chat); the kind's
// item type; a positive numeric subject id equal to the version; a time; an item that is a JSON object naming its
// chat; no deletion; a valid event id.
func checkEvents(t testing.TB, evs []kit.Event) {
	t.Helper()
	s := updateKind().Spec()
	for _, e := range evs {
		if !slices.Contains(s.Events, e.Type) {
			t.Errorf("emitted %s", e.Type)
		}
		if c, err := latency.ClassOf(e.Type); err != nil || c != latency.Chat {
			t.Errorf("%s: class %v, %v", e.Type, c, err)
		}
		if e.Subject.Type != s.Item || e.Version != e.Subject.ID || e.Time.IsZero() || e.Deleted {
			t.Errorf("event %+v", e)
		}
		if n, err := strconv.ParseInt(e.Subject.ID, 10, 64); err != nil || n <= 0 {
			t.Errorf("subject id %q", e.Subject.ID)
		}
		var item telegram.Update
		if err := json.Unmarshal(e.Item, &item); err != nil || item.Chat.ID == 0 || strconv.FormatInt(item.UpdateID, 10) != e.Subject.ID {
			t.Errorf("item %s: %v", e.Item, err)
		}
		if e.Subject.URL != "" && !strings.HasPrefix(e.Subject.URL, "https://t.me/") {
			t.Errorf("url %q", e.Subject.URL)
		}
		if _, err := eventref.EventID(eventref.Item{Connection: "con_x", Type: e.Subject.Type, ID: e.Subject.ID, Version: e.Version}); err != nil {
			t.Errorf("event id: %v", err)
		}
	}
}

// TestNormalizeGolden: the normaliser on a fixture page (testdata/pages/updates.json) gives the events in
// testdata/events: a message, an edit, a channel post and its edit, a reaction by a user and an anonymous one, a
// service message (its kind in changes), a private message; updates of other kinds are skipped, those without a
// date, with a bad id, with two kinds, or not objects unusable.
func TestNormalizeGolden(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "pages", "updates.json"))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := updateKind().Normalize(nil, kit.RawPage{Status: 200, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	evs, lost := conformance.Usable(t, evs)
	if lost != 5 {
		t.Errorf("%d unusable updates, want 5", lost)
	}
	checkEvents(t, evs)
	var types []string
	for _, e := range evs {
		types = append(types, e.Type)
	}
	want := []string{"message.created", "message.edited", "message.created", "message.edited", "message.reacted",
		"message.reacted", "message.created", "message.created"}
	if !slices.Equal(types, want) {
		t.Errorf("types %v, want %v", types, want)
	}
	if len(evs) == len(want) && !slices.Equal(evs[6].Changes, []string{"new_chat_members"}) {
		t.Errorf("service message changes %v", evs[6].Changes)
	}
	testkit.GoldenJSON(t, "events/updates", golden(evs))
}

// TestNormalizePages: a failed or non-list answer is ErrPage; an empty list is no events.
func TestNormalizePages(t *testing.T) {
	for _, tc := range []struct {
		page kit.RawPage
		err  bool
	}{
		{kit.RawPage{Status: 200, Body: []byte(`{"ok":true,"result":[]}`)}, false},
		{kit.RawPage{Body: []byte(" {\"ok\":true,\"result\":[]} \n")}, false},
		{kit.RawPage{Status: 409, Body: []byte(`{"ok":false,"error_code":409}`)}, true},
		{kit.RawPage{Status: 200, Body: []byte(`{"ok":false,"error_code":409}`)}, true},
		{kit.RawPage{Status: 200, Body: []byte(`{"ok":true}`)}, true},
		{kit.RawPage{Status: 200, Body: []byte(`{"ok":true,"result":{}}`)}, true},
		{kit.RawPage{Status: 200, Body: []byte(`[]`)}, true},
		{kit.RawPage{Status: 200, Body: []byte(`{`)}, true},
		{kit.RawPage{Status: 200}, true},
	} {
		evs, err := updateKind().Normalize(nil, tc.page)
		if (err != nil) != tc.err || len(evs) != 0 || (err != nil && !errors.Is(err, telegram.ErrPage)) {
			t.Errorf("%d %q: %v, %v", tc.page.Status, tc.page.Body, evs, err)
		}
	}
}

// TestCanonicalize: the watch arguments are {"chat_id": id}; the id may come as a JSON number or a decimal string
// and canonicalises to an int64; canonicalisation is idempotent; anything else is invalid_input.
func TestCanonicalize(t *testing.T) {
	const id = int64(fakes.TelegramSupergroup)
	for _, args := range []map[string]any{
		{"chat_id": float64(id)}, {"chat_id": json.Number("-1001000000042")}, {"chat_id": "-1001000000042"},
		{"chat_id": "-0001001000000042"}, {"chat_id": id}, {"chat_id": int(id)},
	} {
		got, err := updateKind().Canonicalize(nil, args)
		if err != nil || !reflect.DeepEqual(got, map[string]any{"chat_id": id}) {
			t.Errorf("Canonicalize(%v) = %v, %v", args, got, err)
			continue
		}
		if again, err := updateKind().Canonicalize(nil, got); err != nil || !reflect.DeepEqual(again, got) {
			t.Errorf("not idempotent: %v → %v, %v", got, again, err)
		}
	}
	for _, args := range []map[string]any{
		nil, {}, {"chat_id": 0}, {"chat_id": 1.5}, {"chat_id": "@widgets_team"}, {"chat_id": float64(1 << 60)},
		{"chat_id": true}, {"chat_id": nil}, {"chat_id": []any{1}}, {"chat_id": 501, "thread": 1},
		{"chat_id": json.Number("1e3")}, {"chat_id": strings.Repeat("x", 100)},
	} {
		_, err := updateKind().Canonicalize(nil, args)
		var ce *kit.CallError
		if !errorsAs(err, &ce) || ce.Code != problem.InvalidInput {
			t.Errorf("Canonicalize(%v) = %v, want invalid_input", args, err)
		}
	}
	// An unknown argument is refused with fixed text; the caller's key is never quoted.
	const key = "bogus-key-from-the-caller"
	_, err := updateKind().Canonicalize(nil, map[string]any{"chat_id": 501, key: 1})
	var ce *kit.CallError
	if !errorsAs(err, &ce) || ce.Reason != "unknown watch argument; the only one is chat_id" || strings.Contains(err.Error(), key) {
		t.Errorf("unknown argument: %v", err)
	}
}

// TestWatchKindMatchesPending: the Go kind is the manifest's watch, with the read op's identity
// type, the same event types and a JSON object arguments schema; the section's item pointers are the op's identity.
func TestWatchKindMatchesPending(t *testing.T) {
	m := loadManifest(t)
	s := updateKind().Spec()
	w, ok := m.Watches[s.Kind]
	if !ok || s.Kind != telegram.KindUpdateReceived || s.Op != w.Op {
		t.Fatalf("spec %+v, manifest %+v", s, w)
	}
	var op manifest.Op
	for _, o := range m.Ops {
		if manifest.OpRef(o) == w.Op {
			op = o
		}
	}
	if op.Identity == nil || op.Identity.Type != s.Item || manifest.ItemType(s.Kind) != s.Item || op.Identity.ID != w.Item.ID {
		t.Errorf("item %s, op identity %+v, watch item %+v", s.Item, op.Identity, w.Item)
	}
	if got, want := slices.Sorted(slices.Values(s.Events)), slices.Sorted(maps.Keys(w.Events)); !slices.Equal(got, want) {
		t.Errorf("events %v, manifest %v", got, want)
	}
	var schema map[string]any
	if err := json.Unmarshal(s.Args, &schema); err != nil || schema["type"] != "object" || schema["additionalProperties"] != false {
		t.Errorf("args schema %s", s.Args)
	}
	if w.Deletions {
		t.Error("the kind reports deletions; Telegram doesn't tell a bot about them")
	}
	// The poll and the stream ask for the kinds the per-chat normaliser reads and the bot's membership changes the
	// account-wide kind reads (1.6.0), and nothing else.
	allowed, _ := json.Marshal(telegram.StreamUpdates)
	if want := append(slices.Clone(telegram.AllowedUpdates), telegram.KindMyChatMember); !slices.Equal(telegram.StreamUpdates, want) {
		t.Errorf("stream updates %v, want %v", telegram.StreamUpdates, want)
	}
	if w.Request.Query["allowed_updates"] != string(allowed) || m.Streams[0].Connect.Query["allowed_updates"] != string(allowed) {
		t.Error("the poll asks for other update kinds than the normalisers read")
	}
}

// TestItemIdentityAgrees (23 Taint): the item ids the poll spec finds on a raw page are the events'
// subject ids plus the skipped updates', and telegram.update.list's identity finds the ids of the chat's events in its
// output for the same answer, so an update named after an event and read through the op have one item reference.
func TestItemIdentityAgrees(t *testing.T) {
	m := loadManifest(t)
	body, err := os.ReadFile(filepath.Join("testdata", "pages", "updates.json"))
	if err != nil {
		t.Fatal(err)
	}
	w := m.Watches[telegram.KindUpdateReceived]
	evs, err := updateKind().Normalize(nil, kit.RawPage{Status: 200, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	evs, _ = conformance.Usable(t, evs)
	var subjects, chatSubjects []string
	for _, e := range evs {
		subjects = append(subjects, e.Subject.ID)
		var u telegram.Update
		if json.Unmarshal(e.Item, &u) == nil && u.Chat.ID == fakes.TelegramSupergroup {
			chatSubjects = append(chatSubjects, e.Subject.ID)
		}
	}
	pageIDs, err := manifest.ItemIDs(body, w.Item.List, w.Item.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range subjects {
		if !slices.Contains(pageIDs, s) {
			t.Errorf("subject %s is not among the page's item ids %v", s, pageIDs)
		}
	}
	ctx := newStub(t, m, "telegram.update.list", func(*kit.Prepared) *kit.Response { return jsonResp(200, string(body)) })
	out, err := telegram.UpdateList.Invoke(ctx, json.RawMessage(`{"chat_id":`+strconv.Itoa(fakes.TelegramSupergroup)+`}`))
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(out)
	var op manifest.Op
	for _, o := range m.Ops {
		if o.ID == "telegram.update.list" {
			op = o
		}
	}
	opIDs, err := manifest.ItemIDs(doc, op.Identity.List, op.Identity.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(chatSubjects) == 0 || !slices.Equal(opIDs, chatSubjects) {
		t.Errorf("op item ids %v, the chat's event subjects %v", opIDs, chatSubjects)
	}
}

// FuzzNormalize: any page gives events that hold checkEvents, or ErrPage, without a panic; the same page gives the
// same events.
func FuzzNormalize(f *testing.F) {
	b, err := os.ReadFile(filepath.Join("testdata", "pages", "updates.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add([]byte(`{"ok":true,"result":[{"update_id":1,"message":{"message_id":1,"date":-62135596801,"chat":{"id":1}}}]}`))
	f.Add([]byte(`{"ok":true,"result":[{"update_id":1,"message_reaction":{"message_id":1,"date":1,"chat":{"id":1},"new_reaction":[{"type":"emoji","emoji":"\u202e"}]}}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		evs, err := updateKind().Normalize(nil, kit.RawPage{Status: 200, Body: body})
		if err != nil {
			if !errors.Is(err, telegram.ErrPage) || len(evs) != 0 {
				t.Fatalf("%v with %d events", err, len(evs))
			}
			return
		}
		again, _ := updateKind().Normalize(nil, kit.RawPage{Status: 200, Body: body})
		if !reflect.DeepEqual(evs, again) {
			t.Fatal("not deterministic")
		}
		evs, _ = conformance.Usable(t, evs)
		checkEvents(t, evs)
	})
}

// FuzzParseUpdate: any update parses or is refused without a panic; a parsed update has a positive id, a known
// kind, a non-zero chat and exactly the part its kind has.
func FuzzParseUpdate(f *testing.F) {
	f.Add([]byte(`{"update_id":1,"message":{"message_id":1,"date":1,"chat":{"id":5,"type":"private"},"text":"x"}}`))
	f.Add([]byte(`{"update_id":2,"message_reaction":{"message_id":1,"date":1,"chat":{"id":-5},"old_reaction":null}}`))
	f.Add([]byte(`{"update_id":3,"channel_post":null,"message":{"message_id":1,"date":1,"chat":{"id":5}}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		u, ok := telegram.ParseUpdate(raw)
		if !ok {
			return
		}
		if u.UpdateID <= 0 || u.UpdateID > telegram.MaxID || !slices.Contains(telegram.AllowedUpdates, u.Kind) || u.Chat.ID == 0 ||
			(u.Kind == telegram.KindMessageReaction) != (u.Reaction != nil) || (u.Message == nil) == (u.Reaction == nil) {
			t.Fatalf("ParseUpdate(%q) = %+v", raw, u)
		}
	})
}

// longPoll stands in for the broker's long-poll stream (watch.go, requirements 1, 2 and 4): one
// consumer per bot, the stream's connect request with {cursor.offset} the committed cursor, the next cursor the
// largest update_id + 1, committed on ack, and each update routed to the source whose chat_id its target pointer
// (with the "*" member) names.
type longPoll struct {
	t      *testing.T
	env    *fakes.Env
	stream manifest.Stream
	cursor int64 // committed; 0 before the first commit (no offset sent)
	// noWait replaces the held timeout with 0, for a poll that must answer at once when nothing is pending
	// (conformance/fakes TestTelegramLongPollAndConflicts holds requests on the script clock).
	noWait bool
}

// poll sends the connect request with the committed cursor and returns the raw page and the next cursor.
func (p *longPoll) poll() ([]byte, int64) {
	p.t.Helper()
	q := url.Values{}
	for k, v := range p.stream.Connect.Query {
		if v == "{cursor.offset}" {
			if p.cursor == 0 {
				continue
			}
			v = strconv.FormatInt(p.cursor, 10)
		}
		if k == "timeout" && p.noWait {
			v = "0"
		}
		q.Set(k, v)
	}
	u := "https://" + fakes.HostTelegram + "/bot" + fakes.TelegramBotToken + p.stream.Connect.Path + "?" + q.Encode()
	req, err := http.NewRequestWithContext(p.t.Context(), p.stream.Connect.Method, u, nil)
	if err != nil {
		p.t.Fatal(err)
	}
	resp, err := p.env.Client().Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if e := telegram.ErrorFor(&kit.Response{Status: resp.StatusCode, Header: resp.Header, Body: body}, time.Now()); e != nil {
		p.t.Fatalf("poll: %v", e)
	}
	next := p.cursor
	ids, err := manifest.ItemIDs(body, "/result", p.stream.Resume)
	if err != nil {
		p.t.Fatal(err)
	}
	for _, s := range ids {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n+1 > next {
			next = n + 1
		}
	}
	return body, next
}

// target resolves a target pointer whose first member is "*" on one raw update: the one member that has the
// rest of the path; none or several is no target.
func target(raw json.RawMessage, pointer string) (string, bool) {
	rest, ok := strings.CutPrefix(pointer, "/*/")
	if !ok {
		return "", false
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return "", false
	}
	found := ""
	n := 0
	for _, v := range obj {
		cur := v
		hit := true
		for _, part := range strings.Split(rest, "/") {
			var m map[string]json.RawMessage
			if json.Unmarshal(cur, &m) != nil || m[part] == nil {
				hit = false
				break
			}
			cur = m[part]
		}
		if hit {
			found, n = string(cur), n+1
		}
	}
	return found, n == 1
}

// route keeps the updates of a page whose target is chat, as the stream's target filter does.
func route(t *testing.T, body []byte, pointer string, chat int64) []byte {
	t.Helper()
	var env struct {
		OK     bool              `json:"ok"`
		Result []json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	kept := []json.RawMessage{}
	for _, r := range env.Result {
		if id, ok := target(r, pointer); ok && id == strconv.FormatInt(chat, 10) {
			kept = append(kept, r)
		}
	}
	b, _ := json.Marshal(map[string]any{"ok": true, "result": kept})
	return b
}

// TestWatchAgainstFake drives the fake's change script through the stream's request and the normaliser: a source on
// the supergroup sees a new message, its edit, a reaction and a service message, and not the channel's post or the
// private message; a page re-read before the commit gives the same event ids; after the commit the updates don't
// come back; a webhook on the bot is a conflict naming another program.
func TestWatchAgainstFake(t *testing.T) {
	m := loadManifest(t)
	env := fakes.Start(t)
	tg := env.Telegram
	at := env.Clock.Now()
	sg, ch := strconv.Itoa(fakes.TelegramSupergroup), strconv.Itoa(fakes.TelegramChannel)
	tg.Script.At(
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: sg, Data: map[string]any{"text": "Runner is back.", "from": fakes.TelegramCarol}},
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, Target: sg, ID: "10", Data: map[string]any{"text": "The deploy is green."}},
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, Target: sg, ID: "10", Data: map[string]any{"reaction": "👍", "from": fakes.TelegramCarol}},
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: ch, Data: map[string]any{"text": "Release 1.6"}},
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: sg, Data: map[string]any{"service": "new_chat_members", "from": fakes.TelegramCarol}},
	)
	p := &longPoll{t: t, env: env, stream: m.Streams[0]}
	pointer := p.stream.Targets["chat_id"]

	events := func(body []byte) ([]string, []string) {
		evs, err := updateKind().Normalize(nil, kit.RawPage{Status: 200, Body: route(t, body, pointer, fakes.TelegramSupergroup)})
		if err != nil {
			t.Fatal(err)
		}
		checkEvents(t, evs)
		var types, ids []string
		for _, e := range evs {
			types = append(types, e.Type)
			id, err := eventref.EventID(eventref.Item{Connection: connection.ID, Type: e.Subject.Type, ID: e.Subject.ID, Version: e.Version})
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		return types, ids
	}

	body, next := p.poll()
	types, ids := events(body)
	// The fixtures' pending message 12 in the supergroup first, then the script's changes in order.
	want := []string{"message.created", "message.created", "message.edited", "message.reacted", "message.created"}
	if !slices.Equal(types, want) {
		t.Fatalf("events %v, want %v", types, want)
	}
	// Not acked: the same page comes again, with the same event ids (the queue keeps one copy).
	again, _ := p.poll()
	if _, againIDs := events(again); !slices.Equal(againIDs, ids) {
		t.Errorf("re-read ids %v, want %v", againIDs, ids)
	}
	// Acked: the offset confirms every update below it, of every chat.
	p.cursor, p.noWait = next, true
	if body, _ := p.poll(); !strings.Contains(string(body), `"result":[]`) {
		t.Errorf("after the commit: %s", body)
	}
	if n := len(tg.Pending()); n != 0 {
		t.Errorf("%d updates still pending at Telegram", n)
	}

	// A webhook set by another program: the poll is a conflict that names it, not a page.
	tg.SetWebhook("https://example.org/hook")
	resp, err := env.Client().Get("https://" + fakes.HostTelegram + "/bot" + fakes.TelegramBotToken + "/getUpdates?timeout=0")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	e := telegram.ErrorFor(&kit.Response{Status: resp.StatusCode, Header: resp.Header, Body: b}, time.Now())
	if e == nil || e.Class != kit.ErrConflict || !strings.Contains(e.Message, "another program uses this bot token") {
		t.Errorf("webhook: %+v", e)
	}
	if _, err := updateKind().Normalize(nil, kit.RawPage{Status: resp.StatusCode, Body: b}); !errors.Is(err, telegram.ErrPage) {
		t.Errorf("a conflict page normalised: %v", err)
	}
}

// TestTargetPointer: the stream's wildcard pointer names the chat of each update kind, and nothing for an update
// with no kind or with two.
func TestTargetPointer(t *testing.T) {
	pointer := loadManifest(t).Streams[0].Targets["chat_id"]
	for raw, want := range map[string]string{
		`{"update_id":1,"message":{"chat":{"id":-5}}}`:                          "-5",
		`{"update_id":1,"edited_channel_post":{"chat":{"id":-1001}}}`:           "-1001",
		`{"update_id":1,"message_reaction":{"chat":{"id":501},"message_id":3}}`: "501",
		`{"update_id":1}`: "",
		`{"update_id":1,"message":{"chat":{"id":1}},"channel_post":{"chat":{"id":2}}}`: "",
		`{"update_id":1,"callback_query":{"from":{"id":1}}}`:                           "",
	} {
		got, ok := target(json.RawMessage(raw), pointer)
		if (want == "") == ok || got != want && ok {
			t.Errorf("%s: %q %v, want %q", raw, got, ok, want)
		}
	}
}

// TestNormalizeSkipsOtherChats: with the source's arguments, only the source's chat gives events (whatever chat id
// form the arguments carry), and arguments without a valid chat are ErrPage.
func TestNormalizeSkipsOtherChats(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "pages", "updates.json"))
	if err != nil {
		t.Fatal(err)
	}
	all, err := updateKind().Normalize(nil, kit.RawPage{Status: 200, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	for _, chat := range []any{int64(-1001000000077), "-1001000000077", json.Number("-1001000000077")} {
		evs, err := updateKind().Normalize(nil, kit.RawPage{Status: 200, Body: body, Args: map[string]any{"chat_id": chat}})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) == 0 || len(evs) >= len(all) {
			t.Fatalf("%T: %d of %d events", chat, len(evs), len(all))
		}
		evs, _ = conformance.Usable(t, evs) // an update of no readable chat may be the source's
		for _, e := range evs {
			var u struct {
				Chat struct {
					ID int64 `json:"id"`
				} `json:"chat"`
			}
			if json.Unmarshal(e.Item, &u) != nil || u.Chat.ID != -1001000000077 {
				t.Errorf("event %s of chat %d", e.Subject.ID, u.Chat.ID)
			}
		}
	}
	for _, args := range []map[string]any{{}, {"chat_id": "@channel"}, {"chat_id": 0}} {
		if _, err := updateKind().Normalize(nil, kit.RawPage{Status: 200, Body: body, Args: args}); !errors.Is(err, telegram.ErrPage) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// TestMediaGroup: the items of an album are one update each; each carries the album's media_group_id, so a consumer
// groups them, and the caption is the text of the item that carries it (the first, as Telegram sends albums).
func TestMediaGroup(t *testing.T) {
	var got []telegram.Update
	for i, extra := range []string{`"caption": "Site photos, day 3", `, ``, ``} {
		raw := fmt.Sprintf(`{"update_id": %d, "message": {"message_id": %d, "date": 1767225600, "media_group_id": "13771234567890123", `+
			`"chat": {"id": -1001000000042, "type": "supergroup", "title": "Widgets Team"}, %s`+
			`"photo": [{"file_id": "small%d", "width": 90}, {"file_id": "large%d", "width": 1280}]}}`, 100+i, 40+i, extra, i, i)
		u, ok := telegram.ParseUpdate(json.RawMessage(raw))
		if !ok || u.Message == nil {
			t.Fatalf("update %d not parsed", i)
		}
		got = append(got, u)
	}
	for i, u := range got {
		if u.Message.MediaGroupID != "13771234567890123" || u.Message.Media != "photo" || u.Message.File == nil {
			t.Errorf("item %d: %+v", i, u.Message)
		}
		if want := map[bool]string{true: "Site photos, day 3"}[i == 0]; u.Message.Text != want {
			t.Errorf("item %d: text %q, want %q", i, u.Message.Text, want)
		}
	}
	b, _ := json.Marshal(got[0])
	if !strings.Contains(string(b), `"media_group_id":"13771234567890123"`) {
		t.Errorf("projection %s", b)
	}
	// A message outside an album has none; a malformed one is dropped, not the message.
	for _, g := range []string{``, `"media_group_id": "a b", `, `"media_group_id": 5, `} {
		raw := `{"update_id": 1, "message": {"message_id": 7, "date": 1767225600, ` + g + `"chat": {"id": 501, "type": "private"}, "text": "hi"}}`
		u, ok := telegram.ParseUpdate(json.RawMessage(raw))
		if !ok || u.Message.MediaGroupID != "" {
			t.Errorf("%s: %v %+v", g, ok, u.Message)
		}
	}
}
