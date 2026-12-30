package google_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/watch"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
)

// rawGet fetches one page from a fake the way a broker poll would, with the full-scope token, and returns it as a
// watch batch page.
func rawGet(t *testing.T, f *fakes.Env, rawURL string) kit.RawPage {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+fakes.GoogleToken)
	resp, err := f.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return kit.RawPage{Status: resp.StatusCode, Header: resp.Header, Body: b}
}

// pollURL fills a watch kind's request template from the manifest (args and a cursor token), so the tests poll the
// fake with the exact request the broker would build.
func pollURL(t *testing.T, kind string, args map[string]string, token string) string {
	t.Helper()
	m := loadManifest(t)
	w, ok := m.Watches[kind]
	if !ok {
		t.Fatalf("no watch kind %s", kind)
	}
	return fillRequest(t, m, w.Request, args, token)
}

func fillRequest(t *testing.T, m manifest.Manifest, r manifest.PollRequest, args map[string]string, token string) string {
	t.Helper()
	fill := func(s string) string {
		for k, v := range args {
			s = strings.ReplaceAll(s, "{args."+k+"}", url.PathEscape(v))
		}
		return strings.ReplaceAll(s, "{cursor.token}", token)
	}
	q := url.Values{}
	for k, v := range r.Query {
		if v == "{cursor.token}" && token == "" {
			continue // as in broker/internal/watch: an empty cursor placeholder drops its parameter
		}
		q.Set(k, fill(v))
	}
	base, err := kit.RouteBaseURL(m, nil, r.Slot, r.Base)
	if err != nil {
		t.Fatal(err)
	}
	u := base + fill(r.Path)
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return u
}

// normalize returns the usable events of a page.
func normalize(t *testing.T, e *env, k kit.WatchKind, page kit.RawPage) []kit.Event {
	t.Helper()
	evs, err := k.Normalize(e.ctx(google.EventList), page)
	if err != nil {
		t.Fatalf("normalize %s: %v", k.Spec().Kind, err)
	}
	evs, _ = conformance.Usable(t, evs)
	checkEvents(t, k, evs)
	return evs
}

// checkEvents holds for every event of every kind: a declared type with a latency class, the kind's item type, an
// id and version that give an event id, and an item in the op's output shape.
func checkEvents(t *testing.T, k kit.WatchKind, evs []kit.Event) {
	t.Helper()
	spec := k.Spec()
	ws := loadManifest(t).Watches[spec.Kind]
	for _, ev := range evs {
		if !slices.Contains(spec.Events, ev.Type) {
			t.Errorf("%s emitted undeclared type %s", spec.Kind, ev.Type)
		}
		if _, err := latency.ClassOf(ev.Type); err != nil {
			t.Errorf("event type %s has no latency class", ev.Type)
		}
		if ev.Subject.Type != spec.Item || ev.Subject.ID == "" || !ws.VersionShown(ev.Version, ev.Subject.ID) {
			t.Errorf("bad subject or version: %+v", ev)
		}
		if _, err := eventref.EventID(eventref.Item{Connection: "con_test", Type: ev.Subject.Type, ID: ev.Subject.ID, Version: ev.Version}); err != nil {
			t.Errorf("event id: %v", err)
		}
		if !ev.Deleted && !json.Valid(ev.Item) {
			t.Errorf("item is not JSON: %s", ev.Item)
		}
	}
}

// The mail watch end to end against the fake: start from the profile's history id, script new mail and a label
// change, poll the history route with the manifest's request, normalise, and dedupe a re-read.
func TestMailWatchAgainstFake(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	m := loadManifest(t)
	w := m.Watches["google.mail.message.received"]
	args, err := google.MailReceived.Canonicalize(e.ctx(google.HistoryList), map[string]any{})
	if err != nil || args["label"] != "INBOX" {
		t.Fatalf("canonical args = %v, %v", args, err)
	}
	// The cursor start: the profile's history id.
	start := rawGet(t, e.fakes, fillRequest(t, m, w.Cursor.Start.Request, nil, ""))
	var prof map[string]any
	if err := json.Unmarshal(start.Body, &prof); err != nil || prof["historyId"] != "424242" {
		t.Fatalf("start = %s", start.Body)
	}
	token := prof["historyId"].(string)
	if evs := normalize(t, e, google.MailReceived, start); len(evs) != 0 {
		t.Errorf("the start response produced events: %+v", evs)
	}
	at := fakes.ScriptEpoch
	e.fakes.Gmail.Script.At(
		fakes.Change{At: at.Add(10 * time.Second), Kind: fakes.ChangeMessage, Target: "INBOX", ID: "m20hello",
			Data: map[string]any{"from": "Ann <ann@example.com>", "subject": "Hello", "body": "Hi"}},
		fakes.Change{At: at.Add(20 * time.Second), Kind: fakes.ChangeUpdate, ID: fakes.GmailPlain, Data: map[string]any{"add": []string{"STARRED"}}},
		fakes.Change{At: at.Add(30 * time.Second), Kind: fakes.ChangeMessage, Target: "CATEGORY_PROMOTIONS", ID: "m21promo"},
		fakes.Change{At: at.Add(40 * time.Second), Kind: fakes.ChangeMessage, ID: "m22draft", Data: map[string]any{"labels": []string{"DRAFT"}}},
		fakes.Change{At: at.Add(50 * time.Second), Kind: fakes.ChangeMessage, Target: "INBOX", ID: "m23second"},
	)
	e.fakes.Gmail.Script.Advance(time.Minute)
	page := rawGet(t, e.fakes, pollURL(t, "google.mail.message.received", map[string]string{"label": "INBOX"}, token))
	if page.Status != 200 {
		t.Fatalf("poll = %d %s", page.Status, page.Body)
	}
	evs := normalize(t, e, google.MailReceived, page)
	testkit.GoldenJSON(t, "watch/mail_received_fake", evs)
	if len(evs) != 2 || evs[0].Subject.ID != "m20hello" || evs[1].Subject.ID != "m23second" {
		t.Fatalf("events = %+v", evs)
	}
	ids, err := manifest.ItemIDs(page.Body, w.Item.List, w.Item.ID)
	if err != nil || !slices.Equal(ids, []string{"m20hello", "m23second"}) {
		t.Errorf("poll item ids = %v, %v (must equal the events' subjects)", ids, err)
	}
	// The next poll from the page's history id has nothing new; a re-read of the same page gives the same events.
	var next map[string]any
	_ = json.Unmarshal(page.Body, &next)
	if evs := normalize(t, e, google.MailReceived, rawGet(t, e.fakes, pollURL(t, "google.mail.message.received", map[string]string{"label": "INBOX"}, next["historyId"].(string)))); len(evs) != 0 {
		t.Errorf("events after the newest history id: %+v", evs)
	}
	again := normalize(t, e, google.MailReceived, page)
	if !slices.EqualFunc(again, evs, func(a, b kit.Event) bool { return a.Subject == b.Subject && a.Version == b.Version }) {
		t.Error("normalising one page twice gives other events")
	}
	// An expired history id is the manifest's expired status.
	e.fakes.Gmail.Script.ExpireSync()
	old := rawGet(t, e.fakes, pollURL(t, "google.mail.message.received", map[string]string{"label": "INBOX"}, token))
	if !slices.Contains(w.Cursor.Expired, old.Status) {
		t.Errorf("expired history id = %d, want one of %v", old.Status, w.Cursor.Expired)
	}
}

// The fake's history page for new mail is the page Gmail's users.history.list answers (its History resource: the
// record's id, the message in messages, and in messagesAdded with its labelIds), so its event is the event a real
// mailbox gives: ids and labels, which the app reads with google.message.get.
func TestMailWatchFakeMatchesGmail(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	e.fakes.Gmail.Script.At(fakes.Change{At: fakes.ScriptEpoch.Add(10 * time.Second), Kind: fakes.ChangeMessage, Target: "INBOX",
		ID: "m20hello", Data: map[string]any{"from": "Ann <ann@example.com>", "subject": "Hello", "body": "Hi", "thread_id": "tparent"}})
	e.fakes.Gmail.Script.Advance(time.Minute)
	page := rawGet(t, e.fakes, pollURL(t, "google.mail.message.received", map[string]string{"label": "INBOX"}, "424242"))
	gmail := `{"history":[{"id":"424243","messages":[{"id":"m20hello","threadId":"tparent"}],` +
		`"messagesAdded":[{"message":{"id":"m20hello","threadId":"tparent","labelIds":["INBOX","UNREAD"]}}]}],"historyId":"424243"}`
	var got, want any
	if json.Unmarshal(page.Body, &got) != nil || json.Unmarshal([]byte(gmail), &want) != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("fake history page:\n%s\nGmail's:\n%s", page.Body, gmail)
	}
	fake := normalize(t, e, google.MailReceived, page) // the page equals Gmail's, so its events are Gmail's
	if len(fake) != 1 {
		t.Fatalf("fake events %+v", fake)
	}
	var item map[string]any
	if json.Unmarshal(fake[0].Item, &item) != nil || item["history_id"] != "424243" {
		t.Fatalf("item = %s", fake[0].Item)
	}
	if msgs, _ := item["messages"].([]any); len(msgs) != 1 || !reflect.DeepEqual(msgs[0], map[string]any{"id": "m20hello",
		"thread_id": "tparent", "labels": []any{"INBOX", "UNREAD"}}) {
		t.Errorf("item = %s", fake[0].Item)
	}
	// The message the event names reads back in the thread the event names.
	msg := rawGet(t, e.fakes, "https://"+fakes.HostGmail+"/gmail/v1/users/me/messages/m20hello?format=minimal")
	var m map[string]any
	if json.Unmarshal(msg.Body, &m) != nil || m["threadId"] != "tparent" {
		t.Errorf("message = %s", msg.Body)
	}
}

// The calendar watch end to end against the fake: a full listing without a token, then created, updated and
// cancelled events through the sync token, and a 410 after ExpireSync.
func TestCalendarWatchAgainstFake(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	m := loadManifest(t)
	w := m.Watches["google.calendar.event.changed"]
	args, err := google.CalendarChanged.Canonicalize(e.ctx(google.EventList), map[string]any{})
	if err != nil || args["calendar"] != account {
		t.Fatalf("canonical args = %v, %v", args, err)
	}
	// The poll names the calendar by its canonical form, the account's address.
	cal, _ := args["calendar"].(string)
	full := rawGet(t, e.fakes, pollURL(t, "google.calendar.event.changed", map[string]string{"calendar": cal}, ""))
	if full.Status != 200 {
		t.Fatalf("full listing = %d %s", full.Status, full.Body)
	}
	if evs := normalize(t, e, google.CalendarChanged, full); len(evs) != 4 {
		t.Fatalf("full listing events = %d", len(evs))
	}
	var fp map[string]any
	_ = json.Unmarshal(full.Body, &fp)
	token, _ := fp["nextSyncToken"].(string)
	if token == "" {
		t.Fatal("the full listing has no sync token")
	}
	at := fakes.ScriptEpoch
	e.fakes.Calendar.Script.At(
		fakes.Change{At: at.Add(time.Minute), Kind: fakes.ChangeCreate, Target: "primary", ID: "evplanning06",
			Data: map[string]any{"summary": "Planning", "start": "2026-01-21T10:00:00Z", "end": "2026-01-21T11:00:00Z"}},
		fakes.Change{At: at.Add(2 * time.Minute), Kind: fakes.ChangeUpdate, Target: "primary", ID: fakes.CalendarStandup,
			Data: map[string]any{"summary": "Daily standup (moved)"}},
		fakes.Change{At: at.Add(3 * time.Minute), Kind: fakes.ChangeDelete, Target: "primary", ID: fakes.CalendarHoliday},
		fakes.Change{At: at.Add(4 * time.Minute), Kind: fakes.ChangeCreate, Target: fakes.CalendarTeam, ID: "evother07"},
	)
	e.fakes.Calendar.Script.Advance(5 * time.Minute)
	page := rawGet(t, e.fakes, pollURL(t, "google.calendar.event.changed", map[string]string{"calendar": cal}, token))
	evs := normalize(t, e, google.CalendarChanged, page)
	testkit.GoldenJSON(t, "watch/calendar_changed_fake", evs)
	var types []string
	for _, ev := range evs {
		types = append(types, ev.Type+":"+ev.Subject.ID)
	}
	want := []string{"calendar.event.created:evplanning06", "calendar.event.updated:" + fakes.CalendarStandup, "calendar.event.cancelled:" + fakes.CalendarHoliday}
	if !slices.Equal(types, want) {
		t.Fatalf("events = %v, want %v", types, want)
	}
	if !evs[2].Deleted {
		t.Error("a cancellation is the kind's deletion")
	}
	ids, err := manifest.ItemIDs(page.Body, w.Item.List, w.Item.ID)
	if err != nil || len(ids) != 3 || ids[0] != "evplanning06" {
		t.Errorf("poll item ids = %v, %v", ids, err)
	}
	e.fakes.Calendar.Script.ExpireSync()
	gone := rawGet(t, e.fakes, pollURL(t, "google.calendar.event.changed", map[string]string{"calendar": cal}, token))
	if !slices.Contains(w.Cursor.Expired, gone.Status) {
		t.Errorf("expired sync token = %d, want one of %v", gone.Status, w.Cursor.Expired)
	}
}

// Fixture pages for the cases the fakes don't produce: unknown changes, malformed items, drafts and sent mail,
// statuses the kinds don't know, and pages that are not answers at all.
func TestNormalizeFixturePages(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	mail := `{"history":[` +
		`{"id":"500","messages":[{"id":"mA","threadId":"tA"}],"messagesAdded":[{"message":{"id":"mA","threadId":"tA","labelIds":["INBOX","UNREAD"]}}],"labelsAdded":[{"message":{"id":"mA"},"labelIds":["STARRED"]}]},` +
		`{"id":"501","messagesAdded":[{"message":{"id":"../x","threadId":"tB","labelIds":["INBOX"]}}]},` +
		`{"id":"502","messagesAdded":[{"message":{"id":"mC","threadId":"tC","labelIds":["DRAFT"]}}]},` +
		`{"id":"503","messagesAdded":[{"message":{"id":"mD","threadId":"tD","labelIds":["SENT"]}}]},` +
		`{"id":"504","messagesAdded":[{"message":{"id":"mE","threadId":"tE","labelIds":["SENT","INBOX","bad label"]}},{"message":{"id":"mF","threadId":"tF","labelIds":["INBOX"]}}]},` +
		`{"id":"x505","messagesAdded":[{"message":{"id":"mG","threadId":"tG"}}]},` +
		`{"id":"506","labelsRemoved":[{"message":{"id":"mA"},"labelIds":["UNREAD"]}]}` +
		`],"historyId":"506"}`
	evs := normalize(t, e, google.MailReceived, kit.RawPage{Status: 200, Body: []byte(mail)})
	testkit.GoldenJSON(t, "watch/mail_received_fixture", evs)
	raw, _ := google.MailReceived.Normalize(e.ctx(google.EventList), kit.RawPage{Status: 200, Body: []byte(mail)})
	if _, lost := conformance.Usable(t, raw); lost != 2 { // the message ../x and the record x505
		t.Errorf("%d unusable mail records, want 2", lost)
	}
	if len(evs) != 3 || evs[0].Subject.ID != "mA" || !slices.Equal(evs[0].Changes, []string{"labels"}) {
		t.Fatalf("mail events = %+v", evs)
	}
	// The same page for a SENT watch: only the owner's sent mail, as mail.sent; drafts stay out. Gmail filters the
	// page by label, so a message without SENT (mA, mF) can't be the owner's sent mail and is left out too.
	sevs := normalize(t, e, google.MailReceived, kit.RawPage{Status: 200, Body: []byte(mail), Args: map[string]any{"label": "SENT"}})
	var sent []string
	for _, ev := range sevs {
		sent = append(sent, ev.Type+":"+ev.Subject.ID)
	}
	if want := []string{"mail.sent:mD", "mail.sent:mE"}; !slices.Equal(sent, want) {
		t.Fatalf("SENT watch events = %v, want %v", sent, want)
	}
	// An INBOX watch's page with its args gives the arguments-free events; args that aren't a label refuse the page.
	if ievs := normalize(t, e, google.MailReceived, kit.RawPage{Status: 200, Body: []byte(mail), Args: map[string]any{"label": "INBOX"}}); len(ievs) != len(evs) {
		t.Errorf("INBOX watch events = %+v", ievs)
	}
	for _, args := range []map[string]any{{"label": 3}, {"label": "a b"}} {
		if _, err := google.MailReceived.Normalize(e.ctx(google.EventList), kit.RawPage{Status: 200, Body: []byte(mail), Args: args}); err == nil {
			t.Errorf("args %v accepted", args)
		}
	}
	cal := `{"items":[` +
		`{"id":"ev1","etag":"\"1\"","status":"confirmed","created":"2026-01-15T09:00:00.000Z","updated":"2026-01-15T09:00:00.500Z","summary":"New","start":{"dateTime":"2026-01-20T10:00:00Z"},"end":{"dateTime":"2026-01-20T11:00:00Z"},"organizer":{"email":"Ann@Example.com","displayName":"Ann"}},` +
		`{"id":"ev2","etag":"\"2\"","status":"tentative","created":"2026-01-01T09:00:00Z","updated":"2026-01-15T09:00:00Z","summary":"Moved","attendees":[{"email":"not an address","displayName":"x"},{"email":"bob@example.com","responseStatus":"weird"}]},` +
		`{"id":"ev3","etag":"\"3\"","status":"cancelled"},` +
		`{"id":"ev4","etag":"\"4\"","status":"provisional","updated":"2026-01-15T09:00:00Z"},` +
		`{"id":"ev 5","etag":"\"5\"","status":"confirmed"},` +
		`{"id":"ev6","status":"confirmed"},` +
		`{"id":"ev7","etag":"\"7\"","status":"confirmed","htmlLink":"javascript:alert(1)","description":"<p>hi</p><span style=\"display:none\">hidden</span>"}` +
		`],"nextSyncToken":"s"}`
	cevs := normalize(t, e, google.CalendarChanged, kit.RawPage{Status: 200, Body: []byte(cal)})
	testkit.GoldenJSON(t, "watch/calendar_changed_fixture", cevs)
	raw, _ = google.CalendarChanged.Normalize(e.ctx(google.EventList), kit.RawPage{Status: 200, Body: []byte(cal)})
	if _, lost := conformance.Usable(t, raw); lost != 2 { // the id "ev 5", and ev6 without an etag
		t.Errorf("%d unusable calendar entries, want 2", lost)
	}
	var got []string
	for _, ev := range cevs {
		got = append(got, ev.Type+":"+ev.Subject.ID)
	}
	want := []string{"calendar.event.created:ev1", "calendar.event.updated:ev2", "calendar.event.cancelled:ev3",
		"calendar.event.updated:ev4", "calendar.event.updated:ev7"}
	if !slices.Equal(got, want) {
		t.Fatalf("calendar events = %v, want %v", got, want)
	}
	if !slices.Equal(cevs[3].Changes, []string{"status"}) {
		t.Errorf("an unknown status is kept in changes: %v", cevs[3].Changes)
	}
	for _, ev := range cevs {
		if ev.Deleted != (ev.Type == google.EventCalendarCancelled) {
			t.Errorf("deletion only for cancellations: %+v", ev)
		}
		if strings.Contains(string(ev.Item), "javascript:") || strings.Contains(ev.Subject.URL, "javascript:") {
			t.Errorf("a non-https link survived: %s", ev.Item)
		}
	}
	for _, k := range []kit.WatchKind{google.MailReceived, google.CalendarChanged} {
		for _, p := range []kit.RawPage{{Status: 304}, {Status: 204}} {
			if evs, err := k.Normalize(e.ctx(google.EventList), p); err != nil || len(evs) != 0 {
				t.Errorf("%s: %d page = %v, %v", k.Spec().Kind, p.Status, evs, err)
			}
		}
		for _, p := range []kit.RawPage{{Status: 200, Body: []byte("not json")}, {Status: 500, Body: []byte("{}")}, {Status: 200, Body: []byte(`[1]`)}} {
			if _, err := k.Normalize(e.ctx(google.EventList), p); err == nil {
				t.Errorf("%s accepted page %d %q", k.Spec().Kind, p.Status, p.Body)
			}
		}
	}
}

func TestWatchCanonicalize(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	ctx := e.ctx(google.EventList)
	cases := []struct {
		k       kit.WatchKind
		in      map[string]any
		want    map[string]any
		wantErr bool
	}{
		{google.MailReceived, map[string]any{}, map[string]any{"label": "INBOX"}, false},
		{google.MailReceived, map[string]any{"label": "inbox"}, map[string]any{"label": "INBOX"}, false},
		{google.MailReceived, map[string]any{"label": fakes.GmailUserLabel}, map[string]any{"label": fakes.GmailUserLabel}, false},
		{google.MailReceived, map[string]any{"label": "SENT"}, map[string]any{"label": "SENT"}, false},
		{google.MailReceived, map[string]any{"label": "sent"}, map[string]any{"label": "SENT"}, false},
		{google.MailReceived, map[string]any{"label": "STARRED"}, map[string]any{"label": "STARRED"}, false},
		{google.MailReceived, map[string]any{"label": "DRAFT"}, nil, true},
		{google.MailReceived, map[string]any{"label": "draft"}, nil, true},
		{google.MailReceived, map[string]any{"label": "a b"}, nil, true},
		{google.MailReceived, map[string]any{"label": 3}, nil, true},
		{google.MailReceived, map[string]any{"other": "x"}, nil, true},
		{google.CalendarChanged, map[string]any{}, map[string]any{"calendar": account}, false},
		{google.CalendarChanged, map[string]any{"calendar": "primary"}, map[string]any{"calendar": account}, false},
		{google.CalendarChanged, map[string]any{"calendar": fakes.GmailAddress}, map[string]any{"calendar": account}, false},
		{google.CalendarChanged, map[string]any{"calendar": "Team.Kelso@Group.Calendar.Google.com"}, map[string]any{"calendar": fakes.CalendarTeam}, false},
		{google.CalendarChanged, map[string]any{"calendar": "../x"}, nil, true},
		{google.CalendarChanged, map[string]any{"calendar": true}, nil, true},
		{google.CalendarChanged, map[string]any{"calendar": "primary", "x": 1}, nil, true},
	}
	for i, c := range cases {
		got, err := c.k.Canonicalize(ctx, c.in)
		if (err != nil) != c.wantErr {
			t.Errorf("%d: %v", i, err)
			continue
		}
		if c.wantErr {
			if classOf(err) != "invalid_input" {
				t.Errorf("%d: error class %s", i, classOf(err))
			}
			continue
		}
		b1, _ := json.Marshal(got)
		b2, _ := json.Marshal(c.want)
		if string(b1) != string(b2) {
			t.Errorf("%d: %s, want %s", i, b1, b2)
		}
		again, err := c.k.Canonicalize(ctx, got)
		b3, _ := json.Marshal(again)
		if err != nil || string(b3) != string(b1) {
			t.Errorf("%d: not idempotent: %s %v", i, b3, err)
		}
	}
}

// TestWatchUnknownArgument: an unknown watch argument is refused with fixed text that names the allowed argument and
// never quotes the caller's key.
func TestWatchUnknownArgument(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	const key = "bogus-key-from-the-caller"
	for _, c := range []struct {
		k    kit.WatchKind
		want string
	}{
		{google.MailReceived, "args: unknown argument; the only one is label"},
		{google.CalendarChanged, "args: unknown argument; the only one is calendar"},
	} {
		_, err := c.k.Canonicalize(e.ctx(google.EventList), map[string]any{key: "x"})
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.InvalidInput || ce.Reason != c.want || strings.Contains(err.Error(), key) {
			t.Errorf("%s: %v, want invalid_input %q", c.k.Spec().Kind, err, c.want)
		}
	}
}

// The Go side and the manifest agree: every watch kind is declared with its op, item type and event types, and
// each event type's manifest class is the vocabulary's.
func TestWatchSpecsMatchManifest(t *testing.T) {
	m := loadManifest(t)
	c := google.Connector()
	if len(c.Watches) != len(m.Watches) {
		t.Fatalf("Go has %d watch kinds, the manifest %d", len(c.Watches), len(m.Watches))
	}
	for _, k := range c.Watches {
		s := k.Spec()
		w, ok := m.Watches[s.Kind]
		if !ok || w.Op != s.Op || manifest.ItemType(s.Kind) != s.Item {
			t.Errorf("%s: manifest %+v", s.Kind, w)
		}
		op := manifestOp(t, m, strings.Split(s.Op, "@")[0])
		if op.Identity == nil || op.Identity.Type != s.Item {
			t.Errorf("%s: op identity %+v", s.Kind, op.Identity)
		}
		var declared []string
		for typ, ec := range w.Events {
			declared = append(declared, typ)
			if cls, _ := latency.ClassOf(typ); string(cls) != ec.Class {
				t.Errorf("%s: %s class %s, vocabulary %s", s.Kind, typ, ec.Class, cls)
			}
		}
		slices.Sort(declared)
		got := slices.Sorted(slices.Values(s.Events))
		if !slices.Equal(declared, got) {
			t.Errorf("%s: Go events %v, manifest %v", s.Kind, got, declared)
		}
		if !json.Valid(s.Args) {
			t.Errorf("%s: args schema", s.Kind)
		}
		if !manifest.SourcesAtCapFits(m, w.RateGroup) {
			t.Errorf("%s: sources_at_cap of %s doesn't fit the poll share", s.Kind, w.RateGroup)
		}
		if c, ok := manifest.KindCap(w); !ok || time.Duration(w.Cadence.MaxS)*time.Second > c-5*time.Second {
			t.Errorf("%s: max_s %d leaves no margin under the cap %v", s.Kind, w.Cadence.MaxS, c)
		}
	}
}

// TestGenericWatchConformance runs both Google watch kinds' poll specs through the broker's poll executor
// (pkg/pollspec, with the mail kind's start request and the calendar kind's route base) against the fakes, at the
// slowest pace the caps allow: each scripted change arrives once, as its event, within its class's cap, and no
// request leaves the fence or the kind's read routes.
func TestGenericWatchConformance(t *testing.T) {
	m := loadManifest(t)
	header := map[string]http.Header{"": {"Authorization": {"Bearer " + fakes.GoogleToken}}}
	type change struct {
		fc fakes.Change
		ev string // the expected event type, "" for none
	}
	cases := []struct {
		kind    string
		args    map[string]any
		script  func(*fakes.Env) *fakes.Script
		changes []change
	}{
		{"google.mail.message.received", map[string]any{"label": "INBOX"}, func(f *fakes.Env) *fakes.Script { return f.Gmail.Script },
			[]change{
				{fakes.Change{Kind: fakes.ChangeMessage, Target: "INBOX", ID: "m20hello", Data: map[string]any{"from": "Ann <ann@example.com>", "subject": "Hello"}}, "mail.received"},
				{fakes.Change{Kind: fakes.ChangeMessage, Target: "CATEGORY_PROMOTIONS", ID: "m21promo"}, ""},
				{fakes.Change{Kind: fakes.ChangeMessage, ID: "m22draft", Data: map[string]any{"labels": []string{"DRAFT"}}}, ""},
				{fakes.Change{Kind: fakes.ChangeMessage, Target: "INBOX", ID: "m23second"}, "mail.received"},
			}},
		{"google.mail.message.received", map[string]any{"label": "SENT"}, func(f *fakes.Env) *fakes.Script { return f.Gmail.Script },
			[]change{
				{fakes.Change{Kind: fakes.ChangeMessage, Target: "INBOX", ID: "m20hello"}, ""},
				{fakes.Change{Kind: fakes.ChangeMessage, ID: "m21reply", Data: map[string]any{"labels": []string{"SENT"}, "thread_id": "m20hello"}}, "mail.sent"},
				{fakes.Change{Kind: fakes.ChangeMessage, ID: "m22draft", Data: map[string]any{"labels": []string{"DRAFT"}}}, ""},
				{fakes.Change{Kind: fakes.ChangeMessage, ID: "m23self", Data: map[string]any{"labels": []string{"SENT", "INBOX", "UNREAD"}}}, "mail.sent"},
			}},
		{"google.calendar.event.changed", map[string]any{"calendar": account}, func(f *fakes.Env) *fakes.Script { return f.Calendar.Script },
			[]change{
				{fakes.Change{Kind: fakes.ChangeCreate, Target: "primary", ID: "evplanning06",
					Data: map[string]any{"summary": "Planning", "start": "2026-01-21T10:00:00Z", "end": "2026-01-21T11:00:00Z"}}, "calendar.event.created"},
				{fakes.Change{Kind: fakes.ChangeUpdate, Target: "primary", ID: fakes.CalendarStandup, Data: map[string]any{"summary": "Daily standup (moved)"}}, "calendar.event.updated"},
				{fakes.Change{Kind: fakes.ChangeDelete, Target: "primary", ID: fakes.CalendarHoliday}, "calendar.event.cancelled"},
				{fakes.Change{Kind: fakes.ChangeCreate, Target: fakes.CalendarTeam, ID: "evother07"}, ""},
			}},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			e := newEnv(t, fakes.GoogleToken)
			k := watchKindNamed(t, c.kind)
			s := c.script(e.fakes)
			t0 := s.Clock().Now()
			var changes []fakes.Change
			want := map[string]string{}
			for i, ch := range c.changes {
				ch.fc.At = t0.Add(time.Duration(40+70*i) * time.Second)
				changes = append(changes, ch.fc)
				want[ch.fc.ID] = ch.ev
			}
			rep := watch.Run(t, watch.Case{Manifest: m, Kind: c.kind, Args: c.args, Client: e.fakes.Client(), Header: header,
				Script: s, Changes: changes, Prime: true,
				Expect: func(fc fakes.Change) (watch.Event, bool) {
					return watch.Event{Type: want[fc.ID], ID: fc.ID}, want[fc.ID] != ""
				},
				Normalize: func(_ string, p watch.RawPage) ([]watch.Event, error) {
					evs := normalize(t, e, k, kit.RawPage{Status: p.Status, Header: p.Header, Body: p.Body, Args: c.args})
					out := make([]watch.Event, 0, len(evs))
					for _, ev := range evs {
						out = append(out, watch.Event{Type: ev.Type, ID: ev.Subject.ID})
					}
					return out, nil
				}})
			if rep.Gaps != 0 || rep.Failures != 0 {
				t.Fatalf("report %+v", rep)
			}
		})
	}
}

func watchKindNamed(t *testing.T, name string) kit.WatchKind {
	t.Helper()
	for _, k := range []kit.WatchKind{google.MailReceived, google.CalendarChanged} {
		if k.Spec().Kind == name {
			return k
		}
	}
	t.Fatalf("no watch kind %s", name)
	return nil
}
