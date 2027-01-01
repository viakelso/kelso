package google_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

var settingNames = []string{"max_items", "max_body_chars", "max_recipients", "max_attendees"}

// The manifest states the sizing settings' defaults as the connector applies them, each a count from 1 up that no
// fence template uses.
func TestSettingsManifestDefaults(t *testing.T) {
	m := loadManifest(t)
	for name, want := range map[string]int{"max_items": google.DefaultMaxItems, "max_body_chars": google.DefaultMaxBodyChars,
		"max_recipients": google.DefaultMaxRecipients, "max_attendees": google.DefaultMaxAttendees} {
		f, ok := m.ConfigField(name)
		if !ok || f.Default != strconv.Itoa(want) || f.Pattern != kit.CountPattern || f.Optional {
			t.Errorf("%s: %+v, want default %d", name, f, want)
		}
	}
	if len(m.Config) != len(settingNames) || manifest.TakesConfig(m) {
		t.Errorf("config %+v: the settings only, and the fence takes none", m.Config)
	}
}

// The gateway refuses a value that isn't a count from 1 up; a count has no upper bound.
func TestSettingsValidation(t *testing.T) {
	m := loadManifest(t)
	for _, name := range settingNames {
		for _, bad := range []string{"0", "-1", "+5", "1.5", "1e3", "abc", " 5", "05", "0x10", ""} {
			if err := manifest.CheckConfig(m, map[string]string{name: bad}); err == nil {
				t.Errorf("%s=%q accepted", name, bad)
			}
		}
		for _, good := range []string{"1", "100", "5000000", "99999999999999999999999"} {
			if err := manifest.CheckConfig(m, map[string]string{name: good}); err != nil {
				t.Errorf("%s=%q refused: %v", name, good, err)
			}
		}
	}
	if err := manifest.CheckConfig(m, map[string]string{"max_pages": "5"}); err == nil {
		t.Error("an undeclared setting accepted")
	}
}

// A change of a sizing setting is a config change no fence template uses: a widening, which takes the local
// operator or an owner confirmation, whichever way it goes. The fence doesn't move.
func TestSettingsChangeIsWidening(t *testing.T) {
	m := loadManifest(t)
	record := func(cfg map[string]string) brokerlocal.ConnectionRecord {
		f, err := manifest.ResolveFence(m, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return brokerlocal.ConnectionRecord{V: brokerlocal.Version, ID: "con_google1", Connector: "google", Major: 1, Config: cfg,
			Fence: f, Slots: manifest.Slots(m), Scope: brokerlocal.ScopeShared, Status: brokerlocal.StatusActive,
			Ceiling: brokerlocal.DefaultCreationCap()}
	}
	prev := record(map[string]string{"max_recipients": "100"})
	if ok, f := manifest.RecordNarrowing(m, prev, prev); !ok {
		t.Fatalf("reflexive: %q", f)
	}
	for _, c := range []struct{ name, v string }{{"max_recipients", "5000"}, {"max_recipients", "10"}, {"max_recipients", ""},
		{"max_items", "1000"}, {"max_body_chars", "1"}, {"max_attendees", "500"}} {
		cfg := map[string]string{"max_recipients": "100"}
		if c.v == "" {
			delete(cfg, c.name)
		} else {
			cfg[c.name] = c.v
		}
		if ok, f := manifest.RecordNarrowing(m, prev, record(cfg)); ok || f != "config" {
			t.Errorf("%s=%q: narrowing %v %q", c.name, c.v, ok, f)
		}
	}
}

// run invokes op on b with the connection's config.
func run(t *testing.T, b *conformance.Backend, op kit.AnyOp, cfg map[string]string, input string) (any, error) {
	t.Helper()
	m := loadManifest(t)
	c := conn
	c.Config = cfg
	ctx := conformance.NewCtx(t.Context(), m, manifestOp(t, m, op.Definition().ID), c, b, fakeNow)
	ctx.Ops = google.Connector().Ops
	return op.Invoke(ctx, json.RawMessage(input))
}

func headerMessage(id string, headers ...string) string {
	hs := []string{}
	for i := 0; i+1 < len(headers); i += 2 {
		hs = append(hs, `{"name":`+strconv.Quote(headers[i])+`,"value":`+strconv.Quote(headers[i+1])+`}`)
	}
	return `{"id":"` + id + `","threadId":"t1","payload":{"mimeType":"text/plain","headers":[` + strings.Join(hs, ",") + `]}}`
}

func addresses(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "r" + strconv.Itoa(i) + "@example.org"
	}
	return out
}

func list(xs []string) string { b, _ := json.Marshal(xs); return string(b) }

// max_items bounds a list or draft list page (with the request cap), a thread and a history record: 100 by
// default, any count the owner sets.
func TestSettingMaxItems(t *testing.T) {
	var refs, thread, history []string
	for i := range 130 {
		id := "m" + strconv.Itoa(i)
		refs = append(refs, `{"id":"`+id+`"}`)
		thread = append(thread, headerMessage(id, "Subject", "s"))
		history = append(history, `{"message":{"id":"`+id+`","threadId":"t1","labelIds":["INBOX"]}}`)
	}
	b, rt := hostile(t, func(r *http.Request) (int, string) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/messages"):
			return 200, `{"messages":[` + strings.Join(refs, ",") + `]}`
		case strings.HasSuffix(r.URL.Path, "/drafts"):
			return 200, `{"drafts":[{"id":"d1"},{"id":"d2"},{"id":"d3"},{"id":"d4"}]}`
		case strings.Contains(r.URL.Path, "/drafts/"):
			return 200, `{"id":"d1","message":` + headerMessage("m1", "To", "a@example.org") + `}`
		case strings.Contains(r.URL.Path, "/threads/"):
			return 200, `{"id":"t1","messages":[` + strings.Join(thread, ",") + `]}`
		case strings.HasSuffix(r.URL.Path, "/history"):
			return 200, `{"historyId":"9","history":[{"id":"8","messagesAdded":[` + strings.Join(history, ",") + `]}]}`
		}
		return 200, headerMessage("m", "Subject", "s")
	})
	threadLen := func(cfg map[string]string) int {
		out, err := run(t, b, google.ThreadGet, cfg, `{"id":"t1"}`)
		if err != nil {
			t.Fatal(err)
		}
		return len(out.(google.Thread).Items)
	}
	historyLen := func(cfg map[string]string) int {
		out, err := run(t, b, google.HistoryList, cfg, `{"start_history_id":"1"}`)
		if err != nil {
			t.Fatal(err)
		}
		return len(out.(google.HistoryPage).Items[0].Messages)
	}
	if n := threadLen(nil); n != 100 {
		t.Errorf("default thread: %d", n)
	}
	if n := historyLen(nil); n != 100 {
		t.Errorf("default history record: %d", n)
	}
	big := map[string]string{"max_items": "1000"}
	if n := threadLen(big); n != 130 {
		t.Errorf("thread at max_items 1000: %d", n)
	}
	if n := historyLen(big); n != 130 {
		t.Errorf("history record at max_items 1000: %d", n)
	}
	if n := threadLen(map[string]string{"max_items": "99999999999999999999999"}); n != 130 {
		t.Errorf("thread at a max_items past an int: %d", n)
	}
	small := map[string]string{"max_items": "3"}
	if n := threadLen(small); n != 3 {
		t.Errorf("thread at max_items 3: %d", n)
	}
	if n := historyLen(small); n != 3 {
		t.Errorf("history record at max_items 3: %d", n)
	}

	// A list page: the request cap of one op run bounds it however large max_items is; a smaller max_items
	// shrinks the default page and the largest.
	page := func(cfg map[string]string, in string) (int, string) {
		rt.seen = nil
		out, err := run(t, b, google.MessageList, cfg, in)
		if err != nil {
			t.Fatal(err)
		}
		return len(out.(kit.Page[google.MessageSummary]).Items), rt.seen[0]
	}
	if n, req := page(nil, `{"limit":500}`); n != kit.MaxRequests-1 || !strings.Contains(req, "maxResults=49") {
		t.Errorf("default largest page: %d %s", n, req)
	}
	if n, _ := page(big, `{"limit":500}`); n != kit.MaxRequests-1 {
		t.Errorf("largest page at max_items 1000: %d", n)
	}
	if n, req := page(small, `{}`); n != 3 || !strings.Contains(req, "maxResults=3") {
		t.Errorf("default page at max_items 3: %d %s", n, req)
	}
	out, err := run(t, b, google.DraftList, small, `{"limit":40}`)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(out.(kit.Page[google.DraftSummary]).Items); n != 3 {
		t.Errorf("draft list at max_items 3: %d", n)
	}
}

// max_body_chars bounds what a read returns (a read asks for less, never more) and the text a write sends: a mail
// body and an event's title, description and location. 200000 characters by default.
func TestSettingMaxBodyChars(t *testing.T) {
	long := strings.Repeat("ä", 250000)
	body := base64.URLEncoding.EncodeToString([]byte(long))
	desc := strings.Repeat("d", 8000)
	b, rt := hostile(t, func(r *http.Request) (int, string) {
		switch {
		case strings.Contains(r.URL.Path, "/events"):
			return 200, `{"id":"e1","etag":"\"1\"","status":"confirmed","summary":"x","description":"` + desc + `"}`
		case r.Method == "POST":
			return 200, `{"id":"s1","threadId":"t1","labelIds":["SENT"]}`
		}
		return 200, `{"id":"m1","threadId":"t1","payload":{"mimeType":"text/plain","headers":[],"body":{"data":"` + body + `"}}}`
	})
	get := func(cfg map[string]string, in string) google.Message {
		t.Helper()
		out, err := run(t, b, google.MessageGet, cfg, in)
		if err != nil {
			t.Fatal(err)
		}
		return out.(google.Message)
	}
	cut := func(m google.Message) bool { n := m.Truncated["body"]; return n != nil && *n == 250000 }
	if m := get(nil, `{"id":"m1"}`); len([]rune(m.Body)) != 20000 || !cut(m) {
		t.Errorf("default read: %d", len([]rune(m.Body)))
	}
	if m := get(nil, `{"id":"m1","max_body_chars":300000}`); len([]rune(m.Body)) != 200000 || !cut(m) {
		t.Errorf("default max_body_chars: %d", len([]rune(m.Body)))
	}
	if m := get(map[string]string{"max_body_chars": "300000"}, `{"id":"m1","max_body_chars":300000}`); m.Body != long || m.Truncated != nil {
		t.Errorf("max_body_chars 300000: %d", len([]rune(m.Body)))
	}
	if m := get(map[string]string{"max_body_chars": "10"}, `{"id":"m1"}`); len([]rune(m.Body)) != 10 || !cut(m) {
		t.Errorf("max_body_chars 10: %q", m.Body)
	}

	// An event's description follows it too.
	ev := func(cfg map[string]string) string {
		out, err := run(t, b, google.EventGet, cfg, `{"calendar":"primary","event":"e1"}`)
		if err != nil {
			t.Fatal(err)
		}
		return out.(google.Event).Description
	}
	if d := ev(nil); d != desc {
		t.Errorf("default description: %d", len(d))
	}
	if d := ev(map[string]string{"max_body_chars": "5"}); d != "ddddd" {
		t.Errorf("description at max_body_chars 5: %q", d)
	}

	// Writes: a body or an event text longer than the setting is refused before anything is sent.
	send := func(cfg map[string]string, text string) error {
		_, err := run(t, b, google.MessageSend, cfg, `{"to":["a@example.org"],"subject":"s","body":`+strconv.Quote(text)+`}`)
		return err
	}
	if err := send(nil, strings.Repeat("x", 150000)); err != nil {
		t.Errorf("a body of 150000 (over the old fixed 100000): %v", err)
	}
	rt.seen = nil
	if err := send(nil, strings.Repeat("x", 200001)); classOf(err) != string(problem.InvalidInput) || !strings.Contains(err.Error(), "max_body_chars") {
		t.Errorf("a body past the default: %v", err)
	}
	if err := send(map[string]string{"max_body_chars": "5"}, "123456"); classOf(err) != string(problem.InvalidInput) {
		t.Errorf("a body past max_body_chars 5: %v", err)
	}
	for _, field := range []string{"summary", "description", "location"} {
		in := map[string]any{"calendar": "primary", "summary": "title", "start": "2026-12-07", "end": "2026-12-08", "send_updates": "none"}
		in[field] = "123456"
		raw, _ := json.Marshal(in)
		if _, err := run(t, b, google.EventCreate, map[string]string{"max_body_chars": "5"}, string(raw)); classOf(err) != string(problem.InvalidInput) ||
			!strings.Contains(err.Error(), "input."+field) || !strings.Contains(err.Error(), "max_body_chars") {
			t.Errorf("event %s past max_body_chars 5: %v", field, err)
		}
	}
	if len(rt.seen) != 0 {
		t.Errorf("refused writes sent %v", rt.seen)
	}
}

// max_recipients bounds a message's recipients, to, cc and bcc together, and the addresses a read lists per
// header: 100 by default, any count the owner sets.
func TestSettingMaxRecipients(t *testing.T) {
	to := strings.Join(addresses(150), ", ")
	b, rt := hostile(t, func(r *http.Request) (int, string) {
		if r.Method == "POST" {
			return 200, `{"id":"s1","threadId":"t1","labelIds":["SENT"],"message":{"id":"m1"}}`
		}
		return 200, headerMessage("m1", "To", to)
	})
	send := func(cfg map[string]string, rcpts []string, op kit.AnyOp) error {
		_, err := run(t, b, op, cfg, `{"to":`+list(rcpts[:min(60, len(rcpts))])+`,"bcc":`+list(rcpts[min(60, len(rcpts)):])+`,"subject":"x","body":"y"}`)
		return err
	}
	if err := send(nil, addresses(100), google.MessageSend); err != nil {
		t.Fatalf("100 recipients: %v", err)
	}
	rt.seen = nil
	for _, op := range []kit.AnyOp{google.MessageSend, google.DraftCreate} {
		if err := send(nil, addresses(101), op); classOf(err) != string(problem.InvalidInput) || !strings.Contains(err.Error(), "max_recipients") {
			t.Errorf("%s with 101: %v", op.Definition().ID, err)
		}
	}
	if err := send(map[string]string{"max_recipients": "1"}, addresses(2), google.MessageSend); classOf(err) != string(problem.InvalidInput) {
		t.Errorf("2 at max_recipients 1: %v", err)
	}
	if _, err := run(t, b, google.DraftSend, map[string]string{"max_recipients": "1"},
		`{"id":"d1","version":"m1","to":`+list(addresses(2))+`}`); classOf(err) != string(problem.InvalidInput) || !strings.Contains(err.Error(), "max_recipients") {
		t.Errorf("draft send of 2 at max_recipients 1: %v", err)
	}
	if len(rt.seen) != 0 {
		t.Errorf("refused writes sent %v", rt.seen)
	}
	big := map[string]string{"max_recipients": "250"}
	for _, op := range []kit.AnyOp{google.MessageSend, google.DraftCreate} {
		if err := send(big, addresses(250), op); err != nil {
			t.Errorf("%s with 250 at max_recipients 250: %v", op.Definition().ID, err)
		}
	}
	// A read lists up to max_recipients addresses of a header.
	read := func(cfg map[string]string) int {
		out, err := run(t, b, google.MessageGet, cfg, `{"id":"m1"}`)
		if err != nil {
			t.Fatal(err)
		}
		return len(out.(google.Message).To)
	}
	if n := read(nil); n != 100 {
		t.Errorf("default listed: %d", n)
	}
	if n := read(big); n != 150 {
		t.Errorf("listed at max_recipients 250: %d", n)
	}
}

// max_attendees bounds the attendees an event write names and an event read lists: 200 by default.
func TestSettingMaxAttendees(t *testing.T) {
	var as []string
	for _, a := range addresses(250) {
		as = append(as, `{"email":"`+a+`"}`)
	}
	b, rt := hostile(t, func(r *http.Request) (int, string) {
		return 200, `{"id":"e1","etag":"\"1\"","status":"confirmed","summary":"x","attendees":[` + strings.Join(as, ",") + `]}`
	})
	create := func(cfg map[string]string, n int) error {
		_, err := run(t, b, google.EventCreate, cfg, `{"calendar":"primary","summary":"x","start":"2026-12-07","end":"2026-12-08","attendees":`+list(addresses(n))+`}`)
		return err
	}
	if err := create(nil, 200); err != nil {
		t.Fatalf("200 attendees: %v", err)
	}
	rt.seen = nil
	if err := create(nil, 201); classOf(err) != string(problem.InvalidInput) || !strings.Contains(err.Error(), "max_attendees") {
		t.Errorf("201 attendees: %v", err)
	}
	if _, err := run(t, b, google.EventDelete, map[string]string{"max_attendees": "1"},
		`{"calendar":"primary","event":"e1","send_updates":"all","attendees":`+list(addresses(2))+`}`); classOf(err) != string(problem.InvalidInput) ||
		!strings.Contains(err.Error(), "max_attendees") {
		t.Errorf("delete naming 2 at max_attendees 1: %v", err)
	}
	if len(rt.seen) != 0 {
		t.Errorf("refused writes sent %v", rt.seen)
	}
	big := map[string]string{"max_attendees": "300"}
	if err := create(big, 250); err != nil {
		t.Errorf("250 at max_attendees 300: %v", err)
	}
	read := func(cfg map[string]string) int {
		out, err := run(t, b, google.EventGet, cfg, `{"calendar":"primary","event":"e1"}`)
		if err != nil {
			t.Fatal(err)
		}
		return len(out.(google.Event).Attendees)
	}
	if n := read(nil); n != 200 {
		t.Errorf("default listed: %d", n)
	}
	if n := read(big); n != 250 {
		t.Errorf("listed at max_attendees 300: %d", n)
	}
	if n := read(map[string]string{"max_attendees": "2"}); n != 2 {
		t.Errorf("listed at max_attendees 2: %d", n)
	}
}

// A stored value that isn't a count (a record written past the gateway's check) refuses the op, naming the
// setting; nothing is guessed and nothing is sent.
func TestSettingBadValueRefuses(t *testing.T) {
	b, rt := hostile(t, func(*http.Request) (int, string) { return 200, headerMessage("m1") })
	for _, bad := range []string{"0", "-5", "ten", "1.5", "+5", "+99999999999999999999"} {
		for _, c := range []struct {
			setting string
			op      kit.AnyOp
			in      string
		}{
			{"max_items", google.MessageList, `{}`},
			{"max_items", google.ThreadGet, `{"id":"t1"}`},
			{"max_items", google.DraftList, `{}`},
			{"max_items", google.HistoryList, `{"start_history_id":"1"}`},
			{"max_body_chars", google.MessageGet, `{"id":"m1"}`},
			{"max_body_chars", google.EventGet, `{"calendar":"primary","event":"e1"}`},
			{"max_recipients", google.MessageSend, `{"to":["a@example.org"],"subject":"x","body":"y"}`},
			{"max_recipients", google.MessageGet, `{"id":"m1"}`},
			{"max_recipients", google.DraftGet, `{"id":"d1"}`},
			{"max_body_chars", google.DraftRawGet, `{"id":"d1"}`},
			{"max_attendees", google.EventCreate, `{"calendar":"primary","summary":"x","start":"2026-12-07","end":"2026-12-08"}`},
			{"max_attendees", google.EventList, `{"calendar":"primary"}`},
		} {
			rt.seen = nil
			_, err := run(t, b, c.op, map[string]string{c.setting: bad}, c.in)
			var ce *kit.CallError
			if !errors.As(err, &ce) || ce.Code != problem.Conflict || !strings.Contains(ce.Reason, c.setting) {
				t.Errorf("%s=%q on %s: %v", c.setting, bad, c.op.Definition().ID, err)
			}
			if len(rt.seen) != 0 {
				t.Errorf("%s=%q on %s sent %v", c.setting, bad, c.op.Definition().ID, rt.seen)
			}
		}
	}
}

// The label count of one labels update is not capped: twenty labels pass the input checks.
func TestLabelsUpdateTakesManyLabels(t *testing.T) {
	var ls []string
	for i := range 20 {
		ls = append(ls, "Label_"+strconv.Itoa(i))
	}
	b, _ := hostile(t, func(*http.Request) (int, string) {
		return 200, `{"id":"m1","threadId":"t1","labelIds":` + list(ls) + `}`
	})
	if _, err := run(t, b, google.MessageLabelsUpdate, nil, `{"id":"m1","add":`+list(ls)+`}`); err != nil {
		t.Errorf("20 labels: %v", err)
	}
}

// settingsCtx is the ctx a watch's normaliser gets at the gateway: the connection only, with its config.
type settingsCtx struct {
	kit.Ctx
	cfg map[string]string
}

func (c settingsCtx) Connection() kit.Connection {
	out := conn
	out.Config = c.cfg
	return out
}

// A calendar watch projects its items with the connection's settings, as the read op does; a stored value that
// isn't a count projects with the defaults rather than refusing the batch (which would lose its changes).
func TestCalendarWatchAppliesSettings(t *testing.T) {
	var as []string
	for _, a := range addresses(250) {
		as = append(as, `{"email":"`+a+`"}`)
	}
	page := kit.RawPage{Status: 200, Args: map[string]any{"calendar": "primary"}, Body: []byte(`{"items":[{"id":"e1","etag":"\"1\"",` +
		`"status":"confirmed","summary":"x","description":"` + strings.Repeat("d", 9000) + `","attendees":[` + strings.Join(as, ",") + `]}]}`)}
	item := func(cfg map[string]string) google.Event {
		t.Helper()
		evs, err := google.CalendarChanged.Normalize(settingsCtx{cfg: cfg}, page)
		if err != nil || len(evs) != 1 {
			t.Fatalf("%v: %+v %v", cfg, evs, err)
		}
		var e google.Event
		if err := json.Unmarshal(evs[0].Item, &e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	if e := item(nil); len(e.Attendees) != 200 || len(e.Description) != 9000 {
		t.Errorf("defaults: %d attendees, description %d", len(e.Attendees), len(e.Description))
	}
	if e := item(map[string]string{"max_attendees": "3", "max_body_chars": "10"}); len(e.Attendees) != 3 || len(e.Description) != 10 {
		t.Errorf("settings: %d attendees, description %d", len(e.Attendees), len(e.Description))
	}
	if e := item(map[string]string{"max_attendees": "0", "max_body_chars": "ten"}); len(e.Attendees) != 200 || len(e.Description) != 9000 {
		t.Errorf("bad values: %d attendees, description %d", len(e.Attendees), len(e.Description))
	}
}

// Google Calendar saves a part of a long text without a word, counted in UTF-16 units. A longer one is refused before anything is
// sent, with both lengths, and one that long says that it may be a part.
func TestTextsCalendarWouldCut(t *testing.T) {
	event := map[string]string{}
	b, rt := hostile(t, func(*http.Request) (int, string) {
		e := map[string]string{"id": "e1", "etag": `"1"`, "status": "confirmed", "summary": "x"}
		maps.Copy(e, event)
		raw, _ := json.Marshal(e)
		return 200, string(raw)
	})
	write := func(op kit.AnyOp, field, text string) error {
		in := map[string]any{"calendar": "primary", "summary": "title", "send_updates": "none"}
		in[field] = text
		if op.Definition().ID == google.EventCreate.ID {
			in["start"], in["end"] = "2026-12-07", "2026-12-08"
		} else {
			in["event"] = "e1"
		}
		raw, _ := json.Marshal(in)
		_, err := run(t, b, op, nil, string(raw))
		return err
	}
	for field, most := range map[string]int{"summary": 1024, "description": 8192, "location": 1024} {
		for unit, char := range map[int]string{1: "ж", 2: "😀"} {
			whole := strings.Repeat(char, most/unit)
			for _, op := range []kit.AnyOp{google.EventCreate, google.EventUpdate} {
				rt.seen = nil
				err := write(op, field, whole+"x")
				if classOf(err) != string(problem.InvalidInput) || !strings.Contains(err.Error(), strconv.Itoa(most)) ||
					!strings.Contains(err.Error(), strconv.Itoa(most+1)) || len(rt.seen) != 0 {
					t.Errorf("%s of %s, one too long: %v, sent %v", field, char, err, rt.seen)
				}
				if err := write(op, field, whole); err != nil {
					t.Errorf("%s of %s, the longest: %v", field, char, err)
				}
			}
			oneLess := "x" + whole[len(char):] // of an emoji: what is left when the one that didn't fit was dropped
			for text, marked := range map[string]bool{whole: true, oneLess: true, whole[2*len(char):]: false} {
				event = map[string]string{field: text}
				out, err := run(t, b, google.EventGet, nil, `{"calendar":"primary","event":"e1"}`)
				if err != nil {
					t.Fatal(err)
				}
				tr := out.(google.Event).Truncated
				if n, cut := tr[field]; cut != marked || n != nil || len(tr) > 1 {
					t.Errorf("%s of %d %s: truncated %v", field, len([]rune(text)), char, tr)
				}
			}
		}
	}
}
