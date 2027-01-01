package slack_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/pkg/manifest"
)

// unreadable is a 2xx body kelso can't read: cut short.
const unreadable = `{"ok":true,"scheduled_message_id":`

// scheduleAnswer is chat.scheduleMessage's answer in the shape live Slack gives it (ids made up): post_at is a JSON
// number, though Slack's documentation shows a string of digits, and the message is a delayed_message.
func scheduleAnswer(channel, id, text string, postAt int64) string {
	b, _ := json.Marshal(map[string]any{"ok": true, "scheduled_message_id": id, "channel": channel, "post_at": postAt,
		"message": map[string]any{"user": "U0KELSOUSER", "type": "delayed_message", "text": text,
			"team": "T0KELSO", "blocks": []any{map[string]any{"type": "rich_text", "block_id": "Ab1Cd",
				"elements": []any{map[string]any{"type": "rich_text_section",
					"elements": []any{map[string]any{"type": "text", "text": text}}}}}}}})
	return string(b)
}

// scheduledRT answers chat.scheduleMessage with the post_at it got and chat.scheduledMessages.list with list.
type scheduledRT struct {
	mu     sync.Mutex
	postAt string
	list   string
}

func (rt *scheduledRT) RoundTrip(r *http.Request) (*http.Response, error) {
	body := rt.list
	if strings.HasSuffix(r.URL.Path, "/chat.scheduleMessage") {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		rt.mu.Lock()
		rt.postAt = strconv.FormatFloat(in["post_at"].(float64), 'f', 0, 64)
		rt.mu.Unlock()
		at, _ := strconv.ParseInt(rt.postAt, 10, 64)
		body = scheduleAnswer("C0KELSOGEN", "Q0TEST", "hi", at)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// draft_days (1.23.0): how far ahead a draft is scheduled, 119 days by default (a day under Slack's bound of 120 for
// post_at), any count from 1 to 120; the manifest's pattern refuses more, and a value past Slack's bound stored
// elsewhere refuses the op (conflict). A scheduled message is a draft when it posts at least draft_days days (less
// an hour of clock skew) after Slack created it.
func TestSettingDraftDays(t *testing.T) {
	m := loadManifest(t)
	f, ok := m.ConfigField("draft_days")
	if !ok || f.Default != strconv.Itoa(slack.DefaultDraftDays) || f.Optional {
		t.Fatalf("draft_days: %+v", f)
	}
	for _, v := range []string{"1", "9", "10", "99", "100", "119", "120"} {
		if err := manifest.CheckConfig(m, map[string]string{"draft_days": v}); err != nil {
			t.Errorf("draft_days=%s refused: %v", v, err)
		}
	}
	for _, v := range []string{"0", "121", "200", "05", "-1", "1.5", "abc"} {
		if err := manifest.CheckConfig(m, map[string]string{"draft_days": v}); err == nil {
			t.Errorf("draft_days=%s accepted", v)
		}
	}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	op := func(id string) manifest.Op {
		for _, o := range m.Ops {
			if o.ID == id {
				return o
			}
		}
		t.Fatalf("no op %s", id)
		return manifest.Op{}
	}
	rt := &scheduledRT{}
	b := &conformance.Backend{Client: &http.Client{Transport: rt}, Credential: fakes.SlackBotToken, Variant: "token"}
	ctx := func(id, v string) *conformance.Ctx {
		conn := kit.Connection{ID: "con_test", Label: "work", Connector: "slack"}
		if v != "" {
			conn.Config = map[string]string{"draft_days": v}
		}
		return conformance.NewCtx(t.Context(), m, op(id), conn, b, at)
	}
	for v, days := range map[string]int{"": 119, "8": 8, "120": 120} {
		out, err := slack.DraftCreate.Invoke(ctx("slack.draft.create", v), json.RawMessage(`{"channel":"C0KELSOGEN","text":"hi"}`))
		if err != nil {
			t.Fatalf("draft_days %q: %v", v, err)
		}
		want := time.Unix(slack.DraftPostAt("C0KELSOGEN", "hi", at, days), 0).UTC()
		if j := at.Add(time.Duration(days) * 24 * time.Hour).Sub(want); j < 0 || j >= slack.MaxJitter ||
			rt.postAt != strconv.FormatInt(want.Unix(), 10) || out.(slack.Draft).PostsAt != want.Format(time.RFC3339) {
			t.Errorf("draft_days %q: post_at %s, %+v", v, rt.postAt, out)
		}
	}
	if _, err := slack.DraftCreate.Invoke(ctx("slack.draft.create", "121"), json.RawMessage(`{"channel":"C0KELSOGEN","text":"hi"}`)); !isCode(err, problem.Conflict) {
		t.Errorf("draft_days past Slack's bound: %v", err)
	}
	// Created at the run's time: 119 days ahead is a draft, as is 119 days less half an hour (clock skew), and a
	// message 118 days ahead isn't; with draft_days 30, all three are.
	created := at.Unix()
	item := func(id string, ahead time.Duration) string {
		return `{"id":"` + id + `","channel_id":"C0KELSOGEN","text":"x","date_created":` + strconv.FormatInt(created, 10) +
			`,"post_at":` + strconv.FormatInt(at.Add(ahead).Unix(), 10) + `}`
	}
	rt.list = `{"ok":true,"scheduled_messages":[` + item("Q1", 119*24*time.Hour) + `,` + item("Q2", 119*24*time.Hour-30*time.Minute) +
		`,` + item("Q3", 118*24*time.Hour) + `]}`
	for v, want := range map[string][]bool{"": {true, true, false}, "30": {true, true, true}} {
		out, err := slack.DraftList.Invoke(ctx("slack.draft.list", v), json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		page := out.(kit.Page[slack.ScheduledItem])
		for i, it := range page.Items {
			if it.Draft != want[i] {
				t.Errorf("draft_days %q, %s: draft %v", v, it.ID, it.Draft)
			}
		}
	}
}

func isCode(err error, code problem.Code) bool {
	var ce *kit.CallError
	return errors.As(err, &ce) && ce.Code == code
}

// draftsRT is a Slack of scheduled messages for slack.draft.create and slack.draft.renew: it lists them, schedules
// (ids Q2, Q3, …) and deletes them. lose[method] performs the call and then loses its answer (502); refuse[method] or
// refuse[method:id] answers a Slack error without performing it; listFail fails the listing. escape stores the text
// as Slack does, with &, < and > as entities; drop[method] loses the request (502, nothing done); listFailFrom fails
// the listing from its nth call on. It records the methods called, in order.
type draftsRT struct {
	mu           sync.Mutex
	now          int64
	msgs         []draftMsg
	next         int
	lose         map[string]bool
	drop         map[string]bool
	refuse       map[string]string
	reply        map[string]string // a 200 with this body once the method was done: Slack did it, kelso can't tell
	unread       map[string]string // a 200 with this body and the method not done (yet): kelso can't tell
	listFail     bool
	listFailFrom int
	lists        int
	escape       bool
	calls        []string
	sched        []map[string]any
}

type draftMsg struct {
	ID, Channel, Text string
	Created, PostAt   int64
}

func (rt *draftsRT) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	method := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	var in map[string]any
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	answer := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	key := method
	if id, ok := in["scheduled_message_id"].(string); ok {
		key += ":" + id
	}
	rt.calls = append(rt.calls, key)
	if e := rt.refuse[key]; e != "" {
		return answer(200, `{"ok":false,"error":"`+e+`"}`)
	}
	if e := rt.refuse[method]; e != "" {
		return answer(200, `{"ok":false,"error":"`+e+`"}`)
	}
	if rt.drop[method] {
		return answer(502, `{}`)
	}
	if b, ok := rt.unread[method]; ok {
		return answer(200, b)
	}
	body := `{"ok":true}`
	switch method {
	case "chat.scheduledMessages.list":
		rt.lists++
		if rt.listFail || rt.listFailFrom > 0 && rt.lists >= rt.listFailFrom {
			return answer(502, `{}`)
		}
		items := []map[string]any{}
		for _, m := range rt.msgs {
			if ch := r.URL.Query().Get("channel"); ch == "" || ch == m.Channel {
				items = append(items, map[string]any{"id": m.ID, "channel_id": m.Channel, "text": m.Text,
					"date_created": m.Created, "post_at": m.PostAt})
			}
		}
		b, _ := json.Marshal(map[string]any{"ok": true, "scheduled_messages": items})
		body = string(b)
	case "chat.scheduleMessage":
		rt.sched = append(rt.sched, in)
		rt.next++
		id := "Q" + strconv.Itoa(rt.next+1)
		text := in["text"].(string)
		if rt.escape {
			text = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
		}
		at := int64(in["post_at"].(float64))
		rt.msgs = append(rt.msgs, draftMsg{ID: id, Channel: in["channel"].(string), Text: text, Created: rt.now, PostAt: at})
		body = scheduleAnswer(in["channel"].(string), id, text, at)
	case "chat.deleteScheduledMessage":
		id := in["scheduled_message_id"].(string)
		n := len(rt.msgs)
		rt.msgs = slices.DeleteFunc(rt.msgs, func(m draftMsg) bool { return m.ID == id })
		if len(rt.msgs) == n {
			body = `{"ok":false,"error":"invalid_scheduled_message_id"}`
		}
	}
	if rt.lose[method] {
		return answer(502, `{}`)
	}
	if b, ok := rt.reply[method]; ok {
		body = b
	}
	return answer(200, body)
}

func (rt *draftsRT) ids() string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	var out []string
	for _, m := range rt.msgs {
		out = append(out, m.ID)
	}
	return strings.Join(out, " ")
}

func (rt *draftsRT) called() string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return strings.Join(rt.calls, " ")
}

// draft_renew_days and slack.draft.renew (1.23.0; the gateway keeps pseudo-drafts alive): every draft says when
// kelso renews it (renews_at, draft_renew_days before it would post, 7 by default); a renewal schedules a copy of the
// draft (its text and thread) draft_days ahead first and deletes the old one after, so the draft is never gone and
// never twice; when the old one can't be deleted, the copy is deleted again and the renewal fails. A setting that
// renews before the draft was even made is refused.
func TestDraftRenew(t *testing.T) {
	m := loadManifest(t)
	f, ok := m.ConfigField("draft_renew_days")
	if !ok || f.Default != strconv.Itoa(slack.DefaultDraftRenewDays) || slack.DefaultDraftRenewDays != 7 {
		t.Fatalf("draft_renew_days: %+v", f)
	}
	for _, v := range []string{"1", "7", "30", "119"} {
		if err := manifest.CheckConfig(m, map[string]string{"draft_renew_days": v}); err != nil {
			t.Errorf("draft_renew_days=%s refused: %v", v, err)
		}
	}
	for _, v := range []string{"0", "120", "07", "x"} {
		if err := manifest.CheckConfig(m, map[string]string{"draft_renew_days": v}); err == nil {
			t.Errorf("draft_renew_days=%s accepted", v)
		}
	}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	op := func(id string) manifest.Op {
		for _, o := range m.Ops {
			if o.ID == id {
				return o
			}
		}
		t.Fatalf("no op %s", id)
		return manifest.Op{}
	}
	var last *conformance.Ctx
	run := func(rt http.RoundTripper, id string, cfg map[string]string, in string) (any, error) {
		b := &conformance.Backend{Client: &http.Client{Transport: rt}, Credential: fakes.SlackBotToken, Variant: "token"}
		conn := kit.Connection{ID: "con_test", Label: "work", Connector: "slack", Config: cfg}
		last = conformance.NewCtx(t.Context(), m, op(id), conn, b, at)
		last.Ops = slack.Connector().Ops
		switch id {
		case "slack.draft.create":
			return slack.DraftCreate.Invoke(last, json.RawMessage(in))
		default:
			return slack.DraftRenew.Invoke(last, json.RawMessage(in))
		}
	}
	day := 24 * time.Hour
	posting := func(channel, text string, days int) time.Time {
		return time.Unix(slack.DraftPostAt(channel, text, at, days), 0).UTC()
	}
	out, err := run(&scheduledRT{}, "slack.draft.create", nil, `{"channel":"C0KELSOGEN","text":"hi"}`)
	if err != nil {
		t.Fatal(err)
	}
	p := posting("C0KELSOGEN", "hi", 119)
	if d := out.(slack.Draft); d.PostsAt != p.Format(time.RFC3339) || d.RenewsAt != p.Add(-7*day).Format(time.RFC3339) {
		t.Errorf("posts_at %s, renews_at %s, want %s and 7 days before", d.PostsAt, d.RenewsAt, p)
	}
	// The post time is a fingerprint: draft_days ahead less a jitter of up to slack.MaxJitter, never past it.
	if j := at.Add(119 * day).Sub(p); j < 0 || j >= slack.MaxJitter || posting("C0KELSOGEN", "hi there", 119).Equal(p) {
		t.Errorf("jitter %v", j)
	}
	out, err = run(&scheduledRT{}, "slack.draft.create", map[string]string{"draft_days": "30", "draft_renew_days": "10"}, `{"channel":"C0KELSOGEN","text":"hi"}`)
	if p := posting("C0KELSOGEN", "hi", 30); err != nil || out.(slack.Draft).RenewsAt != p.Add(-10*day).Format(time.RFC3339) {
		t.Errorf("draft_days 30, renew 10: %+v %v", out, err)
	}
	for _, cfg := range []map[string]string{{"draft_days": "7"}, {"draft_days": "10", "draft_renew_days": "12"}} {
		if _, err := run(&scheduledRT{}, "slack.draft.create", cfg, `{"channel":"C0KELSOGEN","text":"hi"}`); !isCode(err, problem.Conflict) {
			t.Errorf("%v: renewing before the draft is made: %v", cfg, err)
		}
	}

	// A draft made 112 days ago, posting in 7 days: renewed into Q2, scheduled at its fingerprint, in its thread.
	// kelso's record (posts_at, digest) is the proof it is a draft: the age rule doesn't decide a renewal. The
	// copy's post time is recorded on the item (pending_at, kit.Tentative) before the copy is asked for.
	posts := at.Add(7 * day)
	digest := slack.TextDigest("draft text")
	draft := func() *draftsRT {
		return &draftsRT{now: at.Unix(), msgs: []draftMsg{{ID: "Q1", Channel: "C0KELSOGEN", Text: "draft text",
			Created: at.Add(-112 * day).Unix(), PostAt: posts.Unix()}}}
	}
	record := func(fields map[string]string) string {
		in := map[string]string{"channel": "C0KELSOGEN", "id": "Q1", "thread_ts": "1768470000.000100",
			"posts_at": posts.Format(time.RFC3339), "digest": digest}
		for k, v := range fields {
			if v == "" {
				delete(in, k)
			} else {
				in[k] = v
			}
		}
		b, _ := json.Marshal(in)
		return string(b)
	}
	renewIn := record(nil)
	copyAt := posting("C0KELSOGEN", "draft text", 119)
	pendingIn := record(map[string]string{"pending_at": copyAt.Format(time.RFC3339)})
	renewed := slack.Draft{ID: "Q2", Channel: "C0KELSOGEN", ThreadTS: "1768470000.000100",
		PostsAt: copyAt.Format(time.RFC3339), RenewsAt: copyAt.Add(-7 * day).Format(time.RFC3339), Digest: digest}
	rt := draft()
	out, err = run(rt, "slack.draft.renew", nil, renewIn)
	if err != nil {
		t.Fatal(err)
	}
	if out.(slack.Draft) != renewed {
		t.Errorf("renewed %+v, want %+v", out, renewed)
	}
	if got := rt.called(); got != "chat.scheduledMessages.list chat.scheduleMessage chat.deleteScheduledMessage:Q1" {
		t.Errorf("calls %s", got)
	}
	if rt.sched[0]["text"] != "draft text" || rt.sched[0]["thread_ts"] != "1768470000.000100" || rt.ids() != "Q2" {
		t.Errorf("the copy: %v; left %s", rt.sched, rt.ids())
	}
	if len(last.Tentatives) != 1 || last.Tentatives[0].After != 1 ||
		string(last.Tentatives[0].Fields) != `{"digest":"`+slack.TextDigest("draft text")+`","pending_at":"`+copyAt.Format(time.RFC3339)+`"}` {
		t.Errorf("tentatives %+v", last.Tentatives)
	}
	// The copy's answer can't be read: the listing finds the copy at its fingerprint, and the renewal goes on.
	rt = draft()
	rt.reply = map[string]string{"chat.scheduleMessage": unreadable}
	out, err = run(rt, "slack.draft.renew", nil, renewIn)
	if err != nil || out.(slack.Draft) != renewed || rt.ids() != "Q2" || rt.called() !=
		"chat.scheduledMessages.list chat.scheduleMessage chat.scheduledMessages.list chat.deleteScheduledMessage:Q1" {
		t.Errorf("unreadable copy answer: %+v %v; left %s, calls %s", out, err, rt.ids(), rt.called())
	}
	// The tentative can't be recorded: nothing is scheduled, and the renewal fails.
	rt = draft()
	b := &conformance.Backend{Client: &http.Client{Transport: rt}, Credential: fakes.SlackBotToken, Variant: "token"}
	c := conformance.NewCtx(t.Context(), m, op("slack.draft.renew"), kit.Connection{ID: "con_test", Connector: "slack"}, b, at)
	c.Ops, c.TentativeErr = slack.Connector().Ops, errors.New("store down")
	if _, err := slack.DraftRenew.Invoke(c, json.RawMessage(renewIn)); err == nil || rt.called() != "chat.scheduledMessages.list" {
		t.Errorf("tentative refused: %v, calls %s", err, rt.called())
	}

	// No longer a draft by the age rule (Slack's date_created reset by an edit, kelso's clock behind, draft_days
	// raised since): still kelso's draft, renewed.
	for name, c := range map[string]struct {
		created int64
		cfg     map[string]string
	}{"created yesterday": {at.Add(-day).Unix(), nil}, "draft_days raised": {at.Add(-112 * day).Unix(), map[string]string{"draft_days": "120"}}} {
		rt = draft()
		rt.msgs[0].Created = c.created
		if out, err := run(rt, "slack.draft.renew", c.cfg, renewIn); err != nil || out.(slack.Draft).ID != "Q2" || rt.ids() != "Q2" {
			t.Errorf("%s: %+v %v; left %s", name, out, err, rt.ids())
		}
	}

	// Edited in Slack: the copy takes the new text, and its digest.
	rt = draft()
	rt.msgs[0].Text = "edited text"
	if out, err := run(rt, "slack.draft.renew", nil, renewIn); err != nil || out.(slack.Draft).Digest != slack.TextDigest("edited text") ||
		rt.sched[0]["text"] != "edited text" {
		t.Errorf("edited: %+v %v", out, err)
	}

	// Rescheduled in Slack to post sooner than kelso's record: no longer kelso's to keep. Released (the gateway drops
	// it and tells the owner), nothing scheduled or deleted.
	rt = draft()
	rt.msgs[0].PostAt = at.Add(day).Unix()
	out, err = run(rt, "slack.draft.renew", nil, renewIn)
	if d, _ := out.(slack.Draft); err != nil || d.ID != "" || !strings.Contains(d.Released, at.Add(day).Format(time.RFC3339)) {
		t.Errorf("rescheduled sooner: %+v %v", out, err)
	}
	if got := rt.called(); got != "chat.scheduledMessages.list" {
		t.Errorf("calls %s", got)
	}
	// …with the copy an earlier renewal recorded as pending: the copy goes first.
	rt = draft()
	rt.msgs[0].PostAt = at.Add(day).Unix()
	rt.msgs = append(rt.msgs, draftMsg{ID: "Q7", Channel: "C0KELSOGEN", Text: "draft text", Created: at.Unix(), PostAt: copyAt.Unix()})
	if out, err := run(rt, "slack.draft.renew", nil, pendingIn); err != nil || out.(slack.Draft).Released == "" || rt.ids() != "Q1" {
		t.Errorf("released with a copy: %+v %v; left %s", out, err, rt.ids())
	}

	// Gone from Slack (sent or deleted there): not_found, so the gateway stops keeping it.
	rt = draft()
	rt.msgs = nil
	if _, err := run(rt, "slack.draft.renew", nil, pendingIn); !isCode(err, problem.NotFound) {
		t.Errorf("gone: %v", err)
	}

	// The copy an earlier renewal recorded as pending (its outcome never recorded: its audit failed, or the old
	// one's delete answer was lost): adopted, not made again, and nothing posts twice.
	rt = draft()
	rt.msgs = []draftMsg{{ID: "Q7", Channel: "C0KELSOGEN", Text: "draft text", Created: at.Unix(), PostAt: copyAt.Unix()}}
	out, err = run(rt, "slack.draft.renew", nil, pendingIn)
	if d, _ := out.(slack.Draft); err != nil || d.ID != "Q7" || d.Digest != digest || rt.called() != "chat.scheduledMessages.list" {
		t.Errorf("adopted: %+v %v, calls %s", out, err, rt.called())
	}
	rt = draft()
	rt.msgs = append(rt.msgs, draftMsg{ID: "Q7", Channel: "C0KELSOGEN", Text: "draft text", Created: at.Unix(), PostAt: copyAt.Unix()})
	out, err = run(rt, "slack.draft.renew", nil, pendingIn)
	if d, _ := out.(slack.Draft); err != nil || d.ID != "Q7" || rt.ids() != "Q7" {
		t.Errorf("the pending copy adopted, the old one deleted: %+v %v; left %s", out, err, rt.ids())
	}
	// The person's own message with the same text, later, or at another time than the fingerprint: never a copy.
	for _, other := range []int64{at.Add(119 * day).Unix(), copyAt.Unix() + 1} {
		rt = draft()
		rt.msgs = append(rt.msgs, draftMsg{ID: "Q8", Channel: "C0KELSOGEN", Text: "draft text", Created: at.Unix(), PostAt: other})
		out, err = run(rt, "slack.draft.renew", nil, pendingIn)
		if d, _ := out.(slack.Draft); err != nil || d.ID != "Q2" || rt.ids() != "Q8 Q2" {
			t.Errorf("a same-text message at %d taken: %+v %v; left %s", other, out, err, rt.ids())
		}
		rt.msgs = rt.msgs[:1]
		rt.msgs[0] = draftMsg{ID: "Q8", Channel: "C0KELSOGEN", Text: "draft text", PostAt: other}
		if _, err := run(rt, "slack.draft.renew", nil, pendingIn); !isCode(err, problem.NotFound) || rt.ids() != "Q8" {
			t.Errorf("gone, a same-text message at %d left: %v; left %s", other, err, rt.ids())
		}
	}

	// A tentative draft (its save's answer never recorded): no id, found by its fingerprint and adopted; absent, not_found.
	tentIn := record(map[string]string{"id": "", "posts_at": copyAt.Format(time.RFC3339), "pending_at": copyAt.Format(time.RFC3339)})
	rt = &draftsRT{now: at.Unix(), msgs: []draftMsg{{ID: "Q5", Channel: "C0KELSOGEN", Text: "draft text", PostAt: copyAt.Unix()}}}
	if out, err := run(rt, "slack.draft.renew", nil, tentIn); err != nil || out.(slack.Draft).ID != "Q5" || rt.called() != "chat.scheduledMessages.list" {
		t.Errorf("tentative found: %+v %v, calls %s", out, err, rt.called())
	}
	rt = &draftsRT{now: at.Unix()}
	if _, err := run(rt, "slack.draft.renew", nil, tentIn); !isCode(err, problem.NotFound) {
		t.Errorf("tentative absent: %v", err)
	}

	// The copy's answer is lost: the listing finds the copy at its fingerprint, and the renewal goes on.
	rt = draft()
	rt.lose = map[string]bool{"chat.scheduleMessage": true}
	if out, err := run(rt, "slack.draft.renew", nil, renewIn); err != nil || out.(slack.Draft) != renewed || rt.ids() != "Q2" {
		t.Errorf("copy answer lost: %+v %v; left %s", out, err, rt.ids())
	}
	// …and the listing fails too: the renewal fails (the old draft stays kept, its copy pending), and the next one,
	// with the pending copy recorded, adopts it.
	rt = draft()
	rt.lose = map[string]bool{"chat.scheduleMessage": true}
	rt.listFailFrom = 2
	if _, err := run(rt, "slack.draft.renew", nil, renewIn); err == nil {
		t.Error("copy answer and listing lost: renewed")
	}
	rt.lose, rt.listFailFrom = nil, 0
	if out, err := run(rt, "slack.draft.renew", nil, pendingIn); err != nil || out.(slack.Draft).ID != "Q2" || rt.ids() != "Q2" {
		t.Errorf("the next renewal: %+v %v; left %s", out, err, rt.ids())
	}

	// The old draft's delete answer is lost but it went: the listing shows it gone, the copy is the draft.
	rt = draft()
	rt.lose = map[string]bool{"chat.deleteScheduledMessage": true}
	if out, err := run(rt, "slack.draft.renew", nil, renewIn); err != nil || out.(slack.Draft).ID != "Q2" || rt.ids() != "Q2" {
		t.Errorf("delete answer lost: %+v %v; left %s", out, err, rt.ids())
	}
	// The old draft won't go and is still there: the copy is deleted again, and the renewal fails (the old draft
	// stays kept).
	rt = draft()
	rt.refuse = map[string]string{"chat.deleteScheduledMessage:Q1": "ratelimited"}
	if _, err := run(rt, "slack.draft.renew", nil, renewIn); err == nil || isCode(err, problem.UnknownOutcome) || rt.ids() != "Q1" {
		t.Errorf("old draft not deleted: %v; left %s", err, rt.ids())
	}
	// Nor the copy: the renewal fails, and the next one adopts the pending copy and deletes the old draft.
	rt = draft()
	rt.refuse = map[string]string{"chat.deleteScheduledMessage": "internal_error"}
	if _, err := run(rt, "slack.draft.renew", nil, renewIn); err == nil || rt.ids() != "Q1 Q2" {
		t.Errorf("neither deleted: %v; left %s", err, rt.ids())
	}
	rt.refuse = nil
	if out, err := run(rt, "slack.draft.renew", nil, pendingIn); err != nil || out.(slack.Draft).ID != "Q2" || rt.ids() != "Q2" {
		t.Errorf("the next renewal: %+v %v; left %s", out, err, rt.ids())
	}
	// The draft went while the copy was made (the person sent or deleted it): the copy goes too, and it is gone.
	rt = draft()
	rt.refuse = map[string]string{"chat.deleteScheduledMessage:Q1": "invalid_scheduled_message_id"}
	if _, err := run(rt, "slack.draft.renew", nil, renewIn); !isCode(err, problem.NotFound) || rt.ids() != "Q1" {
		t.Errorf("draft gone meanwhile: %v; left %s", err, rt.ids())
	}
}

// slack.draft.create records its tentative item (kit.Tentative: the renew input that finds the draft by its
// fingerprint) before it asks Slack; one that can't be recorded saves nothing. An answer that is lost is looked up
// in the listing at the exact fingerprint (same conversation and text; Slack's entities for &, < and > aside), so
// the draft is kept; one the listing doesn't show wasn't made (the keeper still looks twice before dropping its
// tentative item); when the listing fails too, the outcome is unknown.
func TestDraftCreateLostAnswer(t *testing.T) {
	m := loadManifest(t)
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var op manifest.Op
	for _, o := range m.Ops {
		if o.ID == "slack.draft.create" {
			op = o
		}
	}
	var last *conformance.Ctx
	run := func(rt http.RoundTripper, in string) (slack.Draft, error) {
		b := &conformance.Backend{Client: &http.Client{Transport: rt}, Credential: fakes.SlackBotToken, Variant: "token"}
		conn := kit.Connection{ID: "con_test", Label: "work", Connector: "slack"}
		last = conformance.NewCtx(t.Context(), m, op, conn, b, at)
		last.Ops = slack.Connector().Ops
		out, err := slack.DraftCreate.Invoke(last, json.RawMessage(in))
		d, _ := out.(slack.Draft)
		return d, err
	}
	in := `{"channel":"C0KELSOGEN","text":"a < b & c","thread_ts":"1768470000.000100"}`
	p := time.Unix(slack.DraftPostAt("C0KELSOGEN", "a < b & c", at, 119), 0).UTC().Format(time.RFC3339)
	rt := &draftsRT{now: at.Unix(), escape: true}
	d, err := run(rt, in)
	if err != nil || d.ID != "Q2" || d.PostsAt != p {
		t.Fatalf("saved: %+v %v", d, err)
	}
	want := `{"channel":"C0KELSOGEN","digest":"` + slack.TextDigest("a < b & c") + `","pending_at":"` + p + `","posts_at":"` + p +
		`","thread_ts":"1768470000.000100"}`
	if len(last.Tentatives) != 1 || last.Tentatives[0].After != 0 || string(last.Tentatives[0].Fields) != want {
		t.Errorf("tentative %+v, want %s", last.Tentatives, want)
	}
	rt = &draftsRT{now: at.Unix()}
	b := &conformance.Backend{Client: &http.Client{Transport: rt}, Credential: fakes.SlackBotToken, Variant: "token"}
	c := conformance.NewCtx(t.Context(), m, op, kit.Connection{ID: "con_test", Connector: "slack"}, b, at)
	c.TentativeErr = errors.New("store down")
	if _, err := slack.DraftCreate.Invoke(c, json.RawMessage(in)); err == nil || rt.called() != "" {
		t.Errorf("tentative refused: %v, calls %s", err, rt.called())
	}

	rt = &draftsRT{now: at.Unix(), escape: true, lose: map[string]bool{"chat.scheduleMessage": true}}
	d, err = run(rt, in)
	if err != nil || d.ID != "Q2" || d.Digest != slack.TextDigest("a < b & c") || d.PostsAt != p {
		t.Errorf("found: %+v %v", d, err)
	}
	if got := rt.called(); got != "chat.scheduleMessage chat.scheduledMessages.list" {
		t.Errorf("calls %s", got)
	}
	// A 200 kelso can't read (Slack made the draft): never retracted, found in the listing and kept.
	// So is an ok without the scheduled message's id: it confirms nothing.
	for name, body := range map[string]string{"unreadable": unreadable,
		"no id": `{"ok":true,"channel":"C0KELSOGEN","post_at":` + strconv.FormatInt(at.Unix(), 10) + `}`} {
		rt = &draftsRT{now: at.Unix(), escape: true, reply: map[string]string{"chat.scheduleMessage": body}}
		d, err = run(rt, in)
		if err != nil || d.ID != "Q2" || d.PostsAt != p || last.Retracted != 0 ||
			rt.called() != "chat.scheduleMessage chat.scheduledMessages.list" {
			t.Errorf("%s answer: %+v %v, retracted %d, calls %s", name, d, err, last.Retracted, rt.called())
		}
	}
	// ... and when the listing fails too: unknown_outcome, the tentative record stays for the keeper.
	rt = &draftsRT{now: at.Unix(), reply: map[string]string{"chat.scheduleMessage": unreadable}, listFail: true}
	if _, err := run(rt, in); !isCode(err, problem.UnknownOutcome) || last.Retracted != 0 {
		t.Errorf("unreadable answer, listing failed: %v, retracted %d", err, last.Retracted)
	}
	// ... and when the listing doesn't show it (not made, or not listed yet): unknown_outcome too, pointing at
	// slack.draft.list, never upstream_error, which invites a retry into a second draft; the record stays.
	rt = &draftsRT{now: at.Unix(), unread: map[string]string{"chat.scheduleMessage": unreadable}}
	if _, err := run(rt, in); !isCode(err, problem.UnknownOutcome) || !strings.Contains(err.Error(), "slack.draft.list") ||
		last.Retracted != 0 {
		t.Errorf("unreadable answer, not listed: %v, retracted %d", err, last.Retracted)
	}
	// Not made: the listing has another text at that time only.
	rt = &draftsRT{now: at.Unix(), drop: map[string]bool{"chat.scheduleMessage": true}, msgs: []draftMsg{{ID: "Q5",
		Channel: "C0KELSOGEN", Text: "other", PostAt: at.Add(119 * 24 * time.Hour).Unix()}}}
	if _, err := run(rt, in); !kit.IsNotDone(err) || isCode(err, problem.UnknownOutcome) || last.Retracted != 0 {
		t.Errorf("not made: %v, retracted %d (one listing proves nothing: the keeper looks twice)", err, last.Retracted)
	}
	// The listing fails too: unknown_outcome.
	rt = &draftsRT{now: at.Unix(), lose: map[string]bool{"chat.scheduleMessage": true}, listFail: true}
	if _, err := run(rt, in); !isCode(err, problem.UnknownOutcome) || !strings.Contains(err.Error(), "slack.draft.list") {
		t.Errorf("listing failed: %v", err)
	}
	// A refusal (the conversation doesn't exist) made nothing: no listing, and the tentative record is retracted.
	rt = &draftsRT{now: at.Unix(), refuse: map[string]string{"chat.scheduleMessage": "channel_not_found"}}
	if _, err := run(rt, in); err == nil || rt.called() != "chat.scheduleMessage" || last.Retracted != 1 {
		t.Errorf("refused: %v, calls %s, retracted %d", err, rt.called(), last.Retracted)
	}
}

// slack.draft.discard (1.29.0; manifest keep.end) deletes the draft kelso's record names and the copy a renewal asked
// for, however old the draft is; a tentative draft is found by its fingerprint; a refused or failed delete is an error,
// so the gateway doesn't take the draft for gone; one the person rescheduled sooner stays and is named; nothing else in
// the conversation is touched.
func TestDraftDiscard(t *testing.T) {
	m := loadManifest(t)
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "slack.draft.discard" })
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	posts, copyAt := at.Add(7*24*time.Hour), at.Add(119*24*time.Hour)
	stamp := func(at time.Time) string { return at.Format(time.RFC3339) }
	const ch, text = "C0KELSOGEN", "draft & text"
	input := func(id, pendingAt string) string {
		in := map[string]string{"channel": ch, "posts_at": stamp(posts), "digest": slack.TextDigest(text)}
		if id != "" {
			in["id"] = id
		}
		if pendingAt != "" {
			in["pending_at"] = pendingAt
		}
		b, _ := json.Marshal(in)
		return string(b)
	}
	old := draftMsg{ID: "Q1", Channel: ch, Text: "draft &amp; text", Created: at.Add(-112 * 24 * time.Hour).Unix(), PostAt: posts.Unix()}
	pending := draftMsg{ID: "Q2", Channel: ch, Text: "draft &amp; text", Created: at.Unix(), PostAt: copyAt.Unix()}
	// The person's own: the same text at another time, and another text at the copy's time.
	own1 := draftMsg{ID: "Q8", Channel: ch, Text: "draft &amp; text", Created: at.Unix(), PostAt: copyAt.Unix() + 60}
	own2 := draftMsg{ID: "Q9", Channel: ch, Text: "lunch?", Created: at.Unix(), PostAt: copyAt.Unix()}
	sooner := old
	sooner.PostAt = posts.Add(-24 * time.Hour).Unix()
	for _, c := range []struct {
		name, in string
		msgs     []draftMsg
		rt       *draftsRT
		left     string
		released bool
		gone     bool
		code     problem.Code // "": no error; "any": some error, not not_found
	}{
		{name: "the draft", in: input("Q1", ""), msgs: []draftMsg{old}},
		{name: "the draft and a pending copy", in: input("Q1", stamp(copyAt)), msgs: []draftMsg{old, pending}},
		{name: "the pending copy is already absent", in: input("Q1", stamp(copyAt)), msgs: []draftMsg{old}, gone: true},
		{name: "only the pending copy is left", in: input("Q1", stamp(copyAt)), msgs: []draftMsg{pending}, gone: true},
		{name: "tentative, found", in: input("", stamp(copyAt)), msgs: []draftMsg{pending}},
		{name: "tentative, absent", in: input("", stamp(copyAt)), code: problem.NotFound},
		{name: "gone", in: input("Q1", ""), code: problem.NotFound},
		{name: "gone while it is deleted", in: input("Q1", ""), msgs: []draftMsg{old},
			rt: &draftsRT{refuse: map[string]string{"chat.deleteScheduledMessage": "invalid_scheduled_message_id"}}, left: "Q1", gone: true},
		{name: "the copy is gone while it is deleted", in: input("Q1", stamp(copyAt)), msgs: []draftMsg{old, pending},
			rt: &draftsRT{refuse: map[string]string{"chat.deleteScheduledMessage:Q2": "invalid_scheduled_message_id"}}, left: "Q2", gone: true},
		{name: "rescheduled sooner", in: input("Q1", stamp(copyAt)), msgs: []draftMsg{sooner, pending}, left: "Q1", released: true},
		{name: "the delete is refused", in: input("Q1", ""), msgs: []draftMsg{old},
			rt: &draftsRT{refuse: map[string]string{"chat.deleteScheduledMessage": "ratelimited"}}, left: "Q1", code: "any"},
		{name: "the copy's delete is refused", in: input("Q1", stamp(copyAt)), msgs: []draftMsg{old, pending},
			rt: &draftsRT{refuse: map[string]string{"chat.deleteScheduledMessage:Q2": "ratelimited"}}, left: "Q1 Q2", code: "any"},
		{name: "the delete's answer is lost", in: input("Q1", ""), msgs: []draftMsg{old},
			rt: &draftsRT{lose: map[string]bool{"chat.deleteScheduledMessage": true}}, code: "any"},
		{name: "no listing", in: input("Q1", ""), msgs: []draftMsg{old}, rt: &draftsRT{listFail: true}, left: "Q1", code: "any"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.rt == nil {
				c.rt = &draftsRT{}
			}
			rt := &draftsRT{now: at.Unix(), msgs: append(slices.Clone(c.msgs), own1, own2), refuse: c.rt.refuse, lose: c.rt.lose, listFail: c.rt.listFail}
			b := &conformance.Backend{Client: &http.Client{Transport: rt}, Credential: fakes.SlackBotToken, Variant: "token"}
			ctx := conformance.NewCtx(t.Context(), m, m.Ops[i], kit.Connection{ID: "con_test", Label: "work", Connector: "slack"}, b, at)
			// No other op runs for it: after a withdrawal the connection serves this one alone.
			out, err := slack.DraftDiscard.Invoke(ctx, json.RawMessage(c.in))
			switch {
			case c.code == "" && err != nil, c.code == "any" && (err == nil || isCode(err, problem.NotFound)),
				c.code != "" && c.code != "any" && !isCode(err, c.code):
				t.Errorf("error %v, want %q", err, c.code)
			}
			if want := strings.TrimSpace(c.left + " Q8 Q9"); rt.ids() != want {
				t.Errorf("left %q, want %q", rt.ids(), want)
			}
			if err == nil {
				if d := out.(slack.Discarded); d.ID == "" || d.Channel != ch || (d.Released != "") != c.released || d.Gone != c.gone {
					t.Errorf("answer %+v", d)
				}
			}
			if len(rt.sched) != 0 {
				t.Errorf("a discard scheduled %v", rt.sched)
			}
		})
	}
}

// A page that cannot establish absence leaves cleanup retryable, with no deletion or response content in the error.
func TestDraftDiscardRejectsUnfaithfulPages(t *testing.T) {
	m := loadManifest(t)
	op := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "slack.draft.discard" })]
	for name, body := range map[string]string{
		"list is a string":          `{"ok":true,"scheduled_messages":"private response"}`,
		"list is null":              `{"ok":true,"scheduled_messages":null}`,
		"list is missing":           `{"ok":true}`,
		"item is not an object":     `{"ok":true,"scheduled_messages":["private response"]}`,
		"item has no id":            `{"ok":true,"scheduled_messages":[{"text":"private response","post_at":1}]}`,
		"trailing garbage":          `{"ok":true,"scheduled_messages":[]}private response`,
		"trailing document":         `{"ok":true,"scheduled_messages":[]}{"text":"private response"}`,
		"cursor is too long":        `{"ok":true,"scheduled_messages":[],"response_metadata":{"next_cursor":"` + strings.Repeat("x", 2049) + `"}}`,
		"cursor is an object":       `{"ok":true,"scheduled_messages":[],"response_metadata":{"next_cursor":{"text":"private response"}}}`,
		"metadata is not an object": `{"ok":true,"scheduled_messages":[],"response_metadata":"private response"}`,
		"service error":             `{"ok":false,"error":"ratelimited"}`,
	} {
		t.Run(name, func(t *testing.T) {
			rt := &draftsRT{unread: map[string]string{"chat.scheduledMessages.list": body}}
			b := &conformance.Backend{Client: &http.Client{Transport: rt}, Credential: fakes.SlackBotToken, Variant: "token"}
			ctx := conformance.NewCtx(t.Context(), m, op, kit.Connection{ID: "con_test", Connector: "slack"}, b, time.Now())
			_, err := slack.DraftDiscard.Invoke(ctx, json.RawMessage(`{"channel":"C0KELSOGEN","id":"Q1","posts_at":"2027-01-08T00:00:00Z","digest":"`+slack.TextDigest("draft")+`"}`))
			if err == nil || isCode(err, problem.NotFound) || strings.Contains(err.Error(), "private response") {
				t.Errorf("cleanup error: %v", err)
			}
			if !slices.Equal(rt.calls, []string{"chat.scheduledMessages.list"}) {
				t.Errorf("cleanup calls: %v", rt.calls)
			}
		})
	}
}

// A supported continuation is followed even when no wanted item is on the first page.
func TestDraftDiscardFollowsTheWholeCursor(t *testing.T) {
	m := loadManifest(t)
	op := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "slack.draft.discard" })]
	for _, size := range []int{1025, 2048} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			cursor := strings.Repeat("x", size)
			deleted, pages := false, 0
			rt := roundTrip(func(r *http.Request) string {
				if strings.HasSuffix(r.URL.Path, "/chat.deleteScheduledMessage") {
					deleted = true
					return `{"ok":true}`
				}
				pages++
				if pages == 1 {
					return `{"ok":true,"scheduled_messages":[],"response_metadata":{"next_cursor":"` + cursor + `"}}`
				}
				if pages > 2 || r.URL.Query().Get("cursor") != cursor {
					t.Fatal("continuation changed")
				}
				return `{"ok":true,"scheduled_messages":[{"id":"Q1","channel_id":"C0KELSOGEN","post_at":1799366400,"text":"draft"}]}`
			})
			b := &conformance.Backend{Client: &http.Client{Transport: rt}, Credential: fakes.SlackBotToken, Variant: "token"}
			ctx := conformance.NewCtx(t.Context(), m, op, kit.Connection{ID: "con_test", Connector: "slack"}, b, time.Now())
			_, err := slack.DraftDiscard.Invoke(ctx, json.RawMessage(`{"channel":"C0KELSOGEN","id":"Q1","posts_at":"2027-01-08T00:00:00Z","digest":"`+slack.TextDigest("draft")+`"}`))
			if err != nil || !deleted || pages != 2 {
				t.Fatalf("error %v, deleted %v, pages %d", err, deleted, pages)
			}
		})
	}
}

// Optional text and unrelated fields must not prevent deletion of a draft identified by its recorded ID.
func TestDraftDiscardWithOptionalFields(t *testing.T) {
	m := loadManifest(t)
	op := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "slack.draft.discard" })]
	const old = `{"id":"Q1","channel_id":"C0KELSOGEN","post_at":1799366400}`
	for name, items := range map[string]string{
		"another item without text":                 strings.TrimSuffix(old, "}") + `,"text":"draft"}` + `,{"id":"Q9","channel_id":"C0KELSOGEN","post_at":1799366460}`,
		"the recorded item without text":            old,
		"unrelated optional fields of another kind": old + `,{"id":"Q9","post_at":{},"text":[]}`,
		"unknown fields":                            `{"id":"Q1","channel_id":"C0KELSOGEN","post_at":1799366400,"text":"draft","future":{"nested":true}}`,
	} {
		t.Run(name, func(t *testing.T) {
			deleted := false
			b := &conformance.Backend{Credential: fakes.SlackBotToken, Variant: "token", Client: &http.Client{Transport: roundTrip(func(r *http.Request) string {
				if strings.HasSuffix(r.URL.Path, "/chat.deleteScheduledMessage") {
					deleted = true
					return `{"ok":true}`
				}
				return `{"ok":true,"scheduled_messages":[` + items + `],"warning":{"future":[]}}`
			})}}
			ctx := conformance.NewCtx(t.Context(), m, op, kit.Connection{ID: "con_test", Connector: "slack"}, b, time.Now())
			_, err := slack.DraftDiscard.Invoke(ctx, json.RawMessage(`{"channel":"C0KELSOGEN","id":"Q1","posts_at":"2027-01-08T00:00:00Z","digest":"`+slack.TextDigest("draft")+`"}`))
			if err != nil || !deleted {
				t.Fatalf("error %v, deleted %v", err, deleted)
			}
		})
	}
}

// A possible pending copy without comparison text is uncertain, while another time rules it out.
func TestDraftDiscardNeedsTextForAPossibleCopy(t *testing.T) {
	m := loadManifest(t)
	op := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "slack.draft.discard" })]
	for name, c := range map[string]struct {
		candidate string
		bad       bool
	}{
		"other time":                     {`{"id":"Q9","post_at":1799452860}`, false},
		"same time without text":         {`{"id":"Q9","post_at":1799452800}`, true},
		"same time with unreadable text": {`{"id":"Q9","post_at":1799452800,"text":{}}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			deleted := false
			b := &conformance.Backend{Credential: fakes.SlackBotToken, Variant: "token", Client: &http.Client{Transport: roundTrip(func(r *http.Request) string {
				if strings.HasSuffix(r.URL.Path, "/chat.deleteScheduledMessage") {
					deleted = true
					return `{"ok":true}`
				}
				return `{"ok":true,"scheduled_messages":[{"id":"Q1","channel_id":"C0KELSOGEN","post_at":1799366400},` + c.candidate + `]}`
			})}}
			ctx := conformance.NewCtx(t.Context(), m, op, kit.Connection{ID: "con_test", Connector: "slack"}, b, time.Now())
			_, err := slack.DraftDiscard.Invoke(ctx, json.RawMessage(`{"channel":"C0KELSOGEN","id":"Q1","posts_at":"2027-01-08T00:00:00Z","pending_at":"2027-01-09T00:00:00Z","digest":"`+slack.TextDigest("draft")+`"}`))
			if (err != nil) != c.bad || deleted == c.bad || err != nil && isCode(err, problem.NotFound) {
				t.Fatalf("error %v, deleted %v", err, deleted)
			}
		})
	}
}
