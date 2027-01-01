package slack_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// TestSearchNarrowsWithoutSlack: a search narrowed to one conversation or author returns only its
// matches even when Slack ignores in: and from:, says it filtered, and reports no count that includes the others.
func TestSearchNarrowsWithoutSlack(t *testing.T) {
	w := newWorld(t, fakes.SlackUserViewToken)
	w.env.Slack.SetSearchIgnoresModifiers(true)
	for _, tc := range []struct {
		input string
		keep  func(item map[string]any) bool
	}{
		{`{"text":"budget","channel":"` + fakes.SlackDM + `"}`, func(it map[string]any) bool { return it["channel"] == fakes.SlackDM }},
		{`{"text":"budget","from":"` + fakes.SlackOutsiderID + `"}`, func(it map[string]any) bool { return it["user"] == fakes.SlackOutsiderID }},
	} {
		out, _, err := w.invoke("slack.search.messages", tc.input)
		if err != nil {
			t.Fatal(err)
		}
		items, _ := out["items"].([]any)
		if len(items) == 0 {
			t.Fatalf("%s: no match kept", tc.input)
		}
		for _, x := range items {
			if it, _ := x.(map[string]any); !tc.keep(it) {
				t.Fatalf("%s: kept %v", tc.input, it)
			}
		}
		if out["filtered"] != true || out["total"] != float64(0) {
			t.Fatalf("%s: filtered %v total %v: want filtered and no count of the matches elsewhere", tc.input, out["filtered"], out["total"])
		}
	}
}

// TestScopedRulesReachEvents: a data rule and a lock scoped to one conversation apply to the events of
// slack.dm.message.created, slack.thread.changed and slack.message.created as to the read ops' results. The
// item is wrapped as the gateway's intake does ({"items": [item]}, the op's identity list) and screened with the
// read op's field map by the real content filter.
func TestScopedRulesReachEvents(t *testing.T) {
	m := loadManifest(t)
	withhold := screen.DataRule{Name: "hr-dm", Match: screen.Match{Scope: map[string]string{"channel": fakes.SlackDM}},
		Action: screen.ActionWithhold}
	threadRule := screen.DataRule{Name: "gen-thread", Match: screen.Match{Scope: map[string]string{"channel": general}},
		Action: screen.ActionWithhold}
	conn := screen.Connection{ID: "con_slack", Label: "work", Connector: "slack", Mode: "enforce",
		Rules: append(filter.DefaultRules(), withhold, threadRule)}
	for _, tc := range []struct {
		kind kit.WatchKind
		args map[string]any
		page string
		op   string
	}{
		{slack.DMMessageCreated, dmArgs, "dm.json", "slack.dm.message.list"},
		{slack.ThreadChanged, threadArgs, "replies.json", "slack.thread.get"},
		{slack.MessageCreated, generalArgs, "history.json", "slack.message.list"},
	} {
		evs, err := tc.kind.Normalize(nil, kit.RawPage{Status: 200, Body: readPage(t, tc.page), Args: tc.args})
		if err != nil || len(evs) == 0 {
			t.Fatalf("%s: %d events, %v", tc.op, len(evs), err)
		}
		fm := manifestOp(t, m, tc.op).Content
		for _, e := range evs {
			doc, _ := json.Marshal(map[string]any{"items": []json.RawMessage{e.Item}})
			r := filter.New().Run(t.Context(), conn, screen.Op{ID: tc.op, Version: 1, PrincipalKind: "agent"}, *fm, doc)
			var out struct {
				Items []map[string]any `json:"items"`
			}
			if err := json.Unmarshal(r.Response.JSON, &out); err != nil || len(out.Items) != 1 {
				t.Fatalf("%s: screened %s", tc.op, r.Response.JSON)
			}
			var item map[string]any
			_ = json.Unmarshal(e.Item, &item)
			if text, _ := item["text"].(string); text != "" && out.Items[0]["text"] == text {
				t.Errorf("%s: the channel-scoped rule didn't reach event %s: %s", tc.op, e.Subject.ID, r.Response.JSON)
			}
		}
	}
	// A rule scoped to another conversation leaves the events alone.
	other := screen.Connection{ID: "con_slack", Label: "work", Connector: "slack", Mode: "enforce",
		Rules: append(filter.DefaultRules(), screen.DataRule{Name: "other",
			Match: screen.Match{Scope: map[string]string{"channel": "D0SOMEONE9"}}, Action: screen.ActionWithhold})}
	evs, _ := slack.DMMessageCreated.Normalize(nil, kit.RawPage{Status: 200, Body: readPage(t, "dm.json"), Args: dmArgs})
	doc, _ := json.Marshal(map[string]any{"items": []json.RawMessage{evs[1].Item}})
	r := filter.New().Run(t.Context(), other, screen.Op{ID: "slack.dm.message.list", Version: 1, PrincipalKind: "agent"},
		*manifestOp(t, m, "slack.dm.message.list").Content, doc)
	if !json.Valid(r.Response.JSON) || string(r.Response.JSON) == "" {
		t.Fatal("screening failed")
	}
	var out struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(r.Response.JSON, &out)
	if out.Items[0]["text"] != "ok\nsecond line" {
		t.Fatalf("a rule for another conversation changed the event: %s", r.Response.JSON)
	}
}

func manifestOp(t testing.TB, m manifest.Manifest, id string) manifest.Op {
	t.Helper()
	for _, o := range m.Ops {
		if o.ID == id {
			return o
		}
	}
	t.Fatalf("no manifest op %s", id)
	return manifest.Op{}
}

// TestScopedLockReachesDMEvents: a never-pass lock scoped to one direct conversation applies to its
// events: a keep rule lets a one-time code through elsewhere, but not inside the locked conversation.
func TestScopedLockReachesDMEvents(t *testing.T) {
	m := loadManifest(t)
	fm := *manifestOp(t, m, "slack.dm.message.list").Content
	otp := screen.DetectorMatch{Kind: screen.KindOTP}
	// An admin-written keep narrower than the preset drop (protected kinds are kept only by admin rules).
	keep := screen.DataRule{Name: "keep-codes", Match: screen.Match{Detector: &otp, Op: []string{"slack.*"}},
		Action: screen.ActionKeep, AdminOnly: true}
	page := func(ch string) []byte {
		return []byte(`{"ok":true,"channel":"` + ch + `","messages":[{"type":"message","user":"` + fakes.SlackOutsiderID +
			`","text":"your login code is 902114","ts":"1768470000.000100"}]}`)
	}
	screened := func(ch string, locks []screen.Lock) string {
		evs, err := slack.DMMessageCreated.Normalize(nil, kit.RawPage{Status: 200, Body: page(ch), Args: dmArgs})
		if err != nil || len(evs) != 1 {
			t.Fatalf("%d events, %v", len(evs), err)
		}
		conn := screen.Connection{ID: "con_slack", Label: "work", Connector: "slack", Mode: "enforce",
			Rules: append(filter.DefaultRules(), keep), Locks: locks}
		doc, _ := json.Marshal(map[string]any{"items": []json.RawMessage{evs[0].Item}})
		r := filter.New().Run(t.Context(), conn, screen.Op{ID: "slack.dm.message.list", Version: 1, PrincipalKind: "agent"}, fm, doc)
		var out struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(r.Response.JSON, &out); err != nil || len(out.Items) != 1 {
			t.Fatalf("screened %s", r.Response.JSON)
		}
		text, _ := out.Items[0]["text"].(string)
		return text
	}
	lock := []screen.Lock{{Connection: "work", Scope: map[string]string{"channel": fakes.SlackDM}, NeverPass: []string{screen.KindOTP}}}
	if got := screened(fakes.SlackGroupDM, lock); !strings.Contains(got, "902114") {
		t.Fatalf("outside the lock the keep rule holds: %q", got)
	}
	if got := screened(fakes.SlackDM, lock); strings.Contains(got, "902114") {
		t.Fatalf("the lock scoped to the conversation didn't reach its event: %q", got)
	}
}

// TestSearchMentionsOfTheAccount: mentions finds the messages that mention a user, the account's own
// id included, without free text (TestMentions checks that a match without the <@U…> form is left out).
func TestSearchMentionsOfTheAccount(t *testing.T) {
	w := newWorld(t, fakes.SlackUserViewToken)
	at := fakes.ScriptEpoch
	w.env.Slack.Script.At(
		fakes.Change{At: at.Add(time.Second), Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, ID: "1768500001.000100",
			Data: map[string]any{"user": fakes.SlackOutsiderID, "text": "<@" + fakes.SlackUserID + "> can you check the deploy?"}},
		fakes.Change{At: at.Add(2 * time.Second), Kind: fakes.ChangeMessage, Target: fakes.SlackDM, ID: "1768500002.000100",
			Data: map[string]any{"user": fakes.SlackOutsiderID, "text": "ping <@" + fakes.SlackUserID + "|alice> about the deploy"}},
		fakes.Change{At: at.Add(3 * time.Second), Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, ID: "1768500003.000100",
			Data: map[string]any{"user": fakes.SlackOutsiderID, "text": "<@" + fakes.SlackOutsiderID + "> deploy is done"}},
	)
	w.env.Slack.Script.Advance(time.Minute)
	out, _, err := w.invoke("slack.search.messages", `{"mentions":"`+fakes.SlackUserID+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range out["items"].([]any) {
		got = append(got, x.(map[string]any)["ts"].(string))
	}
	if want := []string{"1768500002.000100", "1768500001.000100"}; !slices.Equal(got, want) {
		t.Fatalf("mentions: %v, want %v", got, want)
	}
	if out, _, err = w.invoke("slack.search.messages", `{"text":"deploy","mentions":"`+fakes.SlackUserID+`","channel":"`+fakes.SlackGeneral+`"}`); err != nil ||
		len(out["items"].([]any)) != 1 {
		t.Fatalf("mentions with text in #general: %v %v", out, err)
	}
	for _, in := range []string{`{}`, `{"text":""}`, `{"mentions":"@alice"}`, `{"mentions":"<@U0KELSOUSR>"}`} {
		if _, _, err := w.invoke("slack.search.messages", in); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

// TestReactionsNameWhoReacted: each reaction lists the users Slack names, the account among them for
// its own.
func TestReactionsNameWhoReacted(t *testing.T) {
	w := newWorld(t, fakes.SlackUserViewToken)
	out, _, err := w.invoke("slack.reaction.list", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, x := range out["items"].([]any) {
		for _, r := range x.(map[string]any)["reactions"].([]any) {
			users, _ := r.(map[string]any)["users"].([]any)
			if slices.Contains(users, any(fakes.SlackUserID)) {
				n++
			}
		}
	}
	if n == 0 {
		t.Fatalf("no reaction names the account: %v", out)
	}
}

// TestAuthGetNamesTheWorkspaceURL: slack.auth.get gives the workspace's address.
func TestAuthGetNamesTheWorkspaceURL(t *testing.T) {
	w := newWorld(t, fakes.SlackUserViewToken)
	out, _, err := w.invoke("slack.auth.get", `{}`)
	if err != nil || out["url"] != "https://kelso-test.slack.com/" {
		t.Fatalf("auth: %v %v", out, err)
	}
}

// TestSearchTellsRepliesFromChannelMessages: a match is a thread reply when it has thread_ts other than
// its ts; Slack's search leaves thread_ts out of a match, so the connector reads it from the reply's permalink.
func TestSearchTellsRepliesFromChannelMessages(t *testing.T) {
	w := newWorld(t, fakes.SlackUserViewToken)
	out, _, err := w.invoke("slack.search.messages", `{"text":"thanks"}`)
	if err != nil {
		t.Fatal(err)
	}
	items, _ := out["items"].([]any)
	found := false
	for _, x := range items {
		it := x.(map[string]any)
		if it["ts"] != "1768469460.000200" {
			continue
		}
		found = true
		if it["thread_ts"] != "1768469400.000100" ||
			it["permalink"] != "https://kelso-test.slack.com/archives/"+fakes.SlackGeneral+"/p1768469460000200?thread_ts=1768469400.000100&cid="+fakes.SlackGeneral {
			t.Errorf("reply: %v", it)
		}
	}
	if !found {
		t.Fatalf("the reply wasn't found: %v", out)
	}
	out, _, err = w.invoke("slack.search.messages", `{"text":"budget"}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range out["items"].([]any) {
		it := x.(map[string]any)
		if it["thread_ts"] != nil || !strings.HasPrefix(it["permalink"].(string), "https://kelso-test.slack.com/archives/") {
			t.Errorf("channel message: %v", it)
		}
	}
}

// TestDMListSkipsAnUnreadableIM: Slack lists the Slackbot IM of a user who never opened it, and its
// conversations.history answers channel_not_found. slack.dm.message.list reads the other conversations instead of
// failing as a whole with not_found and names the skipped one. Slack has no history of it to give, so the page is
// complete when the listing is: a page that is not complete has a next (complete false with no next left
// the caller no way to the rest). Any other history error still fails the call.
func TestDMListSkipsAnUnreadableIM(t *testing.T) {
	w := newWorld(t, fakes.SlackUserViewToken)
	w.env.Slack.AddSlackbotDM("D0KELSOSLB")
	out, _, err := w.invoke("slack.dm.message.list", `{"oldest":"1768469000.000000"}`)
	if err != nil {
		t.Fatalf("dm list with a Slackbot IM: %v", err)
	}
	items, _ := out["items"].([]any)
	if !slices.ContainsFunc(items, func(x any) bool { return x.(map[string]any)["channel"] == fakes.SlackDM }) {
		t.Fatalf("the readable IM's messages are missing: %v", out)
	}
	if skipped, _ := out["skipped"].([]any); len(skipped) != 1 || skipped[0] != "D0KELSOSLB" || out["complete"] != true || out["next"] != nil {
		t.Fatalf("skipped %v complete %v next %v, want the Slackbot IM, complete true and no next", out["skipped"], out["complete"], out["next"])
	}
	for _, code := range []string{"thread_not_found", "missing_scope", "internal_error"} {
		w.env.Slack.SetHistoryError(fakes.SlackDM, code)
		if _, _, err := w.invoke("slack.dm.message.list", `{"oldest":"1768469000.000000"}`); err == nil {
			t.Errorf("a history answer of %s was skipped, want the call to fail", code)
		}
	}
}

// overfullDMs answers conversations.list with n direct conversations, more than any page asks for.
type overfullDMs int

func (n overfullDMs) RoundTrip(r *http.Request) (*http.Response, error) {
	chans := make([]map[string]string, int(n))
	for i := range chans {
		chans[i] = map[string]string{"id": fmt.Sprintf("D0KELSO%03d", i)}
	}
	b, _ := json.Marshal(map[string]any{"ok": true, "channels": chans})
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

// TestDMListRefusesAnOverfullList: conversations.list answering more conversations than the limit asked for is
// refused as an upstream body before any history is read: reading each could pass the request cap of one run, and a
// smaller limit wouldn't help.
func TestDMListRefusesAnOverfullList(t *testing.T) {
	w := newWorld(t, fakes.SlackUserViewToken)
	w.b = &conformance.Backend{Client: &http.Client{Transport: overfullDMs(60)}, Credential: fakes.SlackUserViewToken,
		Variant: "token"}
	_, ctx, err := w.invoke("slack.dm.message.list", `{"oldest":"1768469000.000000","limit":32}`)
	if !errors.Is(err, kit.ErrUpstreamBody) || len(ctx.Sent) != 1 {
		t.Fatalf("err %v after %d requests: want kit.ErrUpstreamBody after the list request alone", err, len(ctx.Sent))
	}
}

// pagedDMs serves three direct conversations, two per conversations.list page, with 3, 2 and 1 messages since
// any oldest; conversations.history honours its limit and says has_more beyond it.
type pagedDMs struct{}

func (pagedDMs) RoundTrip(r *http.Request) (*http.Response, error) {
	q := r.URL.Query()
	msgs := map[string]int{"D0KELSOA01": 3, "D0KELSOB02": 2, "D0KELSOC03": 1}
	var body any
	switch {
	case strings.HasSuffix(r.URL.Path, "/conversations.list"):
		if q.Get("cursor") == "" {
			body = map[string]any{"ok": true, "channels": []map[string]string{{"id": "D0KELSOA01"}, {"id": "D0KELSOB02"}},
				"response_metadata": map[string]string{"next_cursor": "dGVhbTpDMg=="}}
		} else {
			body = map[string]any{"ok": true, "channels": []map[string]string{{"id": "D0KELSOC03"}}}
		}
	case strings.HasSuffix(r.URL.Path, "/conversations.history"):
		ch := q.Get("channel")
		n := msgs[ch]
		limit := n
		if l, err := strconv.Atoi(q.Get("limit")); err == nil {
			limit = l
		}
		// message i of n has ts 17684700<n-i>0.000100: newest first; latest is exclusive
		var all []map[string]string
		for i := range n {
			ts := fmt.Sprintf("17684700%d0.000100", n-i)
			if l := q.Get("latest"); l != "" && ts >= l {
				continue
			}
			all = append(all, map[string]string{"type": "message", "user": "U0KELSO001", "text": fmt.Sprintf("%s message %d", ch, i), "ts": ts})
		}
		out := all[:min(limit, len(all))]
		if out == nil {
			out = []map[string]string{}
		}
		body = map[string]any{"ok": true, "messages": out, "has_more": len(out) < len(all)}
	default:
		body = map[string]any{"ok": false, "error": "unknown_method"}
	}
	b, _ := json.Marshal(body)
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

// The limit bounds the messages of a page, not the conversations paged over (limit=2 once answered 5
// messages on the first page), and the cursor resumes where a page stopped, inside a conversation (before its last
// message on the page) if need be: every message is read, none twice.
func TestDMListLimitBoundsMessages(t *testing.T) {
	w := newWorld(t, fakes.SlackUserViewToken)
	w.b = &conformance.Backend{Client: &http.Client{Transport: pagedDMs{}}, Credential: fakes.SlackUserViewToken, Variant: "token"}
	in := map[string]any{"oldest": "1768469000.000000", "limit": 2}
	seen := map[string]int{}
	var truncated []any
	for page := 0; ; page++ {
		if page > 5 {
			t.Fatal("no end to the pages")
		}
		b, _ := json.Marshal(in)
		out, _, err := w.invoke("slack.dm.message.list", string(b))
		if err != nil {
			t.Fatal(err)
		}
		items, _ := out["items"].([]any)
		if len(items) > 2 {
			t.Fatalf("page %d: %d items, limit 2", page, len(items))
		}
		for _, x := range items {
			seen[x.(map[string]any)["channel"].(string)]++
		}
		tr, _ := out["partial"].([]any)
		truncated = append(truncated, tr...)
		next, _ := out["next"].(string)
		if next == "" {
			if out["complete"] != true {
				t.Fatalf("last page complete %v", out["complete"])
			}
			break
		}
		if out["complete"] != false {
			t.Fatalf("a page with a next is complete: %v", out)
		}
		in["cursor"] = next
	}
	if seen["D0KELSOA01"] != 3 || seen["D0KELSOB02"] != 2 || seen["D0KELSOC03"] != 1 {
		t.Fatalf("messages per conversation %v", seen)
	}
	if len(truncated) != 0 {
		t.Fatalf("truncated %v", truncated)
	}
}

// listedDMs serves direct conversations in order with the given numbers of messages since any oldest;
// conversations.list honours its limit (its cursor is the offset), and conversations.history honours its limit and
// latest and says has_more beyond them.
type listedDMs struct {
	ids  []string
	msgs map[string]int
}

func (d listedDMs) RoundTrip(r *http.Request) (*http.Response, error) {
	q := r.URL.Query()
	var body any
	switch {
	case strings.HasSuffix(r.URL.Path, "/conversations.list"):
		from, _ := strconv.Atoi(q.Get("cursor"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		to := min(from+limit, len(d.ids))
		chans := []map[string]string{}
		for _, id := range d.ids[from:to] {
			chans = append(chans, map[string]string{"id": id})
		}
		next := ""
		if to < len(d.ids) {
			next = strconv.Itoa(to)
		}
		body = map[string]any{"ok": true, "channels": chans, "response_metadata": map[string]string{"next_cursor": next}}
	case strings.HasSuffix(r.URL.Path, "/conversations.history"):
		ch := q.Get("channel")
		n := d.msgs[ch]
		limit, _ := strconv.Atoi(q.Get("limit"))
		var all []map[string]string
		for i := range n {
			ts := fmt.Sprintf("17684700%d0.000100", n-i)
			if l := q.Get("latest"); l != "" && ts >= l {
				continue
			}
			all = append(all, map[string]string{"type": "message", "user": "U0KELSO001", "text": fmt.Sprintf("%s message %d", ch, i), "ts": ts})
		}
		out := all[:min(limit, len(all))]
		if out == nil {
			out = []map[string]string{}
		}
		body = map[string]any{"ok": true, "messages": out, "has_more": len(out) < len(all)}
	default:
		body = map[string]any{"ok": false, "error": "unknown_method"}
	}
	b, _ := json.Marshal(body)
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

// limit=2 once gave pages of 2, 0, 2 and 1 messages: the page listed as many conversations as the
// limit, and two without messages since oldest made an empty page with a next. A page now reads on through the
// listing past conversations without messages, so a page is empty only at the end (or when one run's request cap
// is spent), and every message is read once.
func TestDMListSkipsEmptyConversations(t *testing.T) {
	ids := []string{"D0KELSOA01", "D0KELSOB02", "D0KELSOC03", "D0KELSOD04", "D0KELSOE05", "D0KELSOF06"}
	msgs := map[string]int{"D0KELSOA01": 2, "D0KELSOE05": 2, "D0KELSOF06": 1}
	for i := range 40 { // more conversations without messages than one run can read: the cap ends that page
		id := fmt.Sprintf("D0KELSOZ%02d", i)
		ids = append(ids[:5], append([]string{id}, ids[5:]...)...)
	}
	w := newWorld(t, fakes.SlackUserViewToken)
	w.b = &conformance.Backend{Client: &http.Client{Transport: listedDMs{ids: ids, msgs: msgs}},
		Credential: fakes.SlackUserViewToken, Variant: "token"}
	in := map[string]any{"oldest": "1768469000.000000", "limit": 2}
	seen := map[string]int{}
	var sizes []int
	for page := 0; ; page++ {
		if page > 10 {
			t.Fatalf("no end to the pages: %v", sizes)
		}
		b, _ := json.Marshal(in)
		out, ctx, err := w.invoke("slack.dm.message.list", string(b))
		if err != nil {
			t.Fatal(err)
		}
		if len(ctx.Sent) > kit.MaxRequests {
			t.Fatalf("page %d sent %d requests", page, len(ctx.Sent))
		}
		items, _ := out["items"].([]any)
		sizes = append(sizes, len(items))
		for _, x := range items {
			seen[x.(map[string]any)["channel"].(string)]++
		}
		next, _ := out["next"].(string)
		if next == "" {
			break
		}
		// Empty with a next only when the run's request cap was spent on conversations without messages.
		if len(items) == 0 && len(ctx.Sent) < kit.MaxRequests-1 {
			t.Fatalf("page %d is empty with a next after %d requests: %v", page, len(ctx.Sent), sizes)
		}
		in["cursor"] = next
	}
	if seen["D0KELSOA01"] != 2 || seen["D0KELSOE05"] != 2 || seen["D0KELSOF06"] != 1 {
		t.Fatalf("messages per conversation %v (pages %v)", seen, sizes)
	}

	// The live case: two conversations without messages between two with: no empty page.
	w.b = &conformance.Backend{Client: &http.Client{Transport: listedDMs{ids: []string{"D0KELSOA01", "D0KELSOB02",
		"D0KELSOC03", "D0KELSOD04", "D0KELSOE05", "D0KELSOF06"}, msgs: msgs}}, Credential: fakes.SlackUserViewToken,
		Variant: "token"}
	delete(in, "cursor")
	sizes = nil
	for page := 0; page < 10; page++ {
		b, _ := json.Marshal(in)
		out, _, err := w.invoke("slack.dm.message.list", string(b))
		if err != nil {
			t.Fatal(err)
		}
		items, _ := out["items"].([]any)
		sizes = append(sizes, len(items))
		next, _ := out["next"].(string)
		if next == "" {
			break
		}
		in["cursor"] = next
	}
	if !slices.Equal(sizes, []int{2, 2, 1}) {
		t.Fatalf("page sizes %v, want [2 2 1]", sizes)
	}
}

// dmPages serves the account's IMs over two conversations.list pages: the first with another user's IM and a next
// cursor, the second with the IM of fakes.SlackOutsiderID. Anything else is refused.
type dmPages struct{}

func (dmPages) RoundTrip(r *http.Request) (*http.Response, error) {
	q := r.URL.Query()
	var body any
	switch {
	case !strings.HasSuffix(r.URL.Path, "/conversations.list") || r.Method != http.MethodGet || q.Get("types") != "im":
		body = map[string]any{"ok": false, "error": "unexpected_request"}
	case q.Get("cursor") == "":
		body = map[string]any{"ok": true, "channels": []map[string]string{{"id": "D0KELSOA01", "user": "U0SOMEONE1"}},
			"response_metadata": map[string]string{"next_cursor": "dGVhbTpEMg=="}}
	case q.Get("cursor") == "dGVhbTpEMg==":
		body = map[string]any{"ok": true, "channels": []map[string]string{{"id": "D0KELSOB02", "user": fakes.SlackOutsiderID}},
			"response_metadata": map[string]string{"next_cursor": ""}}
	default:
		body = map[string]any{"ok": false, "error": "invalid_cursor"}
	}
	b, _ := json.Marshal(body)
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

// TestDMGetPagesThroughTheIMs: slack.dm.get follows conversations.list's cursor past the first page to the IM with
// the user, and a user with no IM on any page answers an empty channel after the last page, never a guess.
func TestDMGetPagesThroughTheIMs(t *testing.T) {
	w := newWorld(t, fakes.SlackUserViewToken)
	w.b = &conformance.Backend{Client: &http.Client{Transport: dmPages{}}, Credential: fakes.SlackUserViewToken,
		Variant: "token"}
	out, ctx, err := w.invoke("slack.dm.get", `{"user":"`+fakes.SlackOutsiderID+`"}`)
	if err != nil || out["channel"] != "D0KELSOB02" || len(ctx.Sent) != 2 {
		t.Fatalf("found on the second page: %v %v after %d requests", out, err, len(ctx.Sent))
	}
	if !strings.Contains(ctx.Sent[1].URL, "cursor=dGVhbTpEMg") {
		t.Fatalf("the second request didn't follow the cursor: %s", ctx.Sent[1].URL)
	}
	out, ctx, err = w.invoke("slack.dm.get", `{"user":"U0NOBODY01"}`)
	if err != nil || out["channel"] != nil || out["user"] != "U0NOBODY01" || len(ctx.Sent) != 2 {
		t.Fatalf("no IM on any page: %v %v after %d requests", out, err, len(ctx.Sent))
	}
}

// Ordinary thread lists keep fixed request bounds and use Slack's cursor, including its repeated parent.
func TestThreadListsPageRepeatedParent(t *testing.T) {
	for _, op := range []string{"slack.thread.get", "slack.message.list"} {
		t.Run(op, func(t *testing.T) {
			w := newWorld(t, fakes.SlackUserToken)
			activity := w.env.Slack.Activity(general)
			root := activity.Write("", time.Unix(1768469000, 0), 10)
			earlier := activity.Write(root, time.Unix(1768469100, 0), 10)
			later := activity.Write(root, time.Unix(1768469200, 0), 10)
			args := map[string]any{"channel": general, "limit": 1}
			if op == "slack.thread.get" {
				args["ts"] = root
			} else {
				args["thread_ts"] = root
			}
			for i, want := range []string{later, earlier} {
				raw, err := json.Marshal(args)
				if err != nil {
					t.Fatal(err)
				}
				out, _, err := w.invoke(op, string(raw))
				if err != nil {
					t.Fatal(err)
				}
				items, _ := out["items"].([]any)
				if len(items) != 2 || items[0].(map[string]any)["ts"] != root || items[1].(map[string]any)["ts"] != want || (out["next"] == nil) != (i == 1) {
					t.Fatalf("page %d: unexpected identities, item count %d or completion", i, len(items))
				}
				args["cursor"] = out["next"]
			}
		})
	}
}

// A beginning-of-history read must not send Slack's invalid fractional-zero oldest.
func TestHistoryBeginningOmitsOldest(t *testing.T) {
	for _, op := range []string{"slack.message.list", "slack.dm.message.list"} {
		t.Run(op, func(t *testing.T) {
			w := newWorld(t, fakes.SlackUserViewToken)
			input := `{"oldest":"0.000000"}`
			if op == "slack.message.list" {
				input = `{"channel":"` + general + `","oldest":"0.000000"}`
			}
			out, _, err := w.invoke(op, input)
			if err != nil {
				t.Fatal(err)
			}
			items, _ := out["items"].([]any)
			if len(items) == 0 {
				t.Fatal("beginning-of-history messages missing")
			}
		})
	}
}
