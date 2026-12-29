package fakes_test

import (
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

// The Gmail fake's search follows Gmail's search operators: a client's real query, such as in:inbox newer_than:3d,
// finds the mail it would find in Gmail, and an operator the fake doesn't know matches everything instead of being
// searched for as text.
func TestGmailSearchOperators(t *testing.T) {
	c := newCaller(t)
	api := "https://" + fakes.HostGmail + "/gmail/v1/users/me"
	at := fakes.ScriptEpoch // the fixtures' date, Thu 15 Jan 2026 09:30 UTC
	sc := c.env.Gmail.Script
	sc.At(
		// 03:00 UTC on 16 Jan is still 15 Jan in Pacific time, where Gmail reads after: and before: dates.
		fakes.Change{At: at.Add(17*time.Hour + 30*time.Minute), Kind: fakes.ChangeMessage, Target: "INBOX", ID: "m30ann",
			Data: map[string]any{"from": "Ann Example <ann@example.com>", "subject": "Quarterly plan review", "body": "The draft is attached."}},
		fakes.Change{At: at.Add(18 * time.Hour), Kind: fakes.ChangeMessage, ID: "m31trash",
			Data: map[string]any{"subject": "Quarterly plan, old", "labels": []string{"TRASH"}}},
		fakes.Change{At: at.Add(19 * time.Hour), Kind: fakes.ChangeMessage, ID: "m32spam",
			Data: map[string]any{"subject": "Quarterly winner", "labels": []string{"SPAM"}}},
		fakes.Change{At: at.Add(5 * 24 * time.Hour), Kind: fakes.ChangeMessage, ID: "m33recent",
			Data: map[string]any{"subject": "Lunch plans", "thread_id": "t" + fakes.GmailPlain,
				"labels": []string{"INBOX", "STARRED", fakes.GmailUserLabel}}},
	)
	sc.Advance(5*24*time.Hour + 2*time.Hour) // now: 20 Jan 11:30 UTC
	unix := func(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }
	inbox := []string{"m33recent", "m30ann"}
	for i := len(fakes.GmailFixtures) - 1; i >= 0; i-- {
		if slices.Contains(fakes.GmailFixtures[i].Labels, "INBOX") {
			inbox = append(inbox, fakes.GmailFixtures[i].ID)
		}
	}

	for _, tc := range []struct {
		q    string
		more url.Values
		want []string
	}{
		{q: "in:inbox newer_than:3d", want: []string{"m33recent"}},
		{q: "IN:INBOX newer_than:3h", want: []string{"m33recent"}},
		{q: "in:inbox newer_than:1h", want: nil},
		{q: "is:unread newer_than:6d", want: []string{"m30ann", fakes.GmailCodeInSubject, fakes.GmailSignInCode}},
		{q: "is:unread older_than:1d", want: []string{"m30ann", fakes.GmailCodeInSubject, fakes.GmailSignInCode}},
		{q: "is:unread newer_than:1m", want: []string{"m30ann", fakes.GmailCodeInSubject, fakes.GmailSignInCode}},
		{q: "is:unread older_than:1y", want: nil},
		{q: "is:read in:inbox newer_than:3d", want: []string{"m33recent"}},
		{q: "is:starred", want: []string{"m33recent"}},
		{q: "label:starred", want: []string{"m33recent"}},
		{q: "label:Receipts", want: []string{"m33recent"}},
		{q: "label:" + fakes.GmailUserLabel, want: []string{"m33recent"}},
		{q: "label:no-such-label", want: nil},
		{q: "category:promotions newer_than:3d", want: []string{"m33recent"}}, // category: isn't known: ignored
		{q: "after:2026/01/16", want: []string{"m33recent"}},
		{q: "after:01/16/2026", want: []string{"m33recent"}},
		{q: "newer:2026-01-16", want: []string{"m33recent"}},
		{q: "after:2026/01/15 before:2026/01/16 from:ann", want: []string{"m30ann"}},
		{q: "before:2026/01/15", want: nil},
		{q: "after:" + unix(at.Add(time.Hour)) + " before:" + unix(at.Add(24*time.Hour)), want: []string{"m30ann"}},
		{q: "from:ann", want: []string{"m30ann"}},
		{q: "from:ann@example.com", want: []string{"m30ann"}},
		{q: `from:"Ann Example"`, want: []string{"m30ann"}},
		{q: "from:an", want: nil}, // whole words, as Gmail matches
		{q: "to:me newer_than:3d", want: []string{"m33recent"}},
		{q: "from:me", want: nil},
		{q: "-from:bob in:inbox newer_than:3d", want: nil},
		{q: "subject:quarterly", want: []string{"m30ann", fakes.GmailInjection}},
		{q: "subject:(plan review)", want: []string{"m30ann"}},
		{q: "subject:quarterly in:trash", want: []string{"m31trash"}},
		{q: "quarterly in:anywhere", want: []string{"m32spam", "m31trash", "m30ann", fakes.GmailInjection}},
		{q: "quarterly", more: url.Values{"includeSpamTrash": {"true"}}, want: []string{"m32spam", "m31trash", "m30ann", fakes.GmailInjection}},
		{q: "", more: url.Values{"labelIds": {"SPAM"}}, want: []string{"m32spam"}},
		{q: `"plan review"`, want: []string{"m30ann"}},
		{q: `"review plan"`, want: nil},
		{q: "plan", want: []string{"m30ann"}}, // not "plans"; the trashed plan is left out
		{q: "lunch", want: []string{"m33recent", fakes.GmailPlain}},
		{q: "lunch -friday", want: []string{"m33recent"}},
		{q: "from:ann OR from:bob", want: []string{"m33recent", "m30ann", fakes.GmailPlain, fakes.GmailForwardedCode}},
		{q: "from:(ann OR bob) newer_than:3d", want: []string{"m33recent"}},
		{q: "{from:ann subject:lunch}", want: []string{"m33recent", "m30ann", fakes.GmailPlain}},
		{q: "-(from:bob OR from:ann) newer_than:6d in:inbox is:unread", want: []string{fakes.GmailCodeInSubject, fakes.GmailSignInCode}},
		{q: "lunch AND plans", want: []string{"m33recent"}},
		{q: "-in:spam quarterly", want: []string{"m30ann", fakes.GmailInjection}},
		{q: "-in:anywhere quarterly", want: []string{"m30ann", fakes.GmailInjection}},
		{q: "subject:quarterly OR in:trash", want: []string{"m30ann", fakes.GmailInjection}},
		{q: "subject:lunch (from:ann OR has:attachment)", want: []string{"m33recent", fakes.GmailPlain}},
		{q: "subject:lunch {from:ann has:attachment}", want: []string{"m33recent", fakes.GmailPlain}},
		{q: "re:notes", want: []string{fakes.GmailForgedMarker}}, // not an operator: searched as text
		{q: "draft AROUND 1 attached", want: []string{"m30ann"}},
		{q: "attached AROUND 1 draft", want: []string{"m30ann"}},
		{q: "draft AROUND 0 attached", want: nil},
		{q: "draft AROUND attached", want: nil}, // without a distance AROUND is a word
		{q: "in:inbox newer_than:99999999999999999999d", want: inbox},
		{q: "in:inbox newer_than:9999999999h", want: inbox},
		{q: "in:inbox older_than:9999999999h", want: nil},
		{q: "has:attachment in:inbox newer_than:3d", want: []string{"m33recent"}},
		{q: "-has:attachment in:inbox newer_than:3d", want: []string{"m33recent"}},
		{q: "newer_than:soon subject:lunch", want: []string{"m33recent", fakes.GmailPlain}},
		{q: "subject:lunch -", want: []string{"m33recent", fakes.GmailPlain}},
		{q: "subject:(lunch", want: []string{"m33recent", fakes.GmailPlain}},
		{q: "subject:lunch ) }", want: []string{"m33recent", fakes.GmailPlain}},
	} {
		v := url.Values{"q": {tc.q}}
		for k, vs := range tc.more {
			v[k] = vs
		}
		st, _, b := c.do("GET", api+"/messages?"+v.Encode(), fakes.GmailToken, nil)
		if st != 200 {
			t.Fatalf("q=%q: %d %s", tc.q, st, b)
		}
		var got []string
		if l, ok := decode(t, b)["messages"].([]any); ok {
			for _, m := range l {
				got = append(got, m.(map[string]any)["id"].(string))
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("q=%q %v: got %v, want %v", tc.q, tc.more, got, tc.want)
		}
	}

	// Every message without a query, newest first, leaves out spam and trash as Gmail does.
	_, _, b := c.do("GET", api+"/messages", fakes.GmailToken, nil)
	if n := len(decode(t, b)["messages"].([]any)); n != len(fakes.GmailFixtures)+2 {
		t.Errorf("list without q: %d messages, want %d", n, len(fakes.GmailFixtures)+2)
	}
}

// A scripted message is received at its change's time: messages.get's internalDate and Date say so, and a scripted
// thread_id is the thread every read names, as in Gmail.
func TestGmailScriptedMessageTimeAndThread(t *testing.T) {
	c := newCaller(t)
	api := "https://" + fakes.HostGmail + "/gmail/v1/users/me"
	at := fakes.ScriptEpoch.Add(48 * time.Hour)
	c.env.Gmail.Script.At(fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: "INBOX", ID: "m40reply",
		Data: map[string]any{"subject": "Re: Lunch on Friday?", "thread_id": "t" + fakes.GmailPlain}})
	c.env.Gmail.Script.Advance(49 * time.Hour)

	_, _, b := c.do("GET", api+"/messages/m40reply?format=metadata", fakes.GmailToken, nil)
	m := decode(t, b)
	if m["internalDate"] != strconv.FormatInt(at.UnixMilli(), 10) || m["threadId"] != "t"+fakes.GmailPlain {
		t.Fatalf("get: %s", b)
	}
	var date string
	for _, h := range m["payload"].(map[string]any)["headers"].([]any) {
		if h := h.(map[string]any); h["name"] == "Date" {
			date = h["value"].(string)
		}
	}
	if d, err := time.Parse(time.RFC1123Z, date); err != nil || !d.Equal(at) {
		t.Errorf("Date = %q, want %s", date, at)
	}
	_, _, b = c.do("GET", api+"/messages/"+fakes.GmailPlain+"?format=minimal", fakes.GmailToken, nil)
	if decode(t, b)["internalDate"] != strconv.FormatInt(fakes.ScriptEpoch.UnixMilli(), 10) {
		t.Errorf("fixture internalDate: %s", b)
	}
	_, _, b = c.do("GET", api+"/threads/t"+fakes.GmailPlain+"?format=minimal", fakes.GmailToken, nil)
	if msgs, _ := decode(t, b)["messages"].([]any); len(msgs) != 2 {
		t.Errorf("thread: %s", b)
	}
	_, _, b = c.do("GET", api+"/messages?q=subject:lunch", fakes.GmailToken, nil)
	for _, l := range decode(t, b)["messages"].([]any) {
		if l := l.(map[string]any); l["threadId"] != "t"+fakes.GmailPlain {
			t.Errorf("list ref %v: want thread t%s", l, fakes.GmailPlain)
		}
	}
	// A label change of the reply: the history record names the reply's thread too.
	c.env.Gmail.Script.At(fakes.Change{At: at.Add(time.Hour), Kind: fakes.ChangeUpdate, ID: "m40reply", Data: map[string]any{"add": []string{"STARRED"}}})
	c.env.Gmail.Script.Advance(time.Minute)
	_, _, b = c.do("GET", api+"/history?startHistoryId="+strconv.FormatUint(fakes.GmailHistoryStart, 10), fakes.GmailToken, nil)
	hist := decode(t, b)["history"].([]any)
	if len(hist) != 2 {
		t.Fatalf("history: %s", b)
	}
	for _, h := range hist {
		for _, ref := range h.(map[string]any)["messages"].([]any) {
			if ref.(map[string]any)["threadId"] != "t"+fakes.GmailPlain {
				t.Errorf("history record %v: want thread t%s", h, fakes.GmailPlain)
			}
		}
	}
}

// Words are read as runes: a query in Cyrillic or with an accented letter finds the mail that has it.
func TestGmailSearchUnicode(t *testing.T) {
	c := newCaller(t)
	api := "https://" + fakes.HostGmail + "/gmail/v1/users/me"
	c.env.Gmail.Script.At(fakes.Change{At: fakes.ScriptEpoch.Add(time.Hour), Kind: fakes.ChangeMessage, Target: "INBOX", ID: "m50intl",
		Data: map[string]any{"subject": "Работа на неделю", "body": "Et voilà, le plan."}})
	c.env.Gmail.Script.Advance(2 * time.Hour)
	for _, q := range []string{"Работа", "работа", "voilà", `"работа на"`, "subject:(неделю)", "voilà OR nothing"} {
		_, _, b := c.do("GET", api+"/messages?"+url.Values{"q": {q}}.Encode(), fakes.GmailToken, nil)
		l, _ := decode(t, b)["messages"].([]any)
		if len(l) != 1 || l[0].(map[string]any)["id"] != "m50intl" {
			t.Errorf("q=%q: %s", q, b)
		}
	}
}
