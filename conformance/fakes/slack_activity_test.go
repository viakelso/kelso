package fakes

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestThreadPageRepeatsParentOutsideLimit(t *testing.T) {
	msgs := []SlackMessage{{TS: "1.000000"}, {TS: "2.000000", ThreadTS: "1.000000"}, {TS: "3.000000", ThreadTS: "1.000000"}}
	for _, oldest := range []string{"", "1.000000"} {
		p := map[string][]string{"limit": {"1"}, "oldest": {oldest}}
		want := []string{"3.000000", "2.000000"}
		if oldest != "" {
			want[0], want[1] = want[1], want[0]
		}
		for i, ts := range want {
			page, next, ok := threadPage(msgs, "1.000000", p)
			if !ok || len(page) != 2 || page[0].TS != "1.000000" || page[1].TS != ts || (next == "") != (i == 1) {
				t.Fatalf("oldest %q page %d: %+v %q %v", oldest, i, page, next, ok)
			}
			p["cursor"] = []string{next}
		}
	}
	page, _, _ := threadPage(msgs, "1.000000", map[string][]string{"limit": {"1"}, "oldest": {"1.000000"}, "latest": {"4.000000"}})
	if len(page) != 2 || page[1].TS != "3.000000" {
		t.Fatalf("bounded: %+v", page)
	}
}

func TestActivityKeepsDeletedParentAndStaleHint(t *testing.T) {
	env := Start(t)
	a := env.Slack.Activity("C0ACTIVITY")
	parent := a.Write("", time.Unix(1, 0), 10)
	reply := a.Write(parent, time.Unix(3, 0), 10)
	a.ReplyHints(parent, "2.000000", "")
	env.Slack.mu.Lock()
	m := env.Slack.message("C0ACTIVITY", parent)
	if m.LatestReply != "2.000000" || len(m.Replies) != 0 || m.ReplyCount != 1 {
		t.Errorf("%+v", m)
	}
	env.Slack.mu.Unlock()
	a.RemoveParent(parent)
	env.Slack.mu.Lock()
	defer env.Slack.mu.Unlock()
	page, _, ok := threadPage(env.Slack.messages["C0ACTIVITY"], parent, map[string][]string{"limit": {"1"}})
	if !ok || len(page) != 2 || !page[0].Hidden || page[0].Subtype != "tombstone" || page[0].Text != "" || page[0].ReplyCount != 1 || page[0].LatestReply != "2.000000" || page[1].TS != reply {
		t.Fatalf("%+v %v", page, ok)
	}
}

func TestActivityTerminalPagesAndZeroBounds(t *testing.T) {
	env := Start(t)
	activity := env.Slack.Activity("C0ACTIVITY")
	parent := activity.Write("", time.Unix(2, 0), 10)
	activity.Write(parent, time.Unix(3, 0), 10)
	for _, method := range []string{"history", "replies"} {
		for _, zero := range []bool{false, true} {
			bound := parent
			if zero {
				bound = "0"
			}
			q := url.Values{"channel": {"C0ACTIVITY"}, "oldest": {bound}, "latest": {bound}, "ts": {parent}, "limit": {"100"}}
			req, err := http.NewRequestWithContext(t.Context(), "GET", "https://slack.com/api/conversations."+method+"?"+q.Encode(), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+SlackUserToken)
			resp, err := env.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var body struct {
				OK       bool            `json:"ok"`
				Messages []SlackMessage  `json:"messages"`
				More     bool            `json:"has_more"`
				Metadata json.RawMessage `json:"response_metadata"`
			}
			err = json.NewDecoder(resp.Body).Decode(&body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if method == "replies" {
				want++
			}
			if zero {
				want++
			}
			if !body.OK || len(body.Messages) != want || body.More || body.Metadata != nil {
				t.Errorf("%s zero %v: ok %v items %d more %v metadata %s", method, zero, body.OK, len(body.Messages), body.More, body.Metadata)
			}
		}
	}
}
