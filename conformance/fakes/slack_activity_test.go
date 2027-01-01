package fakes

import (
	"testing"
	"time"
)

func TestThreadPageCountsParent(t *testing.T) {
	msgs := []SlackMessage{{TS: "1.000000"}, {TS: "2.000000", ThreadTS: "1.000000"}, {TS: "3.000000", ThreadTS: "1.000000"}}
	p := map[string][]string{"limit": {"1"}}
	page, next, ok := threadPage(msgs, "1.000000", p)
	if !ok || len(page) != 1 || page[0].TS != "1.000000" || next != "1" {
		t.Fatalf("%+v %q %v", page, next, ok)
	}
	p["cursor"] = []string{next}
	page, _, _ = threadPage(msgs, "1.000000", p)
	if len(page) != 1 || page[0].TS != "2.000000" {
		t.Fatalf("%+v", page)
	}
}

func TestActivityCanKeepOrphanAndStaleHint(t *testing.T) {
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
	if !ok || len(page) != 1 || page[0].TS != reply {
		t.Fatalf("%+v %v", page, ok)
	}
}
