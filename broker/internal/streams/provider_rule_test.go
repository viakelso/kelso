package streams_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// rule gives the connector a rule that begins in ten minutes, before anything reads its manifest.
func (h *harness) rule(connector string) {
	h.t.Helper()
	m, ok := h.state.Manifests().Get(connector, 1)
	if !ok {
		h.t.Fatal("no manifest")
	}
	m.Manifest.ProviderRules = []manifest.ProviderRule{{Use: grant.UseAgent, Way: manifest.WayTool, Provider: "Demo",
		From: h.env.Clock.Now().Add(10 * time.Minute).Format(time.RFC3339), URL: "https://demo.example/terms"}}
}

func (h *harness) ruledOut(src string) bool {
	st, reason := h.status(src)
	return st == watch.StateFailing && reason == grant.RefusalProviderRule
}

// The long poll that is held when the rule begins is the last one, and what it brings is dropped.
func TestLongPollEndsWhenARuleBegins(t *testing.T) {
	h := newHarness(t)
	h.rule("telegram")
	con := h.telegramConnection(fakes.TelegramBotToken)
	src := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	s := h.env.Telegram.Script
	h.waitFor("the fixtures' update", 10*time.Second, func() bool { return len(h.batchesOf(src)) > 0 })
	h.waitFor("the next held request", 10*time.Second, h.env.Telegram.Holding)
	h.env.Clock.Advance(10 * time.Minute)
	tgSay(s, fakes.TelegramSupergroup, "after the date")
	h.waitFor("the reason", 10*time.Second, func() bool { return h.ruledOut(src) })
	h.waitFor("the end of the stream", 10*time.Second, h.host.Ended)
	n := len(h.getUpdates())
	h.advance(s, 5*time.Minute, 5*time.Second)
	if m := len(h.getUpdates()); m != n {
		t.Errorf("%d requests after the date", m-n)
	}
	if h.pagesHave(src, "after the date") || !h.ruledOut(src) {
		t.Error("an event after the date, or its reason is gone")
	}
}

// An open socket is closed when the rule begins and not opened again, and no poll takes its place.
func TestSocketEndsWhenARuleBegins(t *testing.T) {
	h := newHarness(t)
	h.rule("slack")
	con := h.slackConnection(false)
	polled := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	only := h.source(con, "slack.message.changed", slackArgs(fakes.SlackGeneral))
	h.waitFor("the socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.streamGap(polled)
	s := h.env.Slack.Script
	h.env.Clock.Advance(10 * time.Minute)
	h.sendSlack(fakes.SlackGeneral, "after the date", fakes.SlackUserID)
	h.advanceUntil(s, 5*time.Second, "the reasons", func() bool { return h.ruledOut(polled) && h.ruledOut(only) })
	h.waitFor("the end of the socket", 10*time.Second, func() bool { return h.env.Slack.Sockets() == 0 })
	n := len(h.env.Requests(fakes.HostSlack))
	h.advance(s, 5*time.Minute, 5*time.Second)
	if m := len(h.env.Requests(fakes.HostSlack)); m != n || h.env.Slack.Sockets() != 0 {
		t.Errorf("%d requests, %d sockets after the date", m-n, h.env.Slack.Sockets())
	}
	if h.pagesHave(polled, "after the date") || h.pagesHave(only, "after the date") {
		t.Error("an event after the date")
	}
}
