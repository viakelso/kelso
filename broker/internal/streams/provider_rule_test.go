package streams_test

import (
	"sync/atomic"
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

// Sources of both uses share a stream. When the rule begins, it goes on for those without an agent, and the agent's get nothing more
// of what it brings.
func TestStreamGoesOnWithoutTheAgents(t *testing.T) {
	h := newHarness(t)
	h.rule("telegram")
	con := h.telegramConnection(fakes.TelegramBotToken)
	chat := map[string]any{"chat_id": int64(fakes.TelegramSupergroup)}
	var agents, others string
	h.together(func() {
		agents = h.source(con, tgKind, chat)
		h.withoutAgent = true
		others = h.source(con, tgKind, chat)
	})
	s := h.env.Telegram.Script
	h.waitFor("the fixtures' update", 10*time.Second, func() bool { return len(h.batchesOf(agents)) > 0 && len(h.batchesOf(others)) > 0 })
	h.waitFor("the next held request", 10*time.Second, h.env.Telegram.Holding)
	h.waitFor("both covered", 10*time.Second, func() bool { return h.lastCovering(agents) && h.lastCovering(others) })
	h.env.Clock.Advance(10 * time.Minute)
	tgSay(s, fakes.TelegramSupergroup, "after the date")
	h.waitFor("the others' update", 10*time.Second, func() bool { return h.pagesHave(others, "after the date") })
	h.waitFor("the reason", 10*time.Second, func() bool { return h.ruledOut(agents) })
	h.waitFor("the next held request", 10*time.Second, h.env.Telegram.Holding) // its own request is for those that may
	tgSay(s, fakes.TelegramSupergroup, "later still")
	h.waitFor("the next update", 10*time.Second, func() bool { return h.pagesHave(others, "later still") })
	if h.pagesHave(agents, "after the date") || h.pagesHave(agents, "later still") {
		t.Error("an agent's source got an event after the date")
	}
	if st, reason := h.status(others); st != watch.StateOK {
		t.Errorf("the other source: %s %s", st, reason)
	}
	if h.lastCovering(agents) || !h.lastCovering(others) {
		t.Errorf("covered: the agent's %v, the other %v", h.lastCovering(agents), h.lastCovering(others))
	}
}

// A new socket after the date is opened for those without an agent.
func TestSocketOpensWithoutTheAgents(t *testing.T) {
	h := newHarness(t)
	h.rule("slack")
	h.env.Clock.Advance(10 * time.Minute)
	con := h.slackConnection(false)
	var agents, others string
	h.together(func() {
		agents = h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
		h.withoutAgent = true
		others = h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	})
	h.waitFor("the socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.sendSlack(fakes.SlackGeneral, "for programs", fakes.SlackUserID)
	h.advanceUntil(h.env.Slack.Script, 5*time.Second, "the event", func() bool { return h.pagesHave(others, "for programs") })
	if h.pagesHave(agents, "for programs") || !h.ruledOut(agents) {
		t.Error("the agent's source got the event, or doesn't say why not")
	}
}

// A source that only the stream serves keeps its queue while its use changes, and each message goes by what was stated last: what comes after the statement was
// taken back isn't delivered, and what comes after it was made again is.
func TestAQueueGoesByTheLatestStatement(t *testing.T) {
	h := newHarness(t)
	h.rule("slack")
	h.env.Clock.Advance(10 * time.Minute)
	const ts, edits = "1768469400.000100", "slack.message.changed"
	con := h.slackConnection(false)
	h.withoutAgent = true
	var changes, stays string
	h.together(func() {
		changes = h.source(con, edits, slackArgs(fakes.SlackGeneral))
		stays = h.sourceAs(con, edits, slackArgs(fakes.SlackGeneral), usrB) // keeps the socket open
	})
	h.streamGap(changes)
	h.streamGap(stays)
	h.changeSlack(fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"text": "a new message"}})
	// An edit carries the text before it too, so the one that is looked for at the end is followed by another that isn't delivered.
	for _, m := range []struct {
		text   string
		stated bool
	}{{"first", true}, {"taken back", false}, {"in between", false}, {"made again", true}} {
		if m.text != "first" {
			h.restate(changes, m.stated)
		}
		h.changeSlack(fakes.Change{Kind: fakes.ChangeUpdate, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"text": m.text}})
		h.waitFor(m.text+": the other source", 10*time.Second, func() bool { return h.pagesHave(stays, m.text) })
		if m.stated {
			h.waitFor(m.text, 10*time.Second, func() bool { return h.pagesHave(changes, m.text) })
		}
	}
	if h.pagesHave(changes, "taken back") {
		t.Error("a message went out under a statement that was taken back")
	}
	if n := h.env.Slack.Sockets(); n != 1 {
		t.Errorf("%d sockets", n)
	}
}

// Two readings of the stored sources that overlap, as the regular one and that of a change do, don't bring back the older list, and with it
// a statement that was taken back.
func TestAnOlderListIsNotPublishedLast(t *testing.T) {
	h := newHarness(t)
	h.withoutAgent = true
	src := h.source(h.slackConnection(false), "slack.message.changed", slackArgs(fakes.SlackGeneral))
	read, changed := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	h.host.SetListed(func() {
		if first.CompareAndSwap(false, true) {
			close(read)
			select {
			case <-changed:
			case <-time.After(300 * time.Millisecond): // the change waits for this reading, as it should
			}
		}
	})
	done := make(chan struct{})
	go func() { defer close(done); h.host.Changed(nil) }()
	<-read
	h.restate(src, false)
	close(changed)
	<-done
	if rec, ok := h.host.Present(src); !ok || rec.WithoutAgent {
		t.Errorf("the host goes by %+v", rec)
	}
}
