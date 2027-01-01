package streams_test

import (
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/streams"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/conformance/fakes"
)

// covering lists what the frames about a source said of covering, those that said nothing left out.
func (h *harness) covering(src string) []bool {
	_, sts := h.gw.received()
	var out []bool
	for _, st := range sts {
		if st.GetSourceId() == src && st.Covering != nil {
			out = append(out, st.GetCovering())
		}
	}
	return out
}

// lastCovering is the last of them; false for none.
func (h *harness) lastCovering(src string) bool {
	c := h.covering(src)
	return len(c) > 0 && c[len(c)-1]
}

// What only a stream brings is covered while the stream stands and no longer, and a source that joins it later from then on.
// A polled kind on the same stream keeps covering without it.
func TestCoveringOfAStreamOnlyKind(t *testing.T) {
	h := newHarness(t)
	h.env.Slack.SetSocketURL("wss://" + fakes.HostSlackSocket + "/link/down/?ticket={ticket}")
	con := h.slackConnection(false)
	var only, polled string
	h.together(func() {
		only = h.source(con, "slack.message.changed", slackArgs(fakes.SlackGeneral))
		polled = h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	})
	h.advanceUntil(h.env.Slack.Script, time.Second, "the poll covers without the stream", func() bool { return h.lastCovering(polled) })
	if h.lastCovering(only) {
		t.Fatal("covered before the stream stands")
	}
	h.env.Slack.SetSocketURL("")
	h.advanceUntil(h.env.Slack.Script, time.Second, "covered by the stream", func() bool { return h.lastCovering(only) })
	late := h.sourceAs(con, "slack.message.changed", slackArgs(fakes.SlackGeneral), usrB)
	h.waitFor("the source that joins", 5*time.Second, func() bool { return h.lastCovering(late) })

	h.env.Slack.SetSocketURL("wss://" + fakes.HostSlackSocket + "/link/down/?ticket={ticket}")
	h.env.Slack.DropSlackSockets()
	h.advanceUntil(h.env.Slack.Script, time.Second, "no longer covered", func() bool { return !h.lastCovering(only) && !h.lastCovering(late) })
	if c := h.covering(polled); slices.Contains(c, false) {
		t.Errorf("the polled kind said %v", c)
	}
	h.env.Slack.SetSocketURL("")
	h.advanceUntil(h.env.Slack.Script, time.Second, "covered again", func() bool { return h.lastCovering(only) && h.lastCovering(late) })
}

// A stream that names another connection's account for a source's messages doesn't bring it everything.
func TestCoveringNotOnAStreamNamedForAnother(t *testing.T) {
	h := newHarness(t)
	const ts = "1768469400.000100"
	bot := h.source(h.slackConnection(false), "slack.message.changed", slackArgs(fakes.SlackGeneral))
	h.streamGap(bot)
	one := h.source(h.userConnection(fakes.SlackUserViewToken, fakes.SlackAppToken), "slack.message.changed", slackArgs(fakes.SlackGeneral))
	h.streamGap(one)
	h.waitFor("both covered", 5*time.Second, func() bool { return h.lastCovering(bot) && h.lastCovering(one) })
	h.changeSlack(fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"text": "new"}})
	h.changeSlack(fakes.Change{Kind: fakes.ChangeUpdate, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"text": "named for the bot"}})
	h.waitFor("the other no longer covered", 5*time.Second, func() bool { return !h.lastCovering(one) })
	if !h.lastCovering(bot) {
		t.Error("the bot's source isn't covered")
	}
}

// A long poll covers once the service has answered it, and not while another program takes the bot's updates.
func TestCoveringOfALongPoll(t *testing.T) {
	h := newHarness(t)
	tg := h.env.Telegram
	con := h.telegramConnection(fakes.TelegramBotToken)
	tg.SetWebhook("https://example.org/hook")
	src := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the first request refused", 5*time.Second, func() bool {
		_, reason := h.status(src)
		return reason == streams.ReasonBotTokenInUse
	})
	if slices.Contains(h.covering(src), true) {
		t.Error("covered before the service has answered")
	}
	tg.SetWebhook("")
	h.advanceUntil(tg.Script, 5*time.Second, "covered", func() bool { return h.lastCovering(src) })
	other := h.source(h.telegramConnection(fakes.TelegramBotToken), tgKind, map[string]any{"chat_id": int64(fakes.TelegramGroup)})
	h.waitFor("the second connection refused", 5*time.Second, func() bool {
		_, reason := h.status(other)
		return reason == streams.ReasonAccountInUse
	})
	if slices.Contains(h.covering(other), true) {
		t.Error("a source whose bot another connection reads is covered")
	}

	tg.SetWebhook("https://example.org/hook")
	tgSay(tg.Script, fakes.TelegramSupergroup, "wake")
	h.advanceUntil(tg.Script, 5*time.Second, "another program takes the updates", func() bool {
		st, reason := h.status(src)
		return st == watch.StateFailing && reason == streams.ReasonBotTokenInUse && !h.lastCovering(src)
	})
	tg.SetWebhook("")
	h.advanceUntil(tg.Script, 5*time.Second, "covered again", func() bool { return h.lastCovering(src) })
}
