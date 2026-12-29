package streams_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

// slack.message.mentioned (slack 1.13.0, chat actors) matches the socket's envelopes by the authorization and the
// channel and team, with no channel_type filter (an app_mention event has none): a message for the bot's channel
// reaches the bot's mention source over the stream (the connector keeps only mentions), and not a source of
// another channel.
func TestSlackMentionKindStreamed(t *testing.T) {
	h := newHarness(t)
	bot := h.slackConnection(false)
	const mentionKind = "slack.message.mentioned"
	src := h.source(bot, mentionKind, slackArgs(fakes.SlackGeneral))
	other := h.source(bot, mentionKind, slackArgs(fakes.SlackFinance))
	h.waitFor("the bot's socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.streamGap(src)
	h.streamGap(other)
	h.sendSlack(fakes.SlackGeneral, "<@"+fakes.SlackBotUserID+"> deploy", fakes.SlackOutsiderID)
	h.waitFor("the mention", latency, func() bool { return h.streamedHave(src, "deploy") })
	time.Sleep(100 * time.Millisecond)
	if h.streamedHave(other, "deploy") {
		t.Error("a message of another channel streamed to a mention source")
	}
}
