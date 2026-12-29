package slack

import (
	"encoding/json"

	"viakelso.com/kelso/connectors/kit"
)

// slack.message.mentioned (23 Poll specs): the messages of one channel that mention
// the connection's own account, a person's or a bot's (<@U…> in the text, the user id of the auth.test probe).
//
//	slack.message.mentioned  message.created for a message mentioning the account (chat; about 1 s streamed, 30 s
//	                       polled)
//
// It is slack.message.created filtered: the same arguments ({"channel", "team"}), poll (the channel's history) and
// item, so a message reported by both kinds has one event id. The stream brings it two ways: a bot mentioned in a
// channel it is in gets an app_mention event (bot event subscription app_mention), and an app subscribed to the
// channel's messages (message.channels, message.groups, for the bot or on behalf of a user) gets the message
// itself; either is kept only when its text mentions the account. The poll keeps its cadence while the stream is up
// (the app may subscribe to neither, which the broker can't see), so a mention arrives within the chat cap anyway.
//
// A mention is the account's own user id in Slack's markup (<@U…> or <@U…|name>). Channel-wide mentions (<!here>,
// <!channel>, <!everyone>) and user groups are not the account's and are not reported: watch slack.message.created
// for those. The account's own messages that mention itself are reported like any other (actor.self says so).

// KindMentionCreated is the mention watch kind's name.
const KindMentionCreated = "slack.message.mentioned"

// eventAppMention is the Events API event a bot gets when it is mentioned.
const eventAppMention = "app_mention"

// MentionCreated is the slack.message.mentioned watch kind.
var MentionCreated kit.WatchKind = mentionWatch{}

type mentionWatch struct{}

func (mentionWatch) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: KindMentionCreated, Op: "slack.message.list@1", Item: ItemMessage,
		Args: json.RawMessage(watchArgsSchema), Events: []string{"message.created"}}
}

// OpInput is slack.message.list's input for the watch, as slack.message.created's.
func (mentionWatch) OpInput(args map[string]any) map[string]any { return messageWatch{}.OpInput(args) }

// Canonicalize is slack.message.created's, and the connection's user must be known: it is whom a mention names.
func (mentionWatch) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	out, err := messageWatch{}.Canonicalize(ctx, args)
	if err != nil {
		return nil, err
	}
	if _, ok := streamUser(ctx, out["team"].(string)); !ok {
		return nil, errWorkspaceUnknown
	}
	return out, nil
}

// Normalize is slack.message.created's, keeping the messages that mention the connection's user. Without the
// user (no account reported) a page can't be filtered: ErrPage, never every message.
func (mentionWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	team, _ := page.Args["team"].(string)
	user, ok := streamUser(ctx, team)
	if !ok {
		return nil, ErrPage
	}
	return normalizeChannel(ctx, page, func(m slackMessage) bool { return mentions(m.Text, user) })
}
