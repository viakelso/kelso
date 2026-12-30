package slack

import (
	"bytes"
	"encoding/json"
	"slices"

	"viakelso.com/kelso/connectors/kit"
)

// slack.message.mention_created (23 Poll specs): every message of any conversation
// that mentions the connection's person, with no channel to name.
//
//	slack.message.mention_created  message.created for a message mentioning the account (chat; about 1 s streamed,
//	                               a poll or two (20-45 s) polled once Slack's search has it)
//
// The poll is the account's search for its mentions (search.messages, query "<@U…>", newest first: a route of
// slack.search.messages, so a bot's connection can't watch it, actor_mismatch, as search:read is a user-token scope).
// A poll page is a search answer ({"ok": true, "messages": {"matches": [...]}}): every match names its channel
// (channel.id), which keys the event as slack.message.created keys a message of that channel, so a message both
// kinds report has one event id. A match whose text doesn't mention the account (Slack's search also matches on
// other forms) is skipped.
//
// The canonical arguments are the connection's workspace and user ({"team": "T…", "user": "U…"}), both from the
// connection's pinned account: the search names the user, and the broker's stream match compares the envelope's
// installation with both. A streamed page is one socket-mode envelope whose authorizations name the connection's
// account (else ErrForeignWorkspace); a message event of any conversation, or an app_mention event, is kept when its
// text mentions the account.

// KindAccountMentionCreated is the account-wide mention kind's name.
const KindAccountMentionCreated = "slack.message.mention_created"

// AccountMentionCreated is the slack.message.mention_created watch kind.
var AccountMentionCreated kit.WatchKind = accountMentionWatch{}

type accountMentionWatch struct{}

const accountMentionArgsSchema = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{"team":{"type":"string","pattern":"^[TE][A-Z0-9]{6,23}$",` +
	`"description":"The connection's workspace; filled in from the connection, and refused if it names another."},` +
	`"user":{"type":"string","pattern":"^[UW][A-Z0-9]{6,23}$",` +
	`"description":"The connection's user, whose mentions are watched; filled in from the connection, and refused if it names another."}},` +
	`"additionalProperties":false}`

func (accountMentionWatch) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: KindAccountMentionCreated, Op: "slack.search.messages@1", Item: ItemMessage,
		Args: json.RawMessage(accountMentionArgsSchema), Events: []string{"message.created"}}
}

// OpInput is slack.search.messages' input for the watch (kit.WatchOpInput): the account's mentions.
func (accountMentionWatch) OpInput(args map[string]any) map[string]any {
	return map[string]any{"mentions": args["user"]}
}

// Canonicalize accepts {} (or the connection's own team and user) and returns {"team": "T…", "user": "U…"}.
func (accountMentionWatch) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	team, err := workspaceArg(ctx, args, "user")
	if err != nil {
		return nil, err
	}
	user, ok := streamUser(ctx, team)
	if !ok {
		return nil, errWorkspaceUnknown
	}
	if u, present := args["user"]; present && u != user {
		return nil, invalidArg("user is the connection's user and can't name another")
	}
	return map[string]any{"team": team, "user": user}, nil
}

// Normalize turns a search answer or an envelope into message.created events, oldest first. It never calls the
// service.
func (accountMentionWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	if page.Status != 0 && (page.Status < 200 || page.Status > 299) {
		return nil, ErrPage
	}
	team, _ := page.Args["team"].(string)
	user, _ := page.Args["user"].(string)
	if !teamID.MatchString(team) || !userID.MatchString(user) {
		return nil, ErrPage
	}
	if u, ok := streamUser(ctx, team); !ok || u != user {
		return nil, ErrPage // the source's user must be the connection's
	}
	keep := func(m slackMessage) bool { return mentions(m.Text, user) }
	if page.Streamed || looksStreamed(page.Body) {
		return normalizeAnyEnvelope(page.Body, team, user, keep)
	}
	var raw struct {
		OK       bool `json:"ok"`
		Messages struct {
			Matches []json.RawMessage `json:"matches"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(page.Body), &raw); err != nil || !raw.OK {
		return nil, ErrPage
	}
	events := make([]kit.Event, 0, len(raw.Messages.Matches))
	for _, r := range slices.Backward(raw.Messages.Matches) { // newest first
		var m struct {
			slackMessage
			Channel struct {
				ID string `json:"id"`
			} `json:"channel"`
		}
		if json.Unmarshal(r, &m) != nil || !channelID.MatchString(m.Channel.ID) {
			events = append(events, kit.UnusableItem())
			continue
		}
		if !keep(m.slackMessage) {
			continue
		}
		if ev, ok := messageEvent(m.Channel.ID, m.slackMessage); ok {
			events = append(events, ev)
		}
	}
	return events, nil
}

// anyChannelTypes are the channel_type values of a message event in any conversation: channels, private channels,
// direct and group direct messages.
var anyChannelTypes = []string{"channel", "group", "im", "mpim"}

// normalizeAnyEnvelope is normalizeEnvelope for a kind of every conversation of the account: an envelope whose
// authorizations don't name the account (or without a well-formed app id) is ErrForeignWorkspace; a message event of
// any conversation, or an app_mention event, is kept when keep passes it.
func normalizeAnyEnvelope(body []byte, team, user string, keep func(slackMessage) bool) ([]kit.Event, error) {
	var env struct {
		Type    string `json:"type"`
		Payload struct {
			Authorizations json.RawMessage `json:"authorizations"`
			APIAppID       string          `json:"api_app_id"`
			Event          json.RawMessage `json:"event"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(body), &env); err != nil {
		return nil, ErrPage
	}
	if env.Type != "events_api" {
		return nil, nil
	}
	p := env.Payload
	if !namedFor(p.Authorizations, team, user) || !appID.MatchString(p.APIAppID) {
		return nil, ErrForeignWorkspace
	}
	if len(p.Event) == 0 {
		return nil, nil
	}
	var ev struct {
		slackMessage
		Channel     string `json:"channel"`
		ChannelType string `json:"channel_type"`
	}
	if json.Unmarshal(p.Event, &ev) != nil {
		return []kit.Event{kit.UnusableItem()}, nil
	}
	if !channelID.MatchString(ev.Channel) {
		return nil, nil
	}
	switch {
	case ev.Type == "message" && slices.Contains(anyChannelTypes, ev.ChannelType):
	case ev.Type == eventAppMention:
		ev.Type = "message" // the mention is the message: one event id whichever of the two arrives
	default:
		return nil, nil
	}
	if !keep(ev.slackMessage) {
		return nil, nil
	}
	if e, ok := messageEvent(ev.Channel, ev.slackMessage); ok {
		return []kit.Event{e}, nil
	}
	return nil, nil
}
