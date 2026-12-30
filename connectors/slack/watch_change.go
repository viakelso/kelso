package slack

import (
	"bytes"
	"cmp"
	"encoding/json"
	"reflect"

	"viakelso.com/kelso/connectors/kit"
)

// The kinds of changes to messages that exist already (23 Poll specs): edits, deletions and reactions.
//
//	slack.message.changed          message.edited and message.deleted in one conversation
//	slack.message.reacted          message.reacted (a reaction added or removed) in one conversation
//	slack.message.account_changed  the same as slack.message.changed, in every conversation Slack reports to the person
//	slack.message.account_reacted  the same as slack.message.reacted, there
//
// Only the socket-mode stream carries them (manifest cursor stream): conversations.history has no "changed since"
// filter, lists an edited message at its old ts and leaves a deleted one out, so no poll could tell what changed.
// What the socket doesn't bring is lost: every (re)connect is a gap, a connection without the stream credential is
// failing (stream_unavailable), and one whose messages Slack names another connection of the app for is degraded
// (stream_shared).
//
// The events are Slack's own: message with subtype message_changed or message_deleted, reaction_added and
// reaction_removed. The subject is the message (its conversation and ts, as the other message kinds key it), and the
// version is the event's own ts (event_ts), so a delivery Slack repeats is one event. A page is one envelope whose
// authorizations name the connection's account, else ErrForeignWorkspace.
//
//   - message_changed carries the message as it is now. changes names what differs from previous_message (text,
//     blocks, attachments, files). Slack sends the same event when nothing a reader sees changed (a detected
//     language, a thread's bookkeeping): those are no change. The actor is who edited it, when Slack says.
//     Deleting a message that has replies leaves a placeholder (subtype tombstone): message.deleted.
//   - message_deleted names the message; the event carries its ids, never the deleted text, and no actor (Slack
//     doesn't say who deleted it).
//   - reaction_added and reaction_removed name the message, the emoji and who reacted: the item is the message's ids
//     with reaction. Reactions to files are no change.

// Kind names.
const (
	KindMessageChanged        = "slack.message.changed"
	KindMessageReacted        = "slack.message.reacted"
	KindAccountMessageChanged = "slack.message.account_changed"
	KindAccountMessageReacted = "slack.message.account_reacted"
)

// The change kinds.
var (
	MessageChanged        kit.WatchKind = changeWatch{kind: KindMessageChanged}
	MessageReacted        kit.WatchKind = changeWatch{kind: KindMessageReacted, reactions: true}
	AccountMessageChanged kit.WatchKind = changeWatch{kind: KindAccountMessageChanged, account: true}
	AccountMessageReacted kit.WatchKind = changeWatch{kind: KindAccountMessageReacted, account: true, reactions: true}
)

type changeWatch struct {
	kind      string
	account   bool // every conversation, else the one the arguments name
	reactions bool // reactions, else edits and deletions
}

const changeArgsSchema = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{"channel":{"type":"string","pattern":"^[CGD][A-Z0-9]{6,23}$",` +
	`"description":"Conversation id: C… or G… (channel, public or private) or D… (direct message). Names and user ids are not resolved."},` +
	`"team":{"type":"string","pattern":"^[TE][A-Z0-9]{6,23}$",` +
	`"description":"The connection's workspace; filled in from the connection, and refused if it names another."}},` +
	`"required":["channel"],"additionalProperties":false}`

func (w changeWatch) Spec() kit.WatchSpec {
	s := kit.WatchSpec{Kind: w.kind, Op: "slack.message.list@1", Item: ItemMessage, Args: json.RawMessage(changeArgsSchema),
		Events: []string{"message.deleted", "message.edited"}}
	if w.account {
		s.Op, s.Args = "slack.search.messages@1", json.RawMessage(dmArgsSchema)
	}
	if w.reactions {
		s.Events = []string{"message.reacted"}
	}
	return s
}

// OpInput is the read op's input for the watch (kit.WatchOpInput): the conversation, or a search of everything the
// account sees.
func (w changeWatch) OpInput(args map[string]any) map[string]any {
	if w.account {
		return map[string]any{}
	}
	return map[string]any{"channel": args["channel"]}
}

// Canonicalize accepts {"channel": id} ({} for an account-wide kind) and adds the connection's workspace as team.
func (w changeWatch) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	if w.account {
		return dmWatch{}.Canonicalize(ctx, args)
	}
	team, err := workspaceArg(ctx, args, "channel")
	if err != nil {
		return nil, err
	}
	ch, _ := args["channel"].(string)
	if !channelID.MatchString(ch) {
		return nil, invalidArg("channel is a conversation id (C…, G… or D…); names and user ids are not resolved")
	}
	return map[string]any{"channel": ch, "team": team}, nil
}

// MessageReaction is one reaction added to a message or removed from it.
type MessageReaction struct {
	Emoji  string `json:"emoji"` // empty when Slack's name for it is none kelso passes on (emojiName)
	User   string `json:"user"`
	Action string `json:"action"` // ReactionAdded or ReactionRemoved
}

// Reaction actions.
const (
	ReactionAdded   = "added"
	ReactionRemoved = "removed"
)

// messageRef is the item of a deletion or a reaction: the message by its ids (User is its author), without its text.
type messageRef struct {
	Channel  string           `json:"channel"`
	TS       string           `json:"ts"`
	User     string           `json:"user,omitempty"`
	ThreadTS string           `json:"thread_ts,omitempty"`
	Reaction *MessageReaction `json:"reaction,omitempty"`
}

// changeEvent is a message_changed, message_deleted, reaction_added or reaction_removed event.
type changeEvent struct {
	Type      string          `json:"type"`
	Subtype   string          `json:"subtype"`
	Channel   string          `json:"channel"`
	TS        string          `json:"ts"`
	EventTS   string          `json:"event_ts"`
	DeletedTS string          `json:"deleted_ts"`
	Message   json.RawMessage `json:"message"`
	Previous  json.RawMessage `json:"previous_message"`
	// Reactions.
	User     string `json:"user"`
	Reaction string `json:"reaction"`
	ItemUser string `json:"item_user"`
	Item     struct {
		Type    string `json:"type"`
		Channel string `json:"channel"`
		TS      string `json:"ts"`
	} `json:"item"`
}

// Normalize turns one envelope into at most one event. The kinds are never polled, so any other page is ErrPage.
func (w changeWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	team, _ := page.Args["team"].(string)
	user, ok := streamUser(ctx, team)
	want, _ := page.Args["channel"].(string)
	if !ok || !teamID.MatchString(team) || !w.account && !channelID.MatchString(want) ||
		!page.Streamed && !looksStreamed(page.Body) {
		return nil, ErrPage
	}
	var env struct {
		Type    string `json:"type"`
		Payload struct {
			Authorizations json.RawMessage `json:"authorizations"`
			APIAppID       string          `json:"api_app_id"`
			Event          json.RawMessage `json:"event"`
		} `json:"payload"`
	}
	if json.Unmarshal(bytes.TrimSpace(page.Body), &env) != nil {
		return nil, ErrPage
	}
	if env.Type != "events_api" {
		return nil, nil
	}
	if !namedFor(env.Payload.Authorizations, team, user) || !appID.MatchString(env.Payload.APIAppID) {
		return nil, ErrForeignWorkspace
	}
	var ev changeEvent
	bad := json.Unmarshal(env.Payload.Event, &ev) != nil
	change := changedEvent
	if w.reactions {
		ev.Channel, change = ev.Item.Channel, reactedEvent
	}
	if !channelID.MatchString(ev.Channel) || !w.account && ev.Channel != want {
		return nil, nil
	}
	if bad {
		return []kit.Event{kit.UnusableItem()}, nil
	}
	out, ok := change(ev)
	if !ok {
		return nil, nil
	}
	out.Version = cmp.Or(ev.EventTS, ev.TS)
	if out.Time, ok = tsParse(out.Version); !ok || out.Unusable {
		return []kit.Event{kit.UnusableItem()}, nil
	}
	return []kit.Event{out}, nil
}

// changedEvent is the event of a message_changed or message_deleted; false for any other message event and for a
// change no reader sees.
func changedEvent(ev changeEvent) (kit.Event, bool) {
	if ev.Type != "message" {
		return kit.Event{}, false
	}
	var prev slackMessage
	had := len(ev.Previous) > 0 && json.Unmarshal(ev.Previous, &prev) == nil && prev.TS != ""
	switch ev.Subtype {
	case "message_deleted":
		return deletedEvent(ev.Channel, ev.DeletedTS, prev)
	case "message_changed":
	default:
		return kit.Event{}, false
	}
	var m slackMessage
	if json.Unmarshal(ev.Message, &m) != nil {
		return kit.UnusableItem(), true
	}
	if m.Subtype == "tombstone" {
		return deletedEvent(ev.Channel, m.TS, prev)
	}
	// messageEvent skips what isn't a message with a ts; its item is the message as every message kind projects it.
	out, ok := messageEvent(ev.Channel, m)
	if !ok || out.Unusable {
		return out, ok
	}
	out.Type, out.Actor, out.Changes = "message.edited", nil, nil
	edited := m.Edited != nil && (prev.Edited == nil || prev.Edited.TS != m.Edited.TS)
	if had {
		if out.Changes = changedFields(ev.Previous, ev.Message); len(out.Changes) == 0 && !edited {
			return kit.Event{}, false
		}
	}
	if edited && m.Edited.User != "" {
		out.Actor = &kit.Actor{ID: m.Edited.User}
	}
	return out, true
}

// changedFields names the parts of a message a reader sees that differ between two states of it.
func changedFields(before, after json.RawMessage) []string {
	var a, b map[string]any
	if json.Unmarshal(before, &a) != nil || json.Unmarshal(after, &b) != nil {
		return nil
	}
	var out []string
	for _, f := range []string{"text", "blocks", "attachments", "files"} {
		if !reflect.DeepEqual(a[f], b[f]) {
			out = append(out, f)
		}
	}
	return out
}

// deletedEvent is the deletion of message ts of channel; prev is what Slack says it was (only its author and thread
// are kept).
func deletedEvent(channel, ts string, prev slackMessage) (kit.Event, bool) {
	if prev.Subtype == "tombstone" {
		return kit.Event{}, false // reported when it was deleted: only its placeholder changed or went
	}
	ref := messageRef{Channel: channel, TS: ts, User: cmp.Or(prev.User, prev.BotID)}
	if messageTS.MatchString(prev.ThreadTS) {
		ref.ThreadTS = prev.ThreadTS
	}
	e := refEvent("message.deleted", ref)
	e.Deleted = true
	return e, true
}

// reactedEvent is the event of a reaction_added or reaction_removed on a message.
func reactedEvent(ev changeEvent) (kit.Event, bool) {
	r := MessageReaction{Emoji: ev.Reaction, User: ev.User}
	switch ev.Type {
	case "reaction_added":
		r.Action = ReactionAdded
	case "reaction_removed":
		r.Action = ReactionRemoved
	default:
		return kit.Event{}, false
	}
	if ev.Item.Type != "message" {
		return kit.Event{}, false
	}
	if !userID.MatchString(r.User) {
		return kit.UnusableItem(), true
	}
	if !emojiName.MatchString(r.Emoji) {
		r.Emoji = "" // the change is reported all the same: nothing else would tell of it
	}
	e := refEvent("message.reacted", messageRef{Channel: ev.Channel, TS: ev.Item.TS, User: ev.ItemUser, Reaction: &r})
	e.Actor, e.Changes = &kit.Actor{ID: r.User}, []string{"reactions"}
	return e, true
}

func refEvent(typ string, ref messageRef) kit.Event {
	b, err := json.Marshal(ref)
	if err != nil || !messageTS.MatchString(ref.TS) {
		return kit.UnusableItem()
	}
	return kit.Event{Type: typ, Subject: kit.Subject{Type: ItemMessage, ID: itemKey(ref.Channel, ref.TS)}, Item: b}
}
