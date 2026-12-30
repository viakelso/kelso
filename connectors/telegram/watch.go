package telegram

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// Watch kind (09 Watch specs, 23 Per connector): telegram.update.received, the messages, edits and reactions of one
// chat, from the bot's updates.
//
//	message, channel_post                message.created  (a service message too, its kind in changes)
//	edited_message, edited_channel_post  message.edited
//	message_reaction                     message.reacted  (only where the bot is an administrator)
//
// Telegram doesn't tell a bot about deleted messages, so the kind reports no deletions. Each event's subject is the
// update (item type telegram.update, id update_id, as telegram.update.list declares), its version the update_id:
// updates never change, so a re-sent page gives the same event ids.
//
// # The long-poll stream it needs
//
// getUpdates is one consumer per bot token: an offset confirms (deletes at Telegram) the updates below it for every
// chat, and a second getUpdates ends a held one with 409. A poll per source can't work: two sources of one bot (two
// chats, or two roots on one chat) would end each other's requests and confirm each other's updates. The kind is
// therefore read by the broker's long-poll stream (broker/internal/streams), never polled, with these properties:
//
//  1. One consumer per bot: the stream is held per connection, never per source, and the broker refuses a second
//     connection's stream whose account (the bot id) already streams on that broker; its sources are failing
//     (stream_account_in_use).
//  2. The offset is the stream's resume cursor: the broker sends offset = the stored offset, takes the next as the
//     largest update_id in the answer + 1 (streams[].resume: /update_id, read on each update of /result), and
//     stores it only when every source's batch of that answer is acked. Updates for no source's chat are dropped
//     and counted, and confirmed with the rest.
//  3. No reconcile poll: the watch kind's poll request is the long poll itself, and while the stream is down
//     nothing else reads the bot's updates; Telegram keeps unconfirmed updates for 24 hours, so a restart within
//     that loses nothing, and the first batch after a longer outage is a gap.
//  4. Target pointers with a wildcard member: an update has one of message, edited_message, channel_post,
//     edited_channel_post or message_reaction, and each names its chat at /<kind>/chat/id, so the stream's target
//     pointer is /*/chat/id: "*" is the one object member that has the rest of the path; none or several is no
//     target, and the message is dropped and counted. A chat id is a JSON number, matched to the source's
//     canonical chat_id by its decimal text.
//  5. 409 is source.failing (bot_token_in_use: another program uses this bot token, another getUpdates consumer or
//     a webhook set for the bot), retried with backoff; 401 is source.failing as for any poll; 429 backs off by
//     parameters.retry_after.
//  6. The stream is the bot's only getUpdates consumer: while it is open the broker refuses telegram.update.list
//     (and any op request on GET /getUpdates) for a connection of the same bot, with conflict, before sending, so an
//     agent's peek can't end the held poll; a 409 the broker caused is never source.failing.
//
// The kind's poll spec has a request (getUpdates with {cursor.offset}, a timeout of 50 s and AllowedUpdates) only
// because a watch kind must name one; under (3) it is the stream's own request. Normalize also skips an update
// whose chat isn't the source's (kit.RawPage.Args), behind the broker's target filter (4).

// KindUpdateReceived is the watch kind's name.
const KindUpdateReceived = "telegram.update.received"

// ItemUpdate is the item type of telegram.update.list and of the kind's events.
const ItemUpdate = "telegram.update"

// ErrPage is returned by Normalize for a page that is not a successful Bot API answer with a list of updates: the
// batch carries something the poll can't have produced. Updates within the list that don't parse are skipped.
var ErrPage = errors.New("telegram: a watch page is not a successful list of updates")

// Watches returns the connector's watch kinds.
func Watches() []kit.WatchKind { return []kit.WatchKind{updateWatch{}, membershipWatch{}} }

// watchArgsSchema is the watch arguments' JSON Schema: the chat, by numeric id.
var watchArgsSchema = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{"chat_id":{"type":"integer","minimum":-9007199254740991,"maximum":9007199254740991,"not":{"const":0},` +
	`"description":"The chat's numeric id: a user's id for a private chat, a negative id for a group, -100… for a supergroup or channel. A @username is not accepted."}},` +
	`"required":["chat_id"],"additionalProperties":false}`)

type updateWatch struct{}

func (updateWatch) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: KindUpdateReceived, Op: "telegram.update.list@1", Item: ItemUpdate,
		Args:   append(json.RawMessage(nil), watchArgsSchema...),
		Events: []string{"message.created", "message.edited", "message.reacted"}}
}

// Canonicalize accepts {"chat_id": id}, the id as a JSON number or a decimal string, and returns {"chat_id": id}
// with the id as an int64. A @username and anything else is invalid_input (see CanonicalChat).
func (updateWatch) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	for k := range args {
		if k != "chat_id" {
			return nil, invalid("unknown watch argument; the only one is chat_id")
		}
	}
	id, ok := chatArg(args["chat_id"])
	if !ok {
		return nil, invalid("chat_id is a chat's numeric id")
	}
	return map[string]any{"chat_id": id}, nil
}

// chatArg reads a chat id from a decoded value: a JSON value from the caller (float64, json.Number, a decimal string)
// or the source's arguments as the gateway decodes them from dCBOR (kit.RawPage.Args), where a positive id (a
// private chat or a user) is a uint64 and a negative one an int64. Every integer form within ±MaxID is accepted, as
// it round-trips exactly; zero and anything else are not.
func chatArg(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return signedChat(t)
	case int:
		return signedChat(int64(t))
	case int32:
		return signedChat(int64(t))
	case int16:
		return signedChat(int64(t))
	case int8:
		return signedChat(int64(t))
	case uint64:
		return unsignedChat(t)
	case uint:
		return unsignedChat(uint64(t))
	case uint32:
		return unsignedChat(uint64(t))
	case uint16:
		return unsignedChat(uint64(t))
	case uint8:
		return unsignedChat(uint64(t))
	case float64:
		if t != math.Trunc(t) || t == 0 || t < -MaxID || t > MaxID {
			return 0, false
		}
		return int64(t), true
	case json.Number:
		return parseChat(t.String())
	case string:
		return parseChat(t)
	}
	return 0, false
}

// signedChat checks a chat id's range.
func signedChat(n int64) (int64, bool) {
	if n == 0 || n < -MaxID || n > MaxID {
		return 0, false
	}
	return n, true
}

// unsignedChat checks a positive chat id's range.
func unsignedChat(n uint64) (int64, bool) {
	if n == 0 || n > MaxID {
		return 0, false
	}
	return int64(n), true
}

// Normalize turns one raw page (a getUpdates answer, polled or streamed) into events, in update order. It never
// calls the service. With the source's arguments (kit.RawPage.Args) it skips the updates of every other chat; a page
// whose arguments name no valid chat_id is ErrPage. A page that is not {"ok": true, "result": [...]} is ErrPage; updates that
// aren't of a kind the watch asks for are skipped; those of its chat that don't parse are unusable (kit.UnusableItem).
func (updateWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	if page.Status != 0 && (page.Status < 200 || page.Status > 299) {
		return nil, ErrPage
	}
	var env struct {
		OK     bool              `json:"ok"`
		Result []json.RawMessage `json:"result"`
	}
	if json.Unmarshal(bytes.TrimSpace(page.Body), &env) != nil || !env.OK || env.Result == nil {
		return nil, ErrPage
	}
	// The broker passes on only the source's chat (its target filter); an update of another chat is skipped all
	// the same, so no event is ever keyed to a chat the source doesn't watch.
	var chat int64
	if page.Args != nil {
		c, ok := chatArg(page.Args["chat_id"])
		if !ok {
			return nil, ErrPage
		}
		chat = c
	}
	events := make([]kit.Event, 0, len(env.Result))
	for _, raw := range env.Result {
		u, ok := ParseUpdate(raw)
		switch {
		case !ok && lostUpdate(raw, chat):
			events = append(events, kit.UnusableItem())
		case ok && (chat == 0 || u.Chat.ID == chat):
			events = append(events, updateEvent(ctx, u))
		}
	}
	return events, nil
}

// lostUpdate reports whether an update ParseUpdate doesn't understand may be one of chat (0: any) that the kind asks for:
// it carries one of AllowedUpdates, and names no other chat.
func lostUpdate(raw json.RawMessage, chat int64) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return true
	}
	for _, k := range AllowedUpdates {
		b, ok := fields[k]
		if !ok || string(b) == "null" {
			continue
		}
		var of struct {
			Chat struct {
				ID int64 `json:"id"`
			} `json:"chat"`
		}
		if json.Unmarshal(b, &of) != nil || chat == 0 || of.Chat.ID == 0 || of.Chat.ID == chat {
			return true
		}
	}
	return false
}

// updateEvent turns one update into its event. The item's file reference is recorded on ctx (kit.EventItem), so
// screening keeps its file_id the download's input.
func updateEvent(ctx kit.Ctx, u Update) kit.Event {
	ev := kit.Event{Version: strconv.FormatInt(u.UpdateID, 10),
		Subject: kit.Subject{Type: ItemUpdate, ID: strconv.FormatInt(u.UpdateID, 10), Title: u.Chat.Title}}
	var at string
	switch u.Kind {
	case KindMessage, KindChannelPost:
		m := u.Message
		ev.Type, at = "message.created", m.Date
		ev.Actor = actorOf(m.From, m.SenderChat)
		ev.Changes = append(ev.Changes, m.Service...)
		ev.Subject.URL = messageURL(u.Chat, m.MessageID)
	case KindEditedMessage, KindEditedChannelPost:
		m := u.Message
		ev.Type, at, ev.Changes = "message.edited", m.EditDate, []string{"text"}
		if at == "" {
			at = m.Date
		}
		ev.Actor = actorOf(m.From, m.SenderChat)
		ev.Subject.URL = messageURL(u.Chat, m.MessageID)
	case KindMessageReaction:
		r := u.Reaction
		ev.Type, at, ev.Changes = "message.reacted", r.Date, []string{"reactions"}
		ev.Actor = actorOf(r.User, r.ActorChat)
		ev.Subject.URL = messageURL(u.Chat, r.MessageID)
	default:
		return kit.UnusableItem()
	}
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return kit.UnusableItem()
	}
	ev.Time = t
	item, err := kit.EventItem(ctx, u)
	if err != nil {
		return kit.UnusableItem()
	}
	ev.Item = item
	return ev
}

func actorOf(u *User, c *ChatInfo) *kit.Actor {
	switch {
	case u != nil:
		return &kit.Actor{ID: strconv.FormatInt(u.ID, 10), Name: u.Name}
	case c != nil:
		return &kit.Actor{ID: strconv.FormatInt(c.ID, 10), Name: c.Title}
	}
	return nil
}

// messageURL is a message's public link: only a chat with a public username has one.
func messageURL(c ChatInfo, id int64) string {
	if c.Username == "" || c.Type == "private" || !validUsername(c.Username) {
		return ""
	}
	return "https://t.me/" + c.Username + "/" + strconv.FormatInt(id, 10)
}

// validUsername reports whether s is a Telegram username: 4 to 32 letters, digits and "_", starting with a letter.
func validUsername(s string) bool {
	if len(s) < 4 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !letter && (i == 0 || (c < '0' || c > '9') && c != '_') {
			return false
		}
	}
	return true
}
