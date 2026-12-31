package telegram

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// The chats a bot is in (manifest 1.6.0). The Bot API has no list of a bot's chats: a bot learns that it was
// added to a chat, promoted, restricted or removed from a my_chat_member update, which Telegram sends only when
// getUpdates names it in allowed_updates. kelso doesn't keep a list of chats either; it passes those updates on:
//
//   - telegram.update.membership_changed, an account-wide watch kind (no arguments): every my_chat_member update of
//     the bot, from the broker's long-poll stream, as a membership.changed event. A consumer that wants "the chats
//     the bot is in" keeps its own list from these events. It holds only the changes seen since the watch exists:
//     a chat the bot was in before has no event until its membership changes again.
//   - telegram.bot.membership.list, the kind's read op: a peek at the pending my_chat_member updates, like
//     telegram.update.list (never an offset, so nothing is confirmed; refused while the stream runs).
//
// The stream asks for my_chat_member beside the message kinds (StreamUpdates), and the per-chat kind
// telegram.update.received skips it (ParseUpdate reads only AllowedUpdates): a membership change of a watched chat
// is not a message event.

// KindMembershipChanged is the account-wide watch kind's name.
const KindMembershipChanged = "telegram.update.membership_changed"

// ItemMembership is the item type of telegram.bot.membership.list and of the kind's events: the update, by its
// update_id, as for telegram.update.list (a kind's noun is its read op's item type, and the item's id pointer is
// the raw update's). A consumer keys its list of chats by the item's chat.id.
const ItemMembership = ItemUpdate

// KindMyChatMember is the Bot API's update field of a change of the bot's own membership in a chat.
const KindMyChatMember = "my_chat_member"

// StreamUpdates are the update types getUpdates asks for, in the Bot API's spelling: the message kinds the
// per-chat kind reads (AllowedUpdates) and the bot's own membership changes. Telegram keeps the last allowed_updates
// a call named for the next calls that name none, so every getUpdates of the connector names this same list.
var StreamUpdates = append(slices.Clone(AllowedUpdates), KindMyChatMember)

// memberStatuses are the chat member statuses of the Bot API; another value is not a membership change kelso
// can read.
var memberStatuses = []string{"creator", "administrator", "member", "restricted", "left", "kicked"}

// MembershipChange is a change of the bot's own membership in one chat.
type MembershipChange struct {
	UpdateID int64    `json:"update_id"`
	Chat     ChatInfo `json:"chat"`
	Date     string   `json:"date"` // RFC 3339, UTC
	// By is who made the change: the user who added or removed the bot, or the user who started or blocked a
	// private chat with it.
	By *User `json:"by,omitempty"`
	// Old and New are the bot's status before and after: creator, administrator, member, restricted, left or
	// kicked.
	Old string `json:"old"`
	New string `json:"new"`
	// In says whether the bot is in the chat after the change: member, administrator or creator, or restricted
	// while still a member. A private chat the user blocked the bot in is kicked, so not in.
	In bool `json:"in"`
}

type tgChatMemberUpdated struct {
	Chat          *tgChat `json:"chat"`
	From          *tgUser `json:"from"`
	Date          int64   `json:"date"`
	OldChatMember struct {
		Status string `json:"status"`
	} `json:"old_chat_member"`
	NewChatMember struct {
		Status   string `json:"status"`
		IsMember *bool  `json:"is_member"` // restricted only
	} `json:"new_chat_member"`
}

// ParseMembership reads one update as a change of the bot's membership; ok is false for any other update and for
// one that doesn't parse.
func ParseMembership(raw json.RawMessage) (MembershipChange, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return MembershipChange{}, false
	}
	var id int64
	if json.Unmarshal(fields["update_id"], &id) != nil || id <= 0 || id > MaxID {
		return MembershipChange{}, false
	}
	b, ok := fields[KindMyChatMember]
	if !ok || string(b) == "null" {
		return MembershipChange{}, false
	}
	var m tgChatMemberUpdated
	if json.Unmarshal(b, &m) != nil || m.Chat == nil || m.Chat.ID == 0 || m.Chat.ID < -MaxID || m.Chat.ID > MaxID ||
		!slices.Contains(memberStatuses, m.OldChatMember.Status) || !slices.Contains(memberStatuses, m.NewChatMember.Status) {
		return MembershipChange{}, false
	}
	date, ok := unixTime(m.Date)
	if !ok {
		return MembershipChange{}, false
	}
	in := false
	switch m.NewChatMember.Status {
	case "creator", "administrator", "member":
		in = true
	case "restricted":
		in = m.NewChatMember.IsMember != nil && *m.NewChatMember.IsMember
	}
	return MembershipChange{UpdateID: id, Chat: projectChatInfo(*m.Chat), Date: date, By: userPtr(m.From),
		Old: m.OldChatMember.Status, New: m.NewChatMember.Status, In: in}, true
}

// --- telegram.bot.membership.list ---

// MembershipListIn peeks at the bot's pending membership changes.
type MembershipListIn struct {
	Limit int `json:"limit,omitempty" kelso:"summary" doc:"At most this many changes (1 to 100; 0 or absent is 100)." jsonschema:"minimum=0,maximum=100"`
}

// MembershipChanges is a peek at the bot's pending membership changes. It has no pages: getUpdates answers the
// 100 oldest pending updates of every kind.
type MembershipChanges struct {
	Items []MembershipChange `json:"items"`
	// Truncated: as Updates'.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// MembershipList peeks at the bot's pending membership changes in every chat, oldest first, without confirming
// any: getUpdates without an offset, as telegram.update.list does, keeping only my_chat_member updates. Telegram
// keeps an unconfirmed update for 24 hours; once a watch's long-poll stream reads the bot's updates, they are
// confirmed as they come and the broker refuses this call while the stream runs (the account-wide watch kind is
// the way to follow them then).
var MembershipList = kit.Op[MembershipListIn, MembershipChanges]{
	ID: "telegram.bot.membership.list", Version: 1, Title: "Peek at the bot's chat membership changes",
	Summary: "Peek at the pending chat membership changes of Telegram bot {connection}",
	Run: func(ctx kit.Ctx, in MembershipListIn) (MembershipChanges, error) {
		allowed, _ := json.Marshal(StreamUpdates)
		limit := in.Limit
		if limit <= 0 || limit > maxUpdates {
			limit = maxUpdates
		}
		var raw []json.RawMessage
		if err := call(ctx, get(ctx, "/getUpdates", kit.Query("limit", maxUpdates), kit.Query("timeout", 0),
			kit.Query("allowed_updates", string(allowed))), &raw); err != nil {
			return MembershipChanges{}, err
		}
		out := MembershipChanges{Items: []MembershipChange{}}
		total := 0
		for _, r := range raw {
			if m, ok := ParseMembership(r); ok {
				if total++; len(out.Items) < limit {
					out.Items = append(out.Items, m)
				}
			}
		}
		cutUpdates(&out.Truncated, total, len(out.Items), len(raw))
		return out, nil
	},
}

// --- the account-wide watch kind ---

// noArgsSchema is the watch arguments' JSON Schema of an account-wide kind: none.
var noArgsSchema = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{},"additionalProperties":false}`)

type membershipWatch struct{}

func (membershipWatch) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: KindMembershipChanged, Op: "telegram.bot.membership.list@1", Item: ItemMembership,
		Args: append(json.RawMessage(nil), noArgsSchema...), Events: []string{"membership.changed"}}
}

// Canonicalize accepts no arguments: the kind follows every chat of the connection's bot.
func (membershipWatch) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	if len(args) != 0 {
		return nil, invalid("telegram.update.membership_changed takes no arguments: it follows every chat of the bot")
	}
	return map[string]any{}, nil
}

// Normalize turns one streamed getUpdates answer into membership.changed events, in update order. The broker
// passes on only my_chat_member updates (the kind's stream match); any other update is skipped all the same.
func (membershipWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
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
	events := make([]kit.Event, 0, len(env.Result))
	for _, raw := range env.Result {
		m, ok := ParseMembership(raw)
		if !ok {
			var u struct {
				Member json.RawMessage `json:"my_chat_member"`
			}
			if json.Unmarshal(raw, &u) != nil || len(u.Member) > 0 {
				events = append(events, kit.UnusableItem())
			}
			continue
		}
		t, err := time.Parse(time.RFC3339, m.Date)
		if err != nil {
			events = append(events, kit.UnusableItem())
			continue
		}
		item, err := kit.EventItem(ctx, m)
		if err != nil {
			events = append(events, kit.UnusableItem())
			continue
		}
		// A group's or channel's title, as the per-chat kind gives it; a private chat's is a person's name (pii),
		// which stays in the screened item.
		id := strconv.FormatInt(m.UpdateID, 10)
		ev := kit.Event{Type: "membership.changed", Version: id, Time: t, Item: item,
			Subject: kit.Subject{Type: ItemMembership, ID: id, Title: m.Chat.Title}, Changes: []string{"status"}}
		if m.By != nil {
			ev.Actor = &kit.Actor{ID: strconv.FormatInt(m.By.ID, 10), Name: m.By.Name}
		}
		events = append(events, ev)
	}
	return events, nil
}
