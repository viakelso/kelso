package telegram

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// --- telegram.bot.get ---

// BotIn is the input of telegram.bot.get.
type BotIn struct{}

// Bot is the bot a token belongs to.
type Bot struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Username string `json:"username"`
	// ReadsAllGroupMessages is false while privacy mode is on: in groups the bot then sees only commands, replies
	// to it and mentions of it.
	ReadsAllGroupMessages bool `json:"reads_all_group_messages"`
	JoinsGroups           bool `json:"joins_groups"`
}

type tgBot struct {
	tgUser
	CanJoinGroups           bool `json:"can_join_groups"`
	CanReadAllGroupMessages bool `json:"can_read_all_group_messages"`
}

// BotGet reads the bot. Its request is the manifest's account probe.
var BotGet = kit.Op[BotIn, Bot]{
	ID: "telegram.bot.get", Version: 1, Title: "Get the bot", Summary: "Read the Telegram bot of {connection}",
	Run: func(ctx kit.Ctx, _ BotIn) (Bot, error) {
		var b tgBot
		if err := call(ctx, get(ctx, "/getMe"), &b); err != nil {
			return Bot{}, err
		}
		return Bot{ID: b.ID, Name: fullName(b.FirstName, b.LastName), Username: b.Username,
			ReadsAllGroupMessages: b.CanReadAllGroupMessages, JoinsGroups: b.CanJoinGroups}, nil
	},
}

// --- telegram.chat.get ---

// ChatIn reads a chat.
type ChatIn struct {
	ChatRef
}

// Chat is a chat as getChat answers it.
type Chat struct {
	ChatInfo
	Description string `json:"description,omitempty"` // a group's or channel's description: free text
	Forum       bool   `json:"forum,omitempty"`       // a supergroup with topics
}

type tgFullChat struct {
	tgChat
	Description string `json:"description"`
	IsForum     bool   `json:"is_forum"`
}

// ChatGet reads one chat the bot is in. A chat the bot is not in, or one that doesn't exist, is not_found.
var ChatGet = kit.Op[ChatIn, Chat]{
	ID: "telegram.chat.get", Version: 1, Title: "Get a chat", Summary: "Read Telegram chat {chat_id}",
	Targets: chatTargets,
	Run: func(ctx kit.Ctx, in ChatIn) (Chat, error) {
		if err := checkChat(in.ChatID); err != nil {
			return Chat{}, err
		}
		var c tgFullChat
		if err := call(ctx, get(ctx, "/getChat", kit.Query("chat_id", in.ChatID)), &c); err != nil {
			return Chat{}, err
		}
		if c.ID != in.ChatID {
			// The answer is about another chat than the one asked for (a migrated group): never pass it off as it.
			return Chat{}, kit.ErrUpstreamBody
		}
		return Chat{ChatInfo: projectChatInfo(c.tgChat), Description: c.Description, Forum: c.IsForum}, nil
	},
}

// --- telegram.chat.admin.list ---

// AdminListIn lists a chat's administrators.
type AdminListIn struct {
	ChatRef
}

// Admin is an administrator of a group or channel.
type Admin struct {
	User        User   `json:"user"`
	Status      string `json:"status"`                 // creator or administrator
	Title       string `json:"custom_title,omitempty"` // free text
	Anonymous   bool   `json:"anonymous,omitempty"`    // posts as the group
	CanPost     bool   `json:"can_post,omitempty"`     // channels: may post
	CanEditPost bool   `json:"can_edit_posts,omitempty"`
}

// AdminList is a chat's administrators. Bots among them are listed; other bots are not.
type AdminList struct {
	ChatID    int64         `json:"chat"`
	Items     []Admin       `json:"items"`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

type tgMember struct {
	Status          string `json:"status"`
	User            tgUser `json:"user"`
	IsAnonymous     bool   `json:"is_anonymous"`
	CustomTitle     string `json:"custom_title"`
	CanPostMessages bool   `json:"can_post_messages"`
	CanEditMessages bool   `json:"can_edit_messages"`
}

// ChatAdminList lists a group's, supergroup's or channel's administrators. A private chat has none
// (invalid_input).
var ChatAdminList = kit.Op[AdminListIn, AdminList]{
	ID: "telegram.chat.admin.list", Version: 1, Title: "List a chat's administrators",
	Summary: "List the administrators of Telegram chat {chat_id}", Targets: chatTargets,
	Run: func(ctx kit.Ctx, in AdminListIn) (AdminList, error) {
		if err := checkChat(in.ChatID); err != nil {
			return AdminList{}, err
		}
		var raw []tgMember
		if err := call(ctx, get(ctx, "/getChatAdministrators", kit.Query("chat_id", in.ChatID)), &raw); err != nil {
			return AdminList{}, err
		}
		out := AdminList{ChatID: in.ChatID, Items: make([]Admin, 0, len(raw))}
		for _, m := range raw {
			if m.User.ID == 0 {
				continue
			}
			out.Items = append(out.Items, Admin{User: projectUser(m.User), Status: m.Status, Title: m.CustomTitle,
				Anonymous: m.IsAnonymous, CanPost: m.CanPostMessages, CanEditPost: m.CanEditMessages})
		}
		if len(out.Items) < len(raw) {
			out.Truncated.Cut("items", len(raw)) // an administrator without a user id
		}
		return out, nil
	},
}

// --- telegram.chat.membership.get ---

// MembershipIn reads the bot's own membership in a chat.
type MembershipIn struct {
	ChatRef
}

// Membership is the bot's own membership in a chat.
type Membership struct {
	ChatID int64 `json:"chat"`
	BotID  int64 `json:"bot_id"`
	// Status is creator, administrator, member, restricted, left or kicked.
	Status string `json:"status"`
	// CanEditPosts is whether the bot may edit others' posts: a creator may, and an administrator may unless
	// Telegram says it can't (an administrator answer without can_edit_messages counts as the right: the safe side
	// for telegram.message.update, which refuses then).
	CanEditPosts bool `json:"can_edit_posts"`
}

// MembershipGet reads the bot's own membership in a chat (getChatMember with the bot's id: the connection's pinned
// account, else getMe's answer). telegram.message.update reads it in a channel as a declared read.
var MembershipGet = kit.Op[MembershipIn, Membership]{
	ID: "telegram.chat.membership.get", Version: 1, Title: "Get the bot's membership in a chat",
	Summary: "Read the bot's membership in Telegram chat {chat_id}", Targets: chatTargets,
	Run: func(ctx kit.Ctx, in MembershipIn) (Membership, error) {
		if err := checkChat(in.ChatID); err != nil {
			return Membership{}, err
		}
		bot, err := botID(ctx)
		if err != nil {
			return Membership{}, err
		}
		var mem struct {
			Status          string `json:"status"`
			User            tgUser `json:"user"`
			CanEditMessages *bool  `json:"can_edit_messages"`
		}
		if err := call(ctx, get(ctx, "/getChatMember", kit.Query("chat_id", in.ChatID), kit.Query("user_id", bot)), &mem); err != nil {
			return Membership{}, err
		}
		if mem.User.ID != bot {
			return Membership{}, kit.ErrUpstreamBody
		}
		edits := mem.Status == "creator" || mem.Status == "administrator" && (mem.CanEditMessages == nil || *mem.CanEditMessages)
		return Membership{ChatID: in.ChatID, BotID: bot, Status: mem.Status, CanEditPosts: edits}, nil
	},
}

// --- telegram.update.list ---

// UpdateListIn peeks at one chat's pending updates.
type UpdateListIn struct {
	ChatRef
	Limit int `json:"limit,omitempty" kelso:"summary" doc:"At most this many of the chat's updates (1 to 100; 0 or absent is 100)." jsonschema:"minimum=0,maximum=100"`
}

// Updates is a peek at one chat's pending updates.
type Updates struct {
	ChatID int64    `json:"chat"`
	Items  []Update `json:"items"`
	// Truncated: the chat's pending updates past limit (counted; null when the Bot API's 100 were all read, so
	// more may be pending).
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// AllowedUpdates are the update types the per-chat kind and telegram.update.list understand, in the Bot API's
// spelling. Telegram sends message_reaction only when it is named, and only in chats where the bot is an
// administrator. getUpdates names StreamUpdates, which adds the bot's own membership changes (membership.go).
var AllowedUpdates = []string{"message", "edited_message", "channel_post", "edited_channel_post", "message_reaction"}

// UpdateList peeks at one chat's pending updates, oldest first, without confirming any. Telegram has no per-chat
// read: getUpdates answers the bot's pending updates of every chat, the 100 oldest, so the op asks for those and
// returns only the chat's (chat_id is a target, so a rule on the chat confines it like the other reads). It never
// sends an offset, so it confirms nothing: other chats' updates stay pending for the watch (or for 24 hours). With
// more than 100 updates pending, newer ones are not seen until older ones are confirmed or expire.
//
// Only one program can wait for a bot's updates at a time: a call while the bot's watch holds its long poll ends
// that poll; once the long-poll stream exists the broker refuses the call while it runs.
var UpdateList = kit.Op[UpdateListIn, Updates]{
	ID: "telegram.update.list", Version: 1, Title: "Peek at a chat's pending updates",
	Summary: "Peek at the pending updates of Telegram chat {chat_id}", Targets: chatTargets,
	Run: func(ctx kit.Ctx, in UpdateListIn) (Updates, error) {
		if err := checkChat(in.ChatID); err != nil {
			return Updates{}, err
		}
		allowed, _ := json.Marshal(StreamUpdates) // Telegram keeps the last list for the stream's next calls
		limit := in.Limit
		if limit <= 0 || limit > maxUpdates {
			limit = maxUpdates
		}
		var raw []json.RawMessage
		if err := call(ctx, get(ctx, "/getUpdates", kit.Query("limit", maxUpdates), kit.Query("timeout", 0),
			kit.Query("allowed_updates", string(allowed))), &raw); err != nil {
			return Updates{}, err
		}
		out := Updates{ChatID: in.ChatID, Items: []Update{}}
		total := 0
		for _, r := range raw {
			if u, ok := ParseUpdate(r); ok && u.Chat.ID == in.ChatID {
				if total++; len(out.Items) < limit {
					out.Items = append(out.Items, u)
				}
			}
		}
		cutUpdates(&out.Truncated, total, len(out.Items), len(raw))
		return out, nil
	},
}

// --- updates ---

// Update kinds, as Update.Kind names them (the Bot API's field names).
const (
	KindMessage           = "message"
	KindEditedMessage     = "edited_message"
	KindChannelPost       = "channel_post"
	KindEditedChannelPost = "edited_channel_post"
	KindMessageReaction   = "message_reaction"
)

// Update is one bot update: a message, an edit or a reaction in one chat. It is the item of telegram.update.list
// and of the telegram.update.received events; its identity is update_id.
type Update struct {
	UpdateID int64     `json:"update_id"`
	Kind     string    `json:"kind"` // KindMessage, …
	Chat     ChatInfo  `json:"chat"`
	Message  *Message  `json:"message,omitempty"`  // the four message kinds
	Reaction *Reaction `json:"reaction,omitempty"` // KindMessageReaction
}

// Message is a message as an update carries it.
type Message struct {
	MessageID  int64     `json:"message_id"`
	ThreadID   int64     `json:"thread_id,omitempty"` // the forum topic
	Date       string    `json:"date,omitempty"`      // RFC 3339, UTC; empty on an unchanged edit
	EditDate   string    `json:"edit_date,omitempty"`
	From       *User     `json:"from,omitempty"`        // the sender; absent for a channel post
	SenderChat *ChatInfo `json:"sender_chat,omitempty"` // a channel post's channel, or an anonymous admin's group
	// Text is the text, or a media message's caption: free text authored by the sender. An album's caption is the
	// text of the one item that carries it (the first, as Telegram sends albums); the other items have none.
	Text    string `json:"text,omitempty"`
	ReplyTo int64  `json:"reply_to,omitempty"` // the id of the message it replies to
	Media   string `json:"media,omitempty"`    // photo, document, video, audio, voice, sticker, … (the content is not read)
	// File is the media's file as a reference to telegram.file.download: photo (its largest size),
	// video, animation, document, audio, voice, video_note or sticker. Absent for other media and for a file id the
	// download would refuse.
	File *kit.FileRef `json:"file,omitempty"`
	// MediaGroupID names the album (media group) the message belongs to: Telegram sends an album of photos, videos,
	// documents or audio files as one message per item, each in its own update, all with the same media_group_id.
	// A consumer groups an album's items by it (and the chat); Telegram doesn't say how many items there are or
	// which is the last, so a consumer that wants the whole album waits a moment after the last item it got.
	MediaGroupID string `json:"media_group_id,omitempty"`
	// Service names what a service message reports (new_chat_members, new_chat_title, pinned_message, …).
	Service      []string `json:"service,omitempty"`
	NewChatTitle string   `json:"new_chat_title,omitempty"` // free text
}

// Reaction is a change of one user's reactions to a message.
type Reaction struct {
	MessageID int64     `json:"message_id"`
	Date      string    `json:"date"`
	User      *User     `json:"user,omitempty"`
	ActorChat *ChatInfo `json:"actor_chat,omitempty"` // an anonymous reaction on behalf of a chat
	Old       []string  `json:"old"`                  // emoji (a custom emoji as "custom:<id>", a paid one as "paid")
	New       []string  `json:"new"`
	// Truncated: old or new reactions of a kind kelso doesn't know, or with an emoji or id it can't carry.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

type tgMessage struct {
	MessageID       int64   `json:"message_id"`
	MessageThreadID int64   `json:"message_thread_id"`
	From            *tgUser `json:"from"`
	SenderChat      *tgChat `json:"sender_chat"`
	Date            int64   `json:"date"`
	Chat            *tgChat `json:"chat"`
	EditDate        int64   `json:"edit_date"`
	ReplyToMessage  *struct {
		MessageID int64 `json:"message_id"`
	} `json:"reply_to_message"`
	Text         string `json:"text"`
	Caption      string `json:"caption"`
	MediaGroupID any    `json:"media_group_id"` // a string; anything else is dropped (mediaGroup)
	NewChatTitle string `json:"new_chat_title"`
	raw          map[string]json.RawMessage
}

type tgReaction struct {
	Type          string `json:"type"`
	Emoji         string `json:"emoji"`
	CustomEmojiID string `json:"custom_emoji_id"`
}

type tgMessageReaction struct {
	Chat        *tgChat      `json:"chat"`
	MessageID   int64        `json:"message_id"`
	User        *tgUser      `json:"user"`
	ActorChat   *tgChat      `json:"actor_chat"`
	Date        int64        `json:"date"`
	OldReaction []tgReaction `json:"old_reaction"`
	NewReaction []tgReaction `json:"new_reaction"`
}

// mediaFields are a message's content fields other than text, in the order Media names the first present.
var mediaFields = []string{"photo", "video", "animation", "document", "audio", "voice", "video_note", "sticker",
	"contact", "location", "venue", "poll", "dice", "game", "story", "paid_media"}

// serviceFields are the fields of a service message.
var serviceFields = []string{"new_chat_members", "left_chat_member", "new_chat_title", "new_chat_photo",
	"delete_chat_photo", "group_chat_created", "supergroup_chat_created", "channel_chat_created",
	"message_auto_delete_timer_changed", "migrate_to_chat_id", "migrate_from_chat_id", "pinned_message",
	"forum_topic_created", "forum_topic_edited", "forum_topic_closed", "forum_topic_reopened",
	"video_chat_started", "video_chat_ended", "video_chat_scheduled", "users_shared", "chat_shared",
	"write_access_allowed", "boost_added", "chat_background_set"}

// ParseUpdate parses one update as the Bot API sends it. It reports false for an update it doesn't understand: no
// update_id, none or several of the kinds in AllowedUpdates, no chat, or no valid date.
func ParseUpdate(raw json.RawMessage) (Update, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return Update{}, false
	}
	var id int64
	if json.Unmarshal(fields["update_id"], &id) != nil || id <= 0 || id > MaxID {
		return Update{}, false
	}
	kind := ""
	for _, k := range AllowedUpdates {
		if b, ok := fields[k]; ok && string(b) != "null" {
			if kind != "" {
				return Update{}, false // one update carries one kind
			}
			kind = k
		}
	}
	u := Update{UpdateID: id, Kind: kind}
	switch kind {
	case KindMessage, KindEditedMessage, KindChannelPost, KindEditedChannelPost:
		m, chat, ok := parseMessage(fields[kind])
		if !ok {
			return Update{}, false
		}
		u.Chat, u.Message = chat, &m
	case KindMessageReaction:
		var r tgMessageReaction
		if json.Unmarshal(fields[kind], &r) != nil || r.Chat == nil || r.Chat.ID == 0 || r.MessageID <= 0 {
			return Update{}, false
		}
		date, ok := unixTime(r.Date)
		if !ok {
			return Update{}, false
		}
		u.Chat = projectChatInfo(*r.Chat)
		re := &Reaction{MessageID: r.MessageID, Date: date, User: userPtr(r.User), ActorChat: chatPtr(r.ActorChat)}
		re.Old = reactionNames(r.OldReaction, "old", &re.Truncated)
		re.New = reactionNames(r.NewReaction, "new", &re.Truncated)
		u.Reaction = re
	default:
		return Update{}, false
	}
	return u, true
}

func parseMessage(raw json.RawMessage) (Message, ChatInfo, bool) {
	var m tgMessage
	if json.Unmarshal(raw, &m) != nil || json.Unmarshal(raw, &m.raw) != nil || m.Chat == nil || m.Chat.ID == 0 ||
		m.MessageID <= 0 {
		return Message{}, ChatInfo{}, false
	}
	date, ok := unixTime(m.Date)
	if !ok {
		return Message{}, ChatInfo{}, false
	}
	out := Message{MessageID: m.MessageID, ThreadID: m.MessageThreadID, Date: date, From: userPtr(m.From),
		SenderChat: chatPtr(m.SenderChat), Text: m.Text, NewChatTitle: m.NewChatTitle}
	if m.EditDate != 0 {
		if ed, ok := unixTime(m.EditDate); ok {
			out.EditDate = ed
		}
	}
	if out.Text == "" {
		out.Text = m.Caption
	}
	if m.ReplyToMessage != nil {
		out.ReplyTo = m.ReplyToMessage.MessageID
	}
	out.MediaGroupID = mediaGroup(m.MediaGroupID)
	for _, f := range mediaFields {
		if present(m.raw, f) {
			out.Media = f
			out.File = mediaFile(f, m.raw[f])
			break
		}
	}
	for _, f := range serviceFields {
		if present(m.raw, f) {
			out.Service = append(out.Service, f)
		}
	}
	return out, projectChatInfo(*m.Chat), true
}

// refNameMaxRunes bounds the file_name a file reference carries: shorter than the 64 runes from which the screen
// counts a string it has no field for as free text (screen/filter UnmappedMinRunes), so a sender's name in a
// reference is screened as any short string is, and a longer one isn't carried (the download is then named after
// Telegram's storage path).
const refNameMaxRunes = 64

// mediaGroupRE: the Bot API's media_group_id is an opaque string (decimal digits in practice).
var mediaGroupRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// mediaGroup is a message's media_group_id when it is a string of mediaGroupRE's shape, else "".
func mediaGroup(v any) string {
	if s, ok := v.(string); ok && mediaGroupRE.MatchString(s) {
		return s
	}
	return ""
}

// mediaFile is the file reference of a media field: a photo is a list of sizes, the largest last; the other file
// media are one object with a file_id. Anything else, or a file id fileIDRE refuses, is nil. A document, audio,
// video or animation that names its file (file_name, as the sender's device named it) adds it as the download's
// file_name, when it is a name the download takes (FileName); the Bot API's own path names it otherwise
// ("documents/file_3.pdf"). A name of refNameMaxRunes or more is left out: the reference's arguments are screened as
// the download's input, never wrapped by their length, so a sender's long text doesn't ride in one unwrapped.
func mediaFile(field string, raw json.RawMessage) *kit.FileRef {
	type file struct {
		FileID   string `json:"file_id"`
		FileName string `json:"file_name"`
	}
	var f file
	switch field {
	case "photo":
		var sizes []file
		if json.Unmarshal(raw, &sizes) != nil || len(sizes) == 0 {
			return nil
		}
		f = sizes[len(sizes)-1]
	case "video", "animation", "document", "audio", "voice", "video_note", "sticker":
		if json.Unmarshal(raw, &f) != nil {
			return nil
		}
	default:
		return nil
	}
	if !fileIDRE.MatchString(f.FileID) {
		return nil
	}
	args := map[string]any{"file_id": f.FileID}
	if field != "photo" && FileName(f.FileName) && utf8.RuneCountInString(f.FileName) < refNameMaxRunes {
		args["file_name"] = f.FileName
	}
	return &kit.FileRef{Op: opFileDownload, Args: args}
}

func present(fields map[string]json.RawMessage, k string) bool {
	b, ok := fields[k]
	return ok && string(b) != "null" && string(b) != "false"
}

// unixTime renders a Bot API date (Unix seconds) as RFC 3339 UTC; 0, negative and far-future dates are invalid.
func unixTime(s int64) (string, bool) {
	if s <= 0 || s > 1<<40 {
		return "", false
	}
	return time.Unix(s, 0).UTC().Format(time.RFC3339), true
}

// reactionNames renders reactions: an emoji as itself, a custom emoji as "custom:<id>", a paid reaction as "paid".
// Any other is left out and cut in field.
func reactionNames(rs []tgReaction, field string, cut *kit.Truncated) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		switch r.Type {
		case "emoji":
			if r.Emoji != "" && len(r.Emoji) <= 32 && !strings.ContainsFunc(r.Emoji, unicode.IsControl) {
				out = append(out, r.Emoji)
			}
		case "custom_emoji":
			if _, ok := parseUnsigned(r.CustomEmojiID); ok || (r.CustomEmojiID != "" && len(r.CustomEmojiID) <= 24 &&
				strings.Trim(r.CustomEmojiID, "0123456789") == "") {
				out = append(out, "custom:"+r.CustomEmojiID)
			}
		case "paid":
			out = append(out, "paid")
		}
	}
	if len(out) < len(rs) {
		cut.Cut(field, len(rs))
	}
	return slices.Clip(out)
}

// maxUpdates is the most updates one getUpdates answers (the Bot API's limit, "Values between 1-100 are accepted").
const maxUpdates = 100

// cutUpdates records in t that a peek listed kept of total matching updates: null whenever the read was a full answer
// of maxUpdates, since more may be pending behind it that no read without an offset reaches (even when every update
// read was kept), counted when it left some of a shorter answer out.
func cutUpdates(t *kit.Truncated, total, kept, read int) {
	switch {
	case read >= maxUpdates:
		t.CutUnknown("items")
	case total > kept:
		t.Cut("items", total)
	}
}
