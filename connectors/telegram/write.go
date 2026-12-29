package telegram

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// MaxText is the Bot API's limit on a message's text, counted in UTF-16 code units as Telegram counts.
const MaxText = 4096

// TextIn is a message's text.
type TextIn struct {
	Text string `json:"text" kelso:"summary_trim=60,free_text" doc:"The message, as plain text (no Markdown or HTML). A word that starts with / is refused (Telegram makes it a tappable bot command), and so is a t.me link with ?start= or a tg:// link. @names notify their users." jsonschema:"minLength=1,maxLength=4096"`
}

// SendIn sends a message to a chat.
type SendIn struct {
	ChatRef
	TextIn
}

// ReplyIn replies to a message.
type ReplyIn struct {
	MessageRef
	TextIn
}

// UpdateIn replaces the text of a message the bot sent.
type UpdateIn struct {
	MessageRef
	TextIn
}

// Sent is a message the bot sent or edited.
type Sent struct {
	Message
	Chat ChatInfo `json:"chat"`
	// Unchanged is set when an edit asked for the text the message already had: nothing was changed.
	Unchanged bool `json:"unchanged,omitempty"`
}

// HasCommand reports whether a text has a bot command Telegram would make tappable: "/" followed by a letter,
// digit or "_", at the start of the text or after any character that is not a letter, digit, "_" or "/". (In
// "a/b" and in a URL's path the slash follows a letter or another slash, so those stay.) The rule is wider than
// Telegram's parser, so a change there can't open a gap: a tapped command is sent by the person who taps it, to
// every bot in the chat.
func HasCommand(text string) bool {
	prev := rune(-1)
	for i, r := range text {
		if r == '/' && (prev == -1 || !commandBoundary(prev)) {
			next, _ := utf8.DecodeRuneInString(text[i+1:])
			if next == '_' || unicode.IsLetter(next) || unicode.IsDigit(next) {
				return true
			}
		}
		prev = r
	}
	return false
}

// commandBoundary reports whether r, before a "/", keeps it from starting a command: a letter, a digit, "_" or "/".
func commandBoundary(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '/'
}

// checkText refuses a text Telegram would refuse or interpret: blank, too long, with a control character other
// than tab and line breaks, or with a bot command. Messages are fixed text; the text is never quoted.
func checkText(text string) error {
	switch {
	case strings.TrimSpace(text) == "":
		return invalid("the text is blank")
	case len(utf16.Encode([]rune(text))) > MaxText:
		return invalid("the text is longer than 4096 UTF-16 code units")
	case strings.ContainsFunc(text, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r' }):
		return invalid("the text has a control character")
	case HasCommand(text):
		return invalid("the text has a word starting with \"/\", which Telegram makes a tappable bot command; " +
			"commands are refused: put a character before the slash or leave it out")
	case HasStartLink(text):
		return invalid("the text has a Telegram link that starts a bot or app with a payload (?start=…, tg://); " +
			"such links are refused: link to the bot without the parameter")
	}
	return nil
}

// startLinkRE matches what Telegram turns into a link that opens a bot, a mini app or a group with a payload: a
// t.me (telegram.me, telegram.dog) link with a start, startgroup, startapp, startchannel or startattach parameter,
// and any tg:// link. One more tap (Start) sends the payload to that bot as the person, like a command.
var startLinkRE = regexp.MustCompile(`(?i)(?:\btg://|(?:\bt|\btelegram)\.(?:me|dog)/\S*?[?&]start(?:group|app|channel|attach)?\b)`)

// HasStartLink reports whether a text has a Telegram link that starts a bot or app with a payload (startLinkRE).
func HasStartLink(text string) bool { return startLinkRE.MatchString(text) }

// noPreview turns link previews off: Telegram would fetch a URL in the text.
var noPreview = map[string]bool{"is_disabled": true}

// textNotes are the risk notes of a text a chat's members will read.
func textNotes(text string) []string {
	notes := []string{"Everyone in the chat sees it, and Telegram notifies them."}
	if strings.Contains(text, "@") {
		notes = append(notes, "@names in the text notify those users.")
	}
	return append(notes, "Sent as plain text with link previews off.")
}

func chatName(id int64) string { return "Telegram chat " + strconv.FormatInt(id, 10) }

func messageName(r MessageRef) string {
	return "message " + strconv.FormatInt(r.MessageID, 10) + " in " + chatName(r.ChatID)
}

// sendMessage sends sendMessage with body and projects the answer. A 2xx without a message id is unknown_outcome:
// the op is at most once, and the message may exist.
func sendMessage(ctx kit.Ctx, chat int64, body map[string]any) (Sent, error) {
	var m rawMessage
	if err := call(ctx, ctx.Request("POST", "/sendMessage", kit.JSON(body)), &m); err != nil {
		return Sent{}, err
	}
	s, ok := projectSent(m)
	if !ok || s.Chat.ID != chat {
		return Sent{}, &kit.CallError{Code: problem.UnknownOutcome, Reason: "Telegram did not confirm the message"}
	}
	return s, nil
}

// rawMessage keeps a message answer's bytes, for parseMessage.
type rawMessage []byte

func (r *rawMessage) UnmarshalJSON(b []byte) error {
	*r = append((*r)[:0], b...)
	return nil
}

func projectSent(m rawMessage) (Sent, bool) {
	msg, chat, ok := parseMessage([]byte(m))
	if !ok {
		return Sent{}, false
	}
	return Sent{Message: msg, Chat: chat}, true
}

// MessageSend sends a message to a chat.
var MessageSend = kit.Op[SendIn, Sent]{
	ID: "telegram.message.send", Version: 1, Title: "Send a message",
	Summary: `Send a message to Telegram chat {chat_id}: "{text|trim:60}"`, Targets: chatTargets,
	Preview: func(_ kit.Ctx, in SendIn) (kit.Preview, error) {
		if err := checkSend(in.ChatID, in.Text); err != nil {
			return kit.Preview{}, err
		}
		return kit.Preview{Text: "Send a message to " + chatName(in.ChatID), After: in.Text, RiskNotes: textNotes(in.Text)}, nil
	},
	Run: func(ctx kit.Ctx, in SendIn) (Sent, error) {
		if err := checkSend(in.ChatID, in.Text); err != nil {
			return Sent{}, err
		}
		return sendMessage(ctx, in.ChatID, map[string]any{"chat_id": in.ChatID, "text": in.Text,
			"link_preview_options": noPreview})
	},
}

func checkSend(chat int64, text string) error {
	if err := checkChat(chat); err != nil {
		return err
	}
	return checkText(text)
}

// MessageReply replies to a message in a chat. A parent that isn't in the chat is not_found: the reply is never
// sent without it.
var MessageReply = kit.Op[ReplyIn, Sent]{
	ID: "telegram.message.reply", Version: 1, Title: "Reply to a message",
	Summary: `Reply to message {message_id} in Telegram chat {chat_id}: "{text|trim:60}"`, Targets: messageTargets,
	Preview: func(_ kit.Ctx, in ReplyIn) (kit.Preview, error) {
		if err := checkSend(in.ChatID, in.Text); err != nil {
			return kit.Preview{}, err
		}
		return kit.Preview{Text: "Reply to " + messageName(in.MessageRef), After: in.Text,
			RiskNotes: append(textNotes(in.Text), "The author of the message replied to is notified.")}, nil
	},
	Run: func(ctx kit.Ctx, in ReplyIn) (Sent, error) {
		if err := checkSend(in.ChatID, in.Text); err != nil {
			return Sent{}, err
		}
		return sendMessage(ctx, in.ChatID, map[string]any{"chat_id": in.ChatID, "text": in.Text,
			"link_preview_options": noPreview,
			"reply_parameters":     map[string]any{"message_id": in.MessageID, "allow_sending_without_reply": false}})
	},
}

// MessageUpdate replaces the text of a message the bot sent. Asking for the text it already has changes nothing
// and answers Unchanged.
//
// Telegram lets a bot edit only its own messages, except in a channel where the bot is an administrator with the
// right to edit others' posts (can_edit_messages): there it can edit any post, and the Bot API doesn't say whose a
// post is. So the op reads the chat first (getChat) and, in a channel, the bot's own rights (getChatMember): when
// the bot may edit others' posts it refuses before sending the edit (msgEditorChannel), own post or not. Without
// that right Telegram itself refuses an edit of a post the bot didn't send. The reads are declared reads of
// telegram.chat.get and telegram.chat.membership.get (09 Declared reads), never the edit's own requests: an approved
// edit's only request of its own is the edit (06 Approval statement, "Declared reads are not the approved request"),
// so a lookup can't use the approval's grant (before 1.3.0 it did, and the approved edit was refused
// approval_closed). The approval signs the chat id (a member of the edit's body) and the approved input is what
// runs.
//
// The approval can't show the current text as Before: the Bot API has no way to read a message (no message read,
// no history; a bot sees a message only in the update that delivered it). The preview says so.
var MessageUpdate = kit.Op[UpdateIn, Sent]{
	ID: "telegram.message.update", Version: 1, Title: "Edit a message the bot sent",
	Summary: `Edit message {message_id} in Telegram chat {chat_id} to "{text|trim:60}"`, Targets: messageTargets,
	Preview: func(_ kit.Ctx, in UpdateIn) (kit.Preview, error) {
		if err := checkSend(in.ChatID, in.Text); err != nil {
			return kit.Preview{}, err
		}
		return kit.Preview{Text: "Replace the text of " + messageName(in.MessageRef), After: in.Text,
			RiskNotes: append([]string{
				"The current text isn't shown: the Bot API has no way to read a message.",
				"Telegram lets the bot edit only messages it sent. In a channel where the bot may edit others' posts " +
					"the edit is refused before anything is changed, since the Bot API doesn't say whose a post is.",
				"Chat members see that the message was edited; Telegram doesn't notify them again.",
			}, textNotes(in.Text)[1:]...)}, nil
	},
	Run: func(ctx kit.Ctx, in UpdateIn) (Sent, error) {
		if err := checkSend(in.ChatID, in.Text); err != nil {
			return Sent{}, err
		}
		if err := checkEditable(ctx, in.ChatID); err != nil {
			return Sent{}, err
		}
		var m rawMessage
		err := call(ctx, ctx.Request("POST", "/editMessageText", kit.JSON(map[string]any{"chat_id": in.ChatID,
			"message_id": in.MessageID, "text": in.Text, "link_preview_options": noPreview})), &m)
		var ke *kit.Error
		if errors.As(err, &ke) && ke.Class == kit.ErrConflict && ke.Message == MsgNotModified {
			return Sent{Message: Message{MessageID: in.MessageID, Text: in.Text}, Chat: ChatInfo{ID: in.ChatID},
				Unchanged: true}, nil
		}
		if err != nil {
			return Sent{}, err
		}
		s, ok := projectSent(m)
		if !ok || s.Chat.ID != in.ChatID || s.MessageID != in.MessageID {
			return Sent{}, kit.ErrUpstreamBody
		}
		return s, nil
	},
}

// msgEditorChannel refuses an edit in a channel where the bot may edit others' posts.
const msgEditorChannel = "in this channel the bot may edit anyone's post, and Telegram doesn't say whose a post is, " +
	"so edits are refused here; without the right to edit others' posts the bot can edit its own"

// checkEditable reads the chat (telegram.chat.get) and, in a channel, the bot's rights (telegram.chat.membership.get),
// as declared reads, and refuses an edit whose ownership Telegram wouldn't enforce. The reads send nothing but the
// chat id and the bot's own id.
func checkEditable(ctx kit.Ctx, chat int64) error {
	var c Chat
	if err := kit.ReadOp(ctx, ChatGet.ID, ChatIn{ChatRef: ChatRef{ChatID: chat}}, &c); err != nil {
		return err
	}
	if c.ID != chat {
		return kit.ErrUpstreamBody
	}
	if c.Type != "channel" {
		return nil // Telegram lets a bot edit only its own messages outside channels
	}
	var m Membership
	if err := kit.ReadOp(ctx, MembershipGet.ID, MembershipIn{ChatRef: ChatRef{ChatID: chat}}, &m); err != nil {
		return err
	}
	if m.ChatID != chat || m.CanEditPosts {
		return invalid(msgEditorChannel)
	}
	return nil
}

// botID is the bot's user id: the connection's pinned account, else getMe's answer.
func botID(ctx kit.Ctx) (int64, error) {
	if n, err := strconv.ParseInt(ctx.Connection().Account, 10, 64); err == nil && n > 0 && n <= MaxID {
		return n, nil
	}
	var b tgBot
	if err := call(ctx, get(ctx, "/getMe"), &b); err != nil {
		return 0, err
	}
	if b.ID <= 0 || b.ID > MaxID {
		return 0, kit.ErrUpstreamBody
	}
	return b.ID, nil
}

// --- reactions ---

// ReactIn sets or removes the bot's reaction to a message.
type ReactIn struct {
	MessageRef
	Emoji string `json:"emoji,omitempty" kelso:"summary" doc:"One of the emoji Telegram accepts as a reaction (👍, ❤, 🔥, 🎉, 👀, …). Empty removes the bot's reaction. A bot has at most one reaction per message; a new one replaces it." jsonschema:"maxLength=32"`
}

// Reacted is the bot's reaction after the change.
type Reacted struct {
	ChatID    int64  `json:"chat"`
	MessageID int64  `json:"message_id"`
	Emoji     string `json:"emoji,omitempty"` // empty: the bot has no reaction to the message
}

// CanonicalEmoji returns the Bot API's spelling of a reaction emoji (variation selectors U+FE0F removed, as
// Telegram spells them) and whether Telegram accepts it as a reaction.
func CanonicalEmoji(s string) (string, bool) {
	c := strings.ReplaceAll(s, "️", "")
	for _, e := range ReactionEmoji {
		if c == e {
			return e, true
		}
	}
	return "", false
}

func checkReact(in ReactIn) (string, error) {
	if err := checkChat(in.ChatID); err != nil {
		return "", err
	}
	if in.Emoji == "" {
		return "", nil
	}
	e, ok := CanonicalEmoji(in.Emoji)
	if !ok {
		return "", invalid("not an emoji Telegram accepts as a reaction")
	}
	return e, nil
}

// MessageReact sets the bot's reaction to a message, replacing any it had, or removes it.
var MessageReact = kit.Op[ReactIn, Reacted]{
	ID: "telegram.message.react", Version: 1, Title: "React to a message",
	Summary: `React {emoji} to message {message_id} in Telegram chat {chat_id}`, Targets: messageTargets,
	Preview: func(_ kit.Ctx, in ReactIn) (kit.Preview, error) {
		e, err := checkReact(in)
		if err != nil {
			return kit.Preview{}, err
		}
		if e == "" {
			return kit.Preview{Text: "Remove the bot's reaction from " + messageName(in.MessageRef)}, nil
		}
		return kit.Preview{Text: "React " + e + " to " + messageName(in.MessageRef),
			RiskNotes: []string{"Visible to everyone in the chat; it replaces the bot's earlier reaction to the message."}}, nil
	},
	Run: func(ctx kit.Ctx, in ReactIn) (Reacted, error) {
		e, err := checkReact(in)
		if err != nil {
			return Reacted{}, err
		}
		reaction := []map[string]string{}
		if e != "" {
			reaction = append(reaction, map[string]string{"type": "emoji", "emoji": e})
		}
		var ok bool
		if err := call(ctx, ctx.Request("POST", "/setMessageReaction", kit.JSON(map[string]any{"chat_id": in.ChatID,
			"message_id": in.MessageID, "reaction": reaction})), &ok); err != nil {
			return Reacted{}, err
		}
		if !ok {
			return Reacted{}, kit.ErrUpstreamBody
		}
		return Reacted{ChatID: in.ChatID, MessageID: in.MessageID, Emoji: e}, nil
	},
}

// ReactionEmoji are the emoji the Bot API accepts as a reaction (ReactionTypeEmoji), in its spelling.
var ReactionEmoji = []string{
	"👍", "👎", "❤", "🔥", "🥰", "👏", "😁", "🤔", "🤯", "😱", "🤬", "😢", "🎉", "🤩", "🤮", "💩", "🙏", "👌", "🕊",
	"🤡", "🥱", "🥴", "😍", "🐳", "❤‍🔥", "🌚", "🌭", "💯", "🤣", "⚡", "🍌", "🏆", "💔", "🤨", "😐", "🍓",
	"🍾", "💋", "🖕", "😈", "😴", "😭", "🤓", "👻", "👨‍💻", "👀", "🎃", "🙈", "😇", "😨", "🤝", "✍", "🤗",
	"🫡", "🎅", "🎄", "☃", "💅", "🤪", "🗿", "🆒", "💘", "🙉", "🦄", "😘", "💊", "🙊", "😎", "👾",
	"🤷‍♂", "🤷", "🤷‍♀", "😡",
}
