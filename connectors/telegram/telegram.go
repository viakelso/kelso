// Package telegram is the Telegram connector's Go side (09 Connectors): typed ops on connectors/kit over the
// Telegram Bot API, and its watch kind (23 Events and watches). Its manifest is api/manifests/telegram/v1.yaml; the
// gateway and the broker load the generated JSON from there, and the broker enforces its routes and fence without
// trusting this code.
//
// Ops:
//
//	telegram.bot.get           the bot the token belongs to
//	telegram.chat.get          one chat the bot is in, by id
//	telegram.chat.admin.list   a group's or channel's administrators
//	telegram.update.list       peek at the bot's pending updates (see below)
//	telegram.message.send      send a message to a chat (outward, at most once)
//	telegram.message.reply     reply to a message (outward, at most once)
//	telegram.message.update    edit the text of a message the bot sent
//	telegram.message.react     set or remove the bot's reaction to a message
//
// Watch kind (watch.go): telegram.update.received, the messages, edits and reactions in one chat, read by the
// broker's long-poll stream: getUpdates is one consumer per bot token, so it can't be polled per source (watch.go
// says what the broker does).
//
// # What a bot can see
//
// A bot sees only chats with the bot, and in groups, with privacy mode on, only what is addressed to it; never the
// user's own conversations. The Bot API has no list of a bot's chats and no message history: chats and messages are
// learnt from updates, and a chat is read by its id. So the reads are the bot, one chat, a chat's administrators and
// a peek at the pending updates; there is no message list or message read.
//
// # Targets
//
// A chat is named by its numeric id (chat_id) and a message by its id in the chat (message_id); both are targets.
// The Bot API also takes "@username" for a public chat, but a username can move to another chat, so a rule written
// for one could match the wrong chat: the canonicaliser accepts ids only (CanonicalChat) and a username is
// unresolved. Ids are canonical without a "+" and without leading zeros. A basic group upgraded to a supergroup gets
// a new id (-100…): a rule naming the old id doesn't cover it, so an allow or a deny must be rewritten for the new
// id (setup says so); a call to the old id is not_found and names the new one.
//
// # Writes
//
// Messages are sent as plain text: no parse mode (no Markdown or HTML entities to hide a link behind other text),
// link previews off (Telegram would fetch a URL in the text, which an injected text could use to leak a value to a
// server it names), and a text with a bot command ("/start" at the start of a word) is refused: Telegram makes it a
// tappable command, and a person who taps it sends the command as themselves to every bot in the chat (HasCommand).
// Mentions (@name) notify their users; the preview says so. Send and reply are at most once: a failure after the
// request left is unknown_outcome, never retried. An edit and a reaction are natural: repeating them leaves the same
// state (an edit to the same text answers "not modified", which is reported as success without a change).
//
// The Bot API lets a bot edit only messages it sent, except in a channel where the bot is an administrator with the
// right to edit others' posts: there it can edit any post, and the Bot API doesn't say whose a post is. The edit
// therefore reads the chat (and in a channel the bot's rights) first and refuses where the bot holds that right
// (wire multi). Its preview can't show the current text: the Bot API has no way to read a message.
//
// Besides commands, a text with a link that starts a bot or app with a payload (t.me/…?start=…, tg://) is refused
// (HasStartLink): one tap on Start sends the payload as the person who taps.
//
// # Errors
//
// The Bot API answers {"ok": false, "error_code": n, "description": "…"} with the same HTTP status. ErrorFor
// classifies by the status and the description and answers fixed text for the descriptions it knows; any other
// description is not quoted (it can quote input), only its status. A 429's parameters.retry_after is the wait.
//
// # Tests
//
// The tests cover the behaviour the design states (09 Initial connectors: "update consumer semantics; long-poll
// getUpdates as its watch", 23 Per connector): the catalog (TestCatalog), error classes (TestErrorFor, FuzzErrorFor),
// chat ids as targets (TestCanonicalChat and the conformance aliases), commands refused (TestHasCommand,
// FuzzHasCommand), the golden cases of TestConformance for every op's request, projection and preview, the
// normaliser's golden tests on fixture pages (TestNormalizeGolden), the update watch through a stand-in for the
// long-poll stream (TestWatchAgainstFake), the fake's update semantics (conformance/fakes TestTelegram*) and the
// broker's path injection (broker/internal/outbound TestTelegram*).
//
// Not in this version: other ops (media, files, forwarding, pinning, deleting, chat member
// management, inline mode, commands set-up, webhooks); webhook ingress (a bot uses long-poll or a webhook, not both);
// business and paid features.
//
// Like every connector, the package imports only connectors/kit, api/problem and the standard library. It never
// sees a credential.
package telegram

import (
	"encoding/json"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// ID is the connector id; Major its manifest major version.
const (
	ID    = "telegram"
	Major = 1
)

// WatchesEnabled gates the watch kind: on, read by the broker's long-poll stream (see watch.go).
const WatchesEnabled = true

// Connector returns the Telegram connector's Go side.
func Connector() kit.Connector {
	c := kit.Connector{ID: ID, Major: Major, Ops: Ops()}
	if WatchesEnabled {
		c.Watches = Watches()
	}
	return c
}

// Ops returns every op of the connector, in catalog order.
func Ops() []kit.AnyOp {
	return []kit.AnyOp{
		BotGet, ChatGet, ChatAdminList, MembershipGet, UpdateList, MembershipList,
		MessageSend, MessageReply, MessageUpdate, MessageReact,
		DocumentSend,          // file uploads (upload.go)
		MediaGroupSend,        // albums of several staged files (media.go)
		FileGet, FileDownload, // download.go
	}
}

// --- targets ---

type constError string

func (e constError) Error() string { return string(e) }

const (
	errNotChat    = constError("telegram: a chat target is its numeric id")
	errNotMessage = constError("telegram: a message target is its numeric id in the chat")
)

// MaxID is the largest id magnitude: the largest integer a JSON number carries exactly, and above every id the Bot
// API documents (52 significant bits).
const MaxID = 1<<53 - 1

// CanonicalChat canonicalises a chat target: a non-zero decimal id, negative for groups and channels, written
// without "+" and leading zeros ("-001001" is "-1001"). "@username" is not resolved: a username can move to another
// chat, the id can't.
func CanonicalChat(_ kit.Ctx, v string) (string, error) {
	n, ok := parseChat(v)
	if !ok {
		return "", errNotChat
	}
	return strconv.FormatInt(n, 10), nil
}

// CanonicalMessage canonicalises a message target: a positive decimal id.
func CanonicalMessage(_ kit.Ctx, v string) (string, error) {
	n, ok := parseUnsigned(v)
	if !ok || n > maxMessageID {
		return "", errNotMessage
	}
	return strconv.FormatInt(n, 10), nil
}

// maxMessageID is the largest message id the inputs take (the Bot API's are 32-bit).
const maxMessageID = 1<<31 - 1

// parseChat parses an optionally signed decimal chat id (leading zeros allowed), non-zero, |id| ≤ MaxID.
func parseChat(v string) (int64, bool) {
	neg := false
	switch {
	case strings.HasPrefix(v, "-"):
		neg, v = true, v[1:]
	case strings.HasPrefix(v, "+"):
		v = v[1:]
	}
	n, ok := parseUnsigned(v)
	if !ok {
		return 0, false
	}
	if neg {
		n = -n
	}
	return n, true
}

// parseUnsigned parses a positive decimal up to MaxID (leading zeros allowed; no sign, space or other character).
func parseUnsigned(v string) (int64, bool) {
	t := strings.TrimLeft(v, "0")
	if t == "" || len(t) > 16 || strings.Trim(t, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(t, 10, 64)
	return n, err == nil && n > 0 && n <= MaxID
}

var (
	chatTargets    = kit.Targets{"chat_id": CanonicalChat}
	messageTargets = kit.Targets{"chat_id": CanonicalChat, "message_id": CanonicalMessage}
)

// ChatRef names a chat by its id. The field is the policy target and the manifest's partition field.
type ChatRef struct {
	ChatID int64 `json:"chat_id" kelso:"summary,target" doc:"The chat's numeric id: a user's id for a private chat, a negative id for a group, -100… for a supergroup or channel. A @username is not accepted." jsonschema:"minimum=-9007199254740991,maximum=9007199254740991"`
}

// MessageRef names a message by its chat and its id in the chat.
type MessageRef struct {
	ChatRef
	MessageID int64 `json:"message_id" kelso:"summary,target" doc:"The message's id within the chat." jsonschema:"minimum=1,maximum=2147483647"`
}

// checkChat refuses chat id 0, which the schema's range lets through.
func checkChat(id int64) error {
	if id == 0 {
		return invalid("chat_id is a non-zero chat id")
	}
	return nil
}

// --- requests ---

// invalid is a refusal before anything is sent: the kit's invalid_input, whose fixed-text reason the caller sees
// (a *kit.Error is a service error, whose text the gateway never shows).
func invalid(msg string) *kit.CallError {
	return &kit.CallError{Code: problem.InvalidInput, Reason: msg}
}

// envelope is the Bot API's answer.
type envelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
}

// call sends a request and decodes the result of a successful answer into out (nil discards it). A non-2xx status
// or "ok": false is ErrorFor's error; a 2xx answer without "ok": true or without a result is kit.ErrUpstreamBody.
func call(ctx kit.Ctx, req *kit.Request, out any) error {
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return err
	}
	return answer(ctx, resp, out)
}

// answer decodes a Bot API answer (call); an upload step's response goes through it too (upload.go).
func answer(ctx kit.Ctx, resp *kit.Response, out any) error {
	if e := ErrorFor(resp, now(ctx)); e != nil {
		return e
	}
	var env envelope
	if err := kit.Decode(ctx, resp, &env); err != nil {
		return err
	}
	if !env.OK || len(env.Result) == 0 {
		return kit.ErrUpstreamBody
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(env.Result, out); err != nil {
		return kit.ErrUpstreamBody
	}
	return nil
}

// get builds a read: GET with the parameters as the query.
func get(ctx kit.Ctx, path string, opts ...kit.RequestOption) *kit.Request {
	return ctx.Request("GET", path, opts...)
}

// --- shared service shapes ---

type tgUser struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Username  string `json:"username"`
}

type tgChat struct {
	ID        int64  `json:"id"`
	Type      string `json:"type"`
	Title     string `json:"title"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
}

// User is a Telegram user or bot.
type User struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`               // first and last name: pii
	Username string `json:"username,omitempty"` // pii
	Bot      bool   `json:"bot,omitempty"`
}

func projectUser(u tgUser) User {
	return User{ID: u.ID, Name: fullName(u.FirstName, u.LastName), Username: u.Username, Bot: u.IsBot}
}

func userPtr(u *tgUser) *User {
	if u == nil || u.ID == 0 {
		return nil
	}
	p := projectUser(*u)
	return &p
}

func fullName(first, last string) string {
	return strings.TrimSpace(first + " " + last)
}

// ChatInfo is a chat as messages and updates carry it.
type ChatInfo struct {
	ID   int64  `json:"id"`
	Type string `json:"type,omitempty"` // private, group, supergroup, channel; empty on an unchanged edit
	// Title is a group's or channel's title (free text); a private chat has a Name (pii) instead.
	Title    string `json:"title,omitempty"`
	Name     string `json:"name,omitempty"`
	Username string `json:"username,omitempty"` // pii for a private chat
}

func projectChatInfo(c tgChat) ChatInfo {
	out := ChatInfo{ID: c.ID, Type: c.Type, Title: c.Title, Username: c.Username}
	if c.Type == "private" {
		out.Title, out.Name = "", fullName(c.FirstName, c.LastName)
	}
	return out
}

func chatPtr(c *tgChat) *ChatInfo {
	if c == nil || c.ID == 0 {
		return nil
	}
	p := projectChatInfo(*c)
	return &p
}
