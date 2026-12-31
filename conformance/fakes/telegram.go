package fakes

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/clock"
)

// Telegram fakes the Telegram Bot API subset the telegram connector uses: getMe,
// getChat, getChatAdministrators, getUpdates, sendMessage, editMessageText and setMessageReaction, on
// HostTelegram. Every method is served at /bot<token>/<method>, the only place the Bot API takes a token, and
// accepts its parameters as a query, a form or a JSON object, as the Bot API does. Answers use the Bot API's
// envelope: {"ok": true, "result": …} or {"ok": false, "error_code": n, "description": "…"} with the same HTTP
// status.
//
// getUpdates is a single consumer, as at Telegram: an offset confirms (drops) every update below it for every
// chat; a second getUpdates while one is held ends the held one with 409 ("terminated by other getUpdates
// request"); while a webhook is set (SetWebhook) every getUpdates answers 409. A held request (timeout > 0) waits on
// the script's clock until an update arrives or the timeout passes. message_reaction updates are returned only to
// a request whose allowed_updates names them, as Telegram sends them only when asked. Which request first returned
// an update, and whether it was already waiting when the update came, is kept for tests (Held).
//
// Its change script (Script) makes scripted changes visible as updates (Script.Apply), on the script's clock:
//
//	{Kind: ChangeMessage, Target: "<chat id>", Data: {"text": …, "from"?: <user id>, "reply_to"?: <message id>,
//	    "service"?: "new_chat_members"|"new_chat_title"|"pinned_message", "media"?: "photo"|"document", "caption"?: …}}
//	{Kind: ChangeUpdate,  Target: "<chat id>", ID: "<message id>", Data: {"text": …}}             an edit
//	{Kind: ChangeUpdate,  Target: "<chat id>", ID: "<message id>", Data: {"reaction": "👍", "from"?: <user id>}}
//	{Kind: ChangeDelete,  Target: "<chat id>", ID: "<message id>"}                              no update: bots aren't told
//	{Kind: ChangeUpdate,  Target: "<chat id>", Data: {"bot_status": "member"|"administrator"|"left"|"kicked"|…,
//	    "from"?: <user id>}}                                                                       the bot's own membership (my_chat_member)
//
// A message in a channel is a channel_post (an edit an edited_channel_post); elsewhere a message (edited_message).
// A change for a chat or message that doesn't exist is ignored. The script's own feed is served under ScriptPrefix
// to a request whose token query parameter is a bot token the fake knows.
type Telegram struct {
	tokens *Tokens
	clock  *clock.Fake

	mu         sync.Mutex
	bots       map[string]TGUser // token → the bot it belongs to
	users      map[int64]TGUser
	chats      map[int64]*tgChatState
	updates    []TGUpdate // pending, in update_id order
	nextUpdate int64
	webhook    string
	notify     chan struct{}   // closed and replaced when an update is queued or a webhook changes
	held       chan struct{}   // closed to end the getUpdates request being held (409), nil when none is
	holding    int64           // the sequence number of the getUpdates request waiting for updates, 0 when none is
	lastPoll   int64           // the sequence number of the last getUpdates request
	reasking   bool            // the consumer comes straight back: the last answer had updates, or a held request timed out
	expected   map[int64]int64 // update_id → the getUpdates request waiting for it when it was queued (0: none)
	servedBy   map[int64]int64 // update_id → the getUpdates request that first returned it
	requests   int
	files      tgFileStore // telegram_files.go

	// Script is the change script in front of the API (Env sets it).
	Script *Script
}

// HostTelegram is the fake Bot API host.
const HostTelegram = "api.telegram.org"

func init() { Hosts = append(Hosts, HostTelegram) }

// Telegram fixture ids.
const (
	ServiceTelegram = "telegram"

	TelegramBotID         = 7000000001 // getMe .id of TelegramBotToken: the account id
	TelegramBotUsername   = "kelso_test_bot"
	TelegramOtherBotID    = 7000000002 // a second bot, for account_mismatch tests
	TelegramOtherUsername = "kelso_other_bot"

	TelegramAlice = 501 // a user with a private chat with the bot
	TelegramBob   = 502 // a user who blocked the bot
	TelegramCarol = 503 // the supergroup's creator

	TelegramGroup         = -4001          // a basic group the bot is in
	TelegramSupergroup    = -1001000000042 // a public supergroup the bot administers
	TelegramChannel       = -1001000000077 // a channel the bot posts to
	TelegramEditorChannel = -1001000000088 // a channel where the bot may edit anyone's post
	TelegramForeign       = -1001000000099 // a supergroup the bot is not in

	// TelegramFirstUpdate is the update_id of the first fixture update.
	TelegramFirstUpdate = 880000001
)

// Telegram fixture tokens (canaries), shaped like Bot API tokens: "<bot id>:<secret>".
var (
	TelegramBotToken   = strconv.Itoa(TelegramBotID) + ":" + canary.New("telegram-bot")
	TelegramOtherToken = strconv.Itoa(TelegramOtherBotID) + ":" + canary.New("telegram-other")
)

// TGUser is a Telegram user (or bot).
type TGUser struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name,omitempty"`
	Username  string `json:"username,omitempty"`
	// getMe only.
	CanJoinGroups           *bool `json:"can_join_groups,omitempty"`
	CanReadAllGroupMessages *bool `json:"can_read_all_group_messages,omitempty"`
}

// TGChat is a chat as messages embed it.
type TGChat struct {
	ID        int64  `json:"id"`
	Type      string `json:"type"` // private, group, supergroup, channel
	Title     string `json:"title,omitempty"`
	Username  string `json:"username,omitempty"`
	FirstName string `json:"first_name,omitempty"`
	LastName  string `json:"last_name,omitempty"`
	IsForum   bool   `json:"is_forum,omitempty"`
}

// TGMessage is a message. ReplyToMessage is one level deep, as the Bot API sends it.
type TGMessage struct {
	MessageID          int64           `json:"message_id"`
	MessageThreadID    int64           `json:"message_thread_id,omitempty"`
	From               *TGUser         `json:"from,omitempty"`
	SenderChat         *TGChat         `json:"sender_chat,omitempty"`
	Date               int64           `json:"date"`
	Chat               TGChat          `json:"chat"`
	EditDate           int64           `json:"edit_date,omitempty"`
	ReplyToMessage     *TGMessage      `json:"reply_to_message,omitempty"`
	Text               string          `json:"text,omitempty"`
	Caption            string          `json:"caption,omitempty"`
	Photo              []TGPhotoSize   `json:"photo,omitempty"`
	Document           *TGDocument     `json:"document,omitempty"`
	Video              *TGDocument     `json:"video,omitempty"`
	MediaGroupID       string          `json:"media_group_id,omitempty"`
	NewChatMembers     []TGUser        `json:"new_chat_members,omitempty"`
	NewChatTitle       string          `json:"new_chat_title,omitempty"`
	PinnedMessage      *TGMessage      `json:"pinned_message,omitempty"`
	LinkPreviewOptions json.RawMessage `json:"link_preview_options,omitempty"`
}

// TGPhotoSize is one size of a photo.
type TGPhotoSize struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id"`
	Width        int    `json:"width"`
	Height       int    `json:"height"`
}

// TGDocument is a file.
type TGDocument struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id"`
	FileName     string `json:"file_name,omitempty"`
	MimeType     string `json:"mime_type,omitempty"`
}

// TGReaction is a reaction type.
type TGReaction struct {
	Type          string `json:"type"` // emoji, custom_emoji, paid
	Emoji         string `json:"emoji,omitempty"`
	CustomEmojiID string `json:"custom_emoji_id,omitempty"`
}

// TGMessageReaction is a change of a user's reactions to a message.
type TGMessageReaction struct {
	Chat        TGChat       `json:"chat"`
	MessageID   int64        `json:"message_id"`
	User        *TGUser      `json:"user,omitempty"`
	ActorChat   *TGChat      `json:"actor_chat,omitempty"`
	Date        int64        `json:"date"`
	OldReaction []TGReaction `json:"old_reaction"`
	NewReaction []TGReaction `json:"new_reaction"`
}

// TGUpdate is an update; exactly one of the optional fields is set.
type TGUpdate struct {
	UpdateID          int64                `json:"update_id"`
	Message           *TGMessage           `json:"message,omitempty"`
	EditedMessage     *TGMessage           `json:"edited_message,omitempty"`
	ChannelPost       *TGMessage           `json:"channel_post,omitempty"`
	EditedChannelPost *TGMessage           `json:"edited_channel_post,omitempty"`
	MessageReaction   *TGMessageReaction   `json:"message_reaction,omitempty"`
	MyChatMember      *TGChatMemberUpdated `json:"my_chat_member,omitempty"`
}

// TGChatMemberUpdated is a change of a member's status in a chat; as my_chat_member, the bot's own.
type TGChatMemberUpdated struct {
	Chat          TGChat       `json:"chat"`
	From          TGUser       `json:"from"`
	Date          int64        `json:"date"`
	OldChatMember TGMemberInfo `json:"old_chat_member"`
	NewChatMember TGMemberInfo `json:"new_chat_member"`
}

// TGMemberInfo is a chat member as a membership change names it.
type TGMemberInfo struct {
	Status   string `json:"status"`
	User     TGUser `json:"user"`
	IsMember *bool  `json:"is_member,omitempty"` // restricted only
}

// kind is the update's type, as allowed_updates names it.
func (u TGUpdate) kind() string {
	switch {
	case u.Message != nil:
		return "message"
	case u.EditedMessage != nil:
		return "edited_message"
	case u.ChannelPost != nil:
		return "channel_post"
	case u.EditedChannelPost != nil:
		return "edited_channel_post"
	case u.MessageReaction != nil:
		return "message_reaction"
	case u.MyChatMember != nil:
		return "my_chat_member"
	}
	return ""
}

// TGChatMember is a member as getChatAdministrators lists it.
type TGChatMember struct {
	Status      string `json:"status"` // creator, administrator
	User        TGUser `json:"user"`
	IsAnonymous bool   `json:"is_anonymous"`
	CustomTitle string `json:"custom_title,omitempty"`
	CanPost     *bool  `json:"can_post_messages,omitempty"`
	CanEdit     *bool  `json:"can_edit_messages,omitempty"` // channels: may edit anyone's post
}

type tgChatState struct {
	chat        TGChat
	description string
	admins      []TGChatMember
	member      bool // the bot is a member
	blocked     bool // a private chat whose user blocked the bot
	messages    map[int64]*TGMessage
	own         map[int64]bool                   // messages the bot sent
	reactions   map[int64]map[int64][]TGReaction // message id → user id → reactions
	nextMessage int64
}

func newTelegram(t *Tokens, clk *clock.Fake) *Telegram {
	g := &Telegram{tokens: t, clock: clk, bots: map[string]TGUser{}, users: map[int64]TGUser{},
		chats: map[int64]*tgChatState{}, nextUpdate: TelegramFirstUpdate, notify: make(chan struct{}),
		expected: map[int64]int64{}, servedBy: map[int64]int64{}}
	g.Script = NewScript(clk, g.scriptAuth)
	g.Script.Apply = g.apply
	far := time.Now().Add(24 * time.Hour)
	t.Add(TelegramBotToken, Grant{Service: ServiceTelegram, Account: strconv.Itoa(TelegramBotID), Expires: far})
	t.Add(TelegramOtherToken, Grant{Service: ServiceTelegram, Account: strconv.Itoa(TelegramOtherBotID), Expires: far})
	loadTelegramFixtures(g)
	return g
}

// SetWebhook sets (or, with "", deletes) the bot's webhook: while one is set, getUpdates answers 409.
func (g *Telegram) SetWebhook(url string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.webhook = url
	g.wake()
}

// Message returns a copy of a message's current state.
func (g *Telegram) Message(chat, id int64) (TGMessage, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if c := g.chats[chat]; c != nil {
		if m := c.messages[id]; m != nil {
			return *m, true
		}
	}
	return TGMessage{}, false
}

// Reactions returns a user's current reactions to a message (the bot's with TelegramBotID).
func (g *Telegram) Reactions(chat, id, user int64) []TGReaction {
	g.mu.Lock()
	defer g.mu.Unlock()
	if c := g.chats[chat]; c != nil {
		return slices.Clone(c.reactions[id][user])
	}
	return nil
}

// Pending returns the update ids not yet confirmed, in order.
func (g *Telegram) Pending() []int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]int64, 0, len(g.updates))
	for _, u := range g.updates {
		out = append(out, u.UpdateID)
	}
	return out
}

// Holding reports whether a getUpdates request is waiting for an update.
func (g *Telegram) Holding() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.holding != 0
}

// Requests returns the number of Bot API requests served (the script's feed not included).
func (g *Telegram) Requests() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.requests
}

func (g *Telegram) scriptAuth(r *http.Request) bool {
	_, ok := g.tokens.Lookup(ServiceTelegram, r.URL.Query().Get("token"))
	return ok
}

// Held reports how the update with updateID first left the fake: held is true when the consumer was waiting for it
// (the long poll at work) and the request that waited returned it: the getUpdates request held when the update was
// queued, or, when it was queued while the consumer was coming straight back, the request it came back with. A
// consumer comes straight back after an answer with updates (to confirm them) and after a held request's timeout
// (to hold the next one). It is false when the update was queued with no request waiting after an empty answer to
// a request that didn't hold (timeout 0), and a later request fetched it (a poll). served is false while no request
// has returned it.
func (g *Telegram) Held(updateID int64) (held, served bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	by, ok := g.servedBy[updateID]
	if !ok {
		return false, false
	}
	want := g.expected[updateID]
	return want != 0 && want == by, true
}

// wake ends every wait for a new update. g.mu is held.
func (g *Telegram) wake() {
	close(g.notify)
	g.notify = make(chan struct{})
}

// queue appends an update with the next update_id. g.mu is held.
func (g *Telegram) queue(u TGUpdate) {
	u.UpdateID = g.nextUpdate
	g.nextUpdate++
	g.updates = append(g.updates, u)
	switch {
	case g.holding != 0:
		g.expected[u.UpdateID] = g.holding
	case g.reasking:
		g.expected[u.UpdateID] = g.lastPoll + 1
	}
	g.wake()
}

func (g *Telegram) handler() http.Handler {
	return g.Script.Handler(http.HandlerFunc(g.serve))
}

// tgFail writes the Bot API's error envelope.
func tgFail(w http.ResponseWriter, status int, desc string) {
	body := map[string]any{"ok": false, "error_code": status, "description": desc}
	if status == http.StatusTooManyRequests {
		body["parameters"] = map[string]any{"retry_after": 5}
		w.Header().Set("Retry-After", "5")
	}
	writeJSON(w, status, body)
}

func tgOK(w http.ResponseWriter, result any) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": result})
}

// Bot API error descriptions the fake answers with (the service's own text).
const (
	tgChatNotFound    = "Bad Request: chat not found"
	tgNotMember       = "Forbidden: bot is not a member of the supergroup chat"
	tgBlocked         = "Forbidden: bot was blocked by the user"
	tgTextEmpty       = "Bad Request: message text is empty"
	tgTextLong        = "Bad Request: message is too long"
	tgReplyNotFound   = "Bad Request: message to be replied not found"
	tgEditNotFound    = "Bad Request: message to edit not found"
	tgCantEdit        = "Bad Request: message can't be edited"
	tgNotModified     = "Bad Request: message is not modified: specified new message content and reply markup are exactly the same as a current content and reply markup of the message"
	tgReactionInvalid = "Bad Request: REACTION_INVALID"
	tgMessageInvalid  = "Bad Request: MESSAGE_ID_INVALID"
	tgPrivateAdmins   = "Bad Request: there are no administrators in the private chat"
	tgUserNotFound    = "Bad Request: user not found"
	tgConflictPoll    = "Conflict: terminated by other getUpdates request; make sure that only one bot instance is running"
	tgConflictHook    = "Conflict: can't use getUpdates method while webhook is active; use deleteWebhook to delete the webhook first"
)

// MaxTelegramText is the Bot API's limit on a message's text, in characters.
const MaxTelegramText = 4096

func (g *Telegram) serve(w http.ResponseWriter, r *http.Request) {
	if g.serveFile(w, r) { // telegram_files.go
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/bot")
	tok, method, ok2 := strings.Cut(rest, "/")
	if !ok || !ok2 || tok == "" || method == "" || strings.Contains(method, "/") {
		tgFail(w, http.StatusNotFound, "Not Found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		tgFail(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	grant, known := g.tokens.Lookup(ServiceTelegram, tok)
	if !known {
		tgFail(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if method == "sendDocument" && r.Method == http.MethodPost { // telegram_upload.go
		g.mu.Lock()
		g.requests++
		g.mu.Unlock()
		g.sendDocument(w, r, grant.Account == strconv.Itoa(TelegramBotID))
		return
	}
	if method == "sendMediaGroup" && r.Method == http.MethodPost { // several files (telegram_upload.go)
		g.mu.Lock()
		g.requests++
		g.mu.Unlock()
		g.sendMediaGroup(w, r, grant.Account == strconv.Itoa(TelegramBotID))
		return
	}
	p := params(r)
	g.mu.Lock()
	g.requests++
	g.mu.Unlock()
	main := grant.Account == strconv.Itoa(TelegramBotID)
	switch method {
	case "getMe":
		g.getMe(w, grant.Account)
	case "getUpdates":
		if !main {
			tgOK(w, []TGUpdate{})
			return
		}
		g.getUpdates(w, r, p)
	case "getChat", "getChatAdministrators", "getChatMember", "sendMessage", "editMessageText", "setMessageReaction":
		g.chatMethod(w, method, p, main)
	case "getFile": // telegram_files.go
		g.getFile(w, p, grant.Account)
	default:
		tgFail(w, http.StatusNotFound, "Not Found: method not found")
	}
}

func (g *Telegram) getMe(w http.ResponseWriter, account string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, b := range g.bots {
		if strconv.FormatInt(b.ID, 10) == account {
			tgOK(w, b)
			return
		}
	}
	tgFail(w, http.StatusUnauthorized, "Unauthorized")
}

// getUpdates serves the update queue: offset confirms, limit caps, timeout holds, allowed_updates filters.
func (g *Telegram) getUpdates(w http.ResponseWriter, r *http.Request, p map[string][]string) {
	get := func(k string) string {
		if v := p[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	offset, err1 := optInt(get("offset"))
	limit, err2 := optInt(get("limit"))
	timeout, err3 := optInt(get("timeout"))
	if err1 != nil || err2 != nil || err3 != nil || limit < 0 || timeout < 0 {
		tgFail(w, http.StatusBadRequest, "Bad Request: invalid parameters")
		return
	}
	if limit == 0 || limit > 100 {
		limit = 100
	}
	// Telegram's default: every kind but chat_member and the reactions (my_chat_member included).
	allowed := map[string]bool{"message": true, "edited_message": true, "channel_post": true, "edited_channel_post": true,
		"my_chat_member": true}
	if a := get("allowed_updates"); a != "" {
		var list []string
		if json.Unmarshal([]byte(a), &list) != nil {
			tgFail(w, http.StatusBadRequest, "Bad Request: can't parse allowed updates")
			return
		}
		if len(list) > 0 {
			allowed = map[string]bool{}
			for _, k := range list {
				allowed[k] = true
			}
		}
	}
	g.mu.Lock()
	if g.webhook != "" {
		g.mu.Unlock()
		tgFail(w, http.StatusConflict, tgConflictHook)
		return
	}
	if offset > 0 {
		g.updates = slices.DeleteFunc(g.updates, func(u TGUpdate) bool { return u.UpdateID < offset })
	}
	if g.held != nil {
		close(g.held) // a new getUpdates ends the one being held
	}
	mine := make(chan struct{})
	g.lastPoll++
	seq := g.lastPoll
	g.held, g.holding = mine, seq
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		if g.held == mine {
			g.held, g.holding = nil, 0
		}
		g.mu.Unlock()
	}()

	holds := timeout > 0 // a long poll: its consumer comes straight back when it ends, empty or not
	var timer clock.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		g.mu.Lock()
		if g.webhook != "" {
			g.mu.Unlock()
			tgFail(w, http.StatusConflict, tgConflictHook)
			return
		}
		out := []TGUpdate{}
		for _, u := range g.updates {
			if u.UpdateID >= offset && allowed[u.kind()] && int64(len(out)) < limit {
				out = append(out, u)
			}
		}
		if len(out) > 0 || timeout == 0 {
			for _, u := range out {
				if _, ok := g.servedBy[u.UpdateID]; !ok {
					g.servedBy[u.UpdateID] = seq
				}
			}
			if g.holding == seq {
				g.holding = 0 // answering: an update from now on waits for the next request
			}
			g.reasking = len(out) > 0 || holds
			g.mu.Unlock()
			tgOK(w, out)
			return
		}
		notify := g.notify
		g.mu.Unlock()
		if timer == nil {
			timer = g.clock.NewTimer(time.Duration(min(timeout, 50)) * time.Second)
		}
		select {
		case <-notify:
		case <-mine:
			tgFail(w, http.StatusConflict, tgConflictPoll)
			return
		case <-timer.C():
			timeout = 0
		case <-r.Context().Done():
			return
		}
	}
}

func optInt(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	return strconv.ParseInt(s, 10, 64)
}

// chatMethod serves the methods that take a chat_id.
func (g *Telegram) chatMethod(w http.ResponseWriter, method string, p map[string][]string, main bool) {
	get := func(k string) string {
		if v := p[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.chatByRef(get("chat_id"))
	if c == nil || !main {
		tgFail(w, http.StatusBadRequest, tgChatNotFound)
		return
	}
	switch method {
	case "getChat":
		if !c.member {
			tgFail(w, http.StatusBadRequest, tgChatNotFound)
			return
		}
		full := map[string]any{"id": c.chat.ID, "type": c.chat.Type}
		for k, v := range map[string]string{"title": c.chat.Title, "username": c.chat.Username,
			"first_name": c.chat.FirstName, "last_name": c.chat.LastName, "description": c.description} {
			if v != "" {
				full[k] = v
			}
		}
		if c.chat.Type != "private" {
			full["permissions"] = map[string]bool{"can_send_messages": true}
		}
		tgOK(w, full)
	case "getChatAdministrators":
		if !c.member {
			tgFail(w, http.StatusBadRequest, tgChatNotFound)
			return
		}
		if c.chat.Type == "private" {
			tgFail(w, http.StatusBadRequest, tgPrivateAdmins)
			return
		}
		tgOK(w, c.admins)
	case "getChatMember":
		g.chatMember(w, c, get("user_id"))
	case "sendMessage":
		g.send(w, c, get)
	case "editMessageText":
		g.edit(w, c, get)
	case "setMessageReaction":
		g.react(w, c, get)
	}
}

// chatByRef finds a chat by its id or "@username". g.mu is held.
func (g *Telegram) chatByRef(ref string) *tgChatState {
	if name, ok := strings.CutPrefix(ref, "@"); ok {
		for _, c := range g.chats {
			if c.chat.Username != "" && strings.EqualFold(c.chat.Username, name) {
				return c
			}
		}
		return nil
	}
	id, err := strconv.ParseInt(ref, 10, 64)
	if err != nil {
		return nil
	}
	return g.chats[id]
}

func (g *Telegram) bot() *TGUser {
	for _, b := range g.bots {
		if b.ID == TelegramBotID {
			u := TGUser{ID: b.ID, IsBot: true, FirstName: b.FirstName, Username: b.Username}
			return &u
		}
	}
	return nil
}

// writable refuses a chat the bot can't post to. g.mu is held.
func writable(w http.ResponseWriter, c *tgChatState) bool {
	switch {
	case c.blocked:
		tgFail(w, http.StatusForbidden, tgBlocked)
	case !c.member:
		tgFail(w, http.StatusForbidden, tgNotMember)
	default:
		return true
	}
	return false
}

func checkText(w http.ResponseWriter, text string) bool {
	switch {
	case strings.TrimSpace(text) == "":
		tgFail(w, http.StatusBadRequest, tgTextEmpty)
	case utf8.RuneCountInString(text) > MaxTelegramText:
		tgFail(w, http.StatusBadRequest, tgTextLong)
	default:
		return true
	}
	return false
}

func (g *Telegram) send(w http.ResponseWriter, c *tgChatState, get func(string) string) {
	if !writable(w, c) || !checkText(w, get("text")) {
		return
	}
	m := &TGMessage{MessageID: c.nextMessage, Date: g.clock.Now().Unix(), Chat: c.chat, Text: get("text")}
	if c.chat.Type == "channel" {
		sc := c.chat
		m.SenderChat = &sc
	} else {
		m.From = g.bot()
	}
	if rp := get("reply_parameters"); rp != "" {
		var p struct {
			MessageID int64 `json:"message_id"`
		}
		if json.Unmarshal([]byte(rp), &p) != nil || c.messages[p.MessageID] == nil {
			tgFail(w, http.StatusBadRequest, tgReplyNotFound)
			return
		}
		parent := *c.messages[p.MessageID]
		parent.ReplyToMessage = nil
		m.ReplyToMessage = &parent
	}
	if lp := get("link_preview_options"); lp != "" {
		m.LinkPreviewOptions = json.RawMessage(lp)
	}
	c.nextMessage++
	c.messages[m.MessageID] = m
	c.own[m.MessageID] = true
	tgOK(w, m)
}

func (g *Telegram) edit(w http.ResponseWriter, c *tgChatState, get func(string) string) {
	id, err := strconv.ParseInt(get("message_id"), 10, 64)
	if !writable(w, c) {
		return
	}
	m := c.messages[id]
	switch {
	case err != nil || m == nil:
		tgFail(w, http.StatusBadRequest, tgEditNotFound)
		return
	case !g.ownMessage(c, m):
		tgFail(w, http.StatusBadRequest, tgCantEdit)
		return
	case !checkText(w, get("text")):
		return
	case m.Text == get("text"):
		tgFail(w, http.StatusBadRequest, tgNotModified)
		return
	}
	m.Text = get("text")
	m.EditDate = g.clock.Now().Unix()
	if lp := get("link_preview_options"); lp != "" {
		m.LinkPreviewOptions = json.RawMessage(lp)
	}
	tgOK(w, m)
}

// ownMessage reports whether the bot may edit a message: one it sent (in a channel: posted as the channel), or, as
// Telegram allows, any post of a channel where the bot is an administrator with can_edit_messages. g.mu is held.
func (g *Telegram) ownMessage(c *tgChatState, m *TGMessage) bool {
	if c.own[m.MessageID] {
		return true
	}
	if c.chat.Type == "channel" {
		for _, a := range c.admins {
			if a.User.ID == TelegramBotID && a.CanEdit != nil && *a.CanEdit {
				return true
			}
		}
	}
	return false
}

// chatMember answers getChatMember: an administrator from the chat's list, else a plain member for the bot or a
// known user of a chat the bot is in. g.mu is held.
func (g *Telegram) chatMember(w http.ResponseWriter, c *tgChatState, ref string) {
	id, err := strconv.ParseInt(ref, 10, 64)
	if !c.member || c.chat.Type == "private" && id != c.chat.ID && id != TelegramBotID {
		tgFail(w, http.StatusBadRequest, tgChatNotFound)
		return
	}
	for _, a := range c.admins {
		if err == nil && a.User.ID == id {
			tgOK(w, a)
			return
		}
	}
	if b := g.bot(); err == nil && id == b.ID {
		tgOK(w, TGChatMember{Status: "member", User: *b})
		return
	}
	if u, ok := g.users[id]; err == nil && ok {
		tgOK(w, TGChatMember{Status: "member", User: u})
		return
	}
	tgFail(w, http.StatusBadRequest, tgUserNotFound)
}

func (g *Telegram) react(w http.ResponseWriter, c *tgChatState, get func(string) string) {
	id, err := strconv.ParseInt(get("message_id"), 10, 64)
	if !writable(w, c) {
		return
	}
	if err != nil || c.messages[id] == nil {
		tgFail(w, http.StatusBadRequest, tgMessageInvalid)
		return
	}
	var rs []TGReaction
	if v := get("reaction"); v != "" && json.Unmarshal([]byte(v), &rs) != nil {
		tgFail(w, http.StatusBadRequest, tgReactionInvalid)
		return
	}
	if len(rs) > 1 {
		tgFail(w, http.StatusBadRequest, "Bad Request: REACTIONS_TOO_MANY")
		return
	}
	for _, r := range rs {
		if r.Type != "emoji" || !slices.Contains(TelegramReactionEmoji, r.Emoji) {
			tgFail(w, http.StatusBadRequest, tgReactionInvalid)
			return
		}
	}
	if c.reactions[id] == nil {
		c.reactions[id] = map[int64][]TGReaction{}
	}
	c.reactions[id][TelegramBotID] = rs
	tgOK(w, true)
}

// apply makes a scripted change visible as an update.
func (g *Telegram) apply(ch Change) {
	chatID, err := strconv.ParseInt(ch.Target, 10, 64)
	if err != nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.chats[chatID]
	if c == nil {
		return
	}
	now := g.clock.Now().Unix()
	from := g.scriptUser(ch.Data)
	str := func(k string) string { s, _ := ch.Data[k].(string); return s }
	switch ch.Kind {
	case ChangeMessage:
		m := &TGMessage{MessageID: c.nextMessage, Date: now, Chat: c.chat, Text: str("text")}
		if c.chat.Type == "channel" {
			sc := c.chat
			m.SenderChat = &sc
		} else {
			m.From = &from
		}
		if rt, ok := num(ch.Data["reply_to"]); ok && c.messages[rt] != nil {
			parent := *c.messages[rt]
			parent.ReplyToMessage = nil
			m.ReplyToMessage = &parent
		}
		switch str("media") {
		case "photo":
			m.Text, m.Caption = "", str("caption")
			m.Photo = []TGPhotoSize{{FileID: "AgAD-photo-" + strconv.FormatInt(m.MessageID, 10), FileUniqueID: "AQAD" + strconv.FormatInt(m.MessageID, 10), Width: 1280, Height: 720}}
		case "document":
			m.Text, m.Caption = "", str("caption")
			m.Document = &TGDocument{FileID: "BQAD-doc-" + strconv.FormatInt(m.MessageID, 10), FileUniqueID: "AgAD" + strconv.FormatInt(m.MessageID, 10), FileName: "report.pdf", MimeType: "application/pdf"}
		}
		switch str("service") {
		case "new_chat_members":
			m.Text, m.NewChatMembers = "", []TGUser{from}
		case "new_chat_title":
			m.Text, m.NewChatTitle = "", str("title")
			c.chat.Title = str("title")
			m.Chat = c.chat
		case "pinned_message":
			if rt, ok := num(ch.Data["pinned"]); ok && c.messages[rt] != nil {
				p := *c.messages[rt]
				p.ReplyToMessage = nil
				m.Text, m.PinnedMessage = "", &p
			}
		}
		c.nextMessage++
		c.messages[m.MessageID] = m
		cp := *m
		if c.chat.Type == "channel" {
			g.queue(TGUpdate{ChannelPost: &cp})
		} else {
			g.queue(TGUpdate{Message: &cp})
		}
	case ChangeUpdate:
		if st := str("bot_status"); st != "" {
			// The bot's own membership changes (creator, administrator, member, restricted, left, kicked): a
			// my_chat_member update, made by from.
			old := "left"
			switch {
			case c.blocked:
				old = "kicked"
			case c.member:
				old = "member"
			}
			c.member = st == "creator" || st == "administrator" || st == "member"
			c.blocked = st == "kicked" && c.chat.Type == "private"
			g.queue(TGUpdate{MyChatMember: &TGChatMemberUpdated{Chat: c.chat, From: from, Date: now,
				OldChatMember: TGMemberInfo{Status: old, User: *g.bot()}, NewChatMember: TGMemberInfo{Status: st, User: *g.bot()}}})
			return
		}
		id, err := strconv.ParseInt(ch.ID, 10, 64)
		m := c.messages[id]
		if err != nil || m == nil {
			return
		}
		if e := str("reaction"); e != "" {
			if c.reactions[id] == nil {
				c.reactions[id] = map[int64][]TGReaction{}
			}
			old := c.reactions[id][from.ID]
			nr := []TGReaction{{Type: "emoji", Emoji: e}}
			c.reactions[id][from.ID] = nr
			u := from
			g.queue(TGUpdate{MessageReaction: &TGMessageReaction{Chat: c.chat, MessageID: id, User: &u, Date: now,
				OldReaction: append([]TGReaction{}, old...), NewReaction: nr}})
			return
		}
		m.Text, m.EditDate = str("text"), now
		cp := *m
		if c.chat.Type == "channel" {
			g.queue(TGUpdate{EditedChannelPost: &cp})
		} else {
			g.queue(TGUpdate{EditedMessage: &cp})
		}
	case ChangeDelete:
		if id, err := strconv.ParseInt(ch.ID, 10, 64); err == nil {
			delete(c.messages, id)
		}
	}
}

// scriptUser is the change's "from" user, Alice by default. g.mu is held.
func (g *Telegram) scriptUser(data map[string]any) TGUser {
	if id, ok := num(data["from"]); ok {
		if u, ok := g.users[id]; ok {
			return u
		}
	}
	return g.users[TelegramAlice]
}

// num reads an integer from a decoded or Go value.
func num(v any) (int64, bool) {
	switch t := v.(type) {
	case int:
		return int64(t), true
	case int64:
		return t, true
	case float64:
		return int64(t), t == float64(int64(t))
	case string:
		n, err := strconv.ParseInt(t, 10, 64)
		return n, err == nil
	}
	return 0, false
}

// TelegramReactionEmoji are the emoji the Bot API accepts as a reaction (ReactionTypeEmoji), as it spells them.
var TelegramReactionEmoji = []string{
	"👍", "👎", "❤", "🔥", "🥰", "👏", "😁", "🤔", "🤯", "😱", "🤬", "😢", "🎉", "🤩", "🤮", "💩", "🙏", "👌", "🕊",
	"🤡", "🥱", "🥴", "😍", "🐳", "❤‍🔥", "🌚", "🌭", "💯", "🤣", "⚡", "🍌", "🏆", "💔", "🤨", "😐", "🍓",
	"🍾", "💋", "🖕", "😈", "😴", "😭", "🤓", "👻", "👨‍💻", "👀", "🎃", "🙈", "😇", "😨", "🤝", "✍", "🤗",
	"🫡", "🎅", "🎄", "☃", "💅", "🤪", "🗿", "🆒", "💘", "🙉", "🦄", "😘", "💊", "🙊", "😎", "👾",
	"🤷‍♂", "🤷", "🤷‍♀", "😡",
}
