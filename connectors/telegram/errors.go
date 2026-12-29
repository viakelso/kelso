package telegram

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// HTTP statuses the error mapping looks at (connector code doesn't import net/http).
const (
	statusBadRequest      = 400
	statusUnauthorized    = 401
	statusForbidden       = 403
	statusNotFound        = 404
	statusRequestTimeout  = 408
	statusConflict        = 409
	statusTooLarge        = 413
	statusTooManyRequests = 429
)

// Fixed messages. They name no request or response content.
const (
	MsgNotModified   = "the message already has this text"
	msgAuth          = "Telegram refused the bot token"
	msgChatNotFound  = "Telegram doesn't know this chat, or the bot is not in it"
	msgMessageGone   = "there is no such message in the chat"
	msgReplyGone     = "the message to reply to is not in the chat"
	msgCantEdit      = "Telegram lets the bot edit only messages it sent (in a channel, posts it has the right to edit)"
	msgTextEmpty     = "the message text is empty"
	msgTextLong      = "the message text is longer than Telegram allows"
	msgReaction      = "Telegram doesn't accept this reaction in this chat"
	msgBlocked       = "the user blocked the bot"
	msgNotMember     = "the bot is not a member of the chat"
	msgRights        = "the bot lacks the rights for this in the chat"
	msgNoAdmins      = "a private chat has no administrators"
	msgMigrated      = "the group became a supergroup with a new id"
	msgPollConflict  = "another program uses this bot token: it reads the bot's updates too (give kelso a bot of its own)"
	msgWebhook       = "the bot has a webhook set, so its updates can't be read here (another program uses this bot token)"
	msgRedirect      = "Telegram redirected the request"
	msgUnknownPrefix = "Telegram refused the request"
)

// descriptions maps a fragment of a Bot API error description to its class and fixed message, checked in order.
var descriptions = []struct {
	fragment string
	class    kit.ErrorClass
	msg      string
}{
	{"message is not modified", kit.ErrConflict, MsgNotModified},
	{"chat not found", kit.ErrNotFound, msgChatNotFound},
	{"message to edit not found", kit.ErrNotFound, msgMessageGone},
	{"message to be replied not found", kit.ErrNotFound, msgReplyGone},
	{"message to react not found", kit.ErrNotFound, msgMessageGone},
	{"MESSAGE_ID_INVALID", kit.ErrNotFound, msgMessageGone},
	{"message can't be edited", kit.ErrInvalidInput, msgCantEdit},
	{"message text is empty", kit.ErrInvalidInput, msgTextEmpty},
	{"message is too long", kit.ErrInvalidInput, msgTextLong},
	{"REACTION_INVALID", kit.ErrInvalidInput, msgReaction},
	{"REACTIONS_TOO_MANY", kit.ErrInvalidInput, msgReaction},
	{"bot was blocked by the user", kit.ErrSourceForbidden, msgBlocked},
	{"bot is not a member", kit.ErrSourceForbidden, msgNotMember},
	{"bot was kicked", kit.ErrSourceForbidden, msgNotMember},
	{"not enough rights", kit.ErrSourceForbidden, msgRights},
	{"no administrators in the private chat", kit.ErrInvalidInput, msgNoAdmins},
	{"upgraded to a supergroup", kit.ErrNotFound, msgMigrated},
	{"terminated by other getUpdates request", kit.ErrConflict, msgPollConflict},
	{"webhook is active", kit.ErrConflict, msgWebhook},
}

// botError is the Bot API's error envelope.
type botError struct {
	OK          *bool  `json:"ok"`
	ErrorCode   int    `json:"error_code"`
	Description string `json:"description"`
	Parameters  struct {
		RetryAfter      int   `json:"retry_after"`
		MigrateToChatID int64 `json:"migrate_to_chat_id"`
	} `json:"parameters"`
}

// ErrorFor classifies a Bot API answer that is an error: a non-2xx status, or a 2xx whose body says "ok": false. It
// returns nil for any other answer.
//
//   - the class follows the status (error_code for a 2xx error): 401 auth_invalid, 403 source_forbidden, 404
//     not_found, 409 conflict, 429 rate_limited (with parameters.retry_after, else the headers), 408 and 5xx
//     transient, a redirect not_found, other 4xx invalid_input; a known description refines it (descriptions);
//   - the message is fixed text for a known description ("chat not found", "message can't be edited", …),
//     otherwise "Telegram refused the request (status n)": the service's description is never quoted, since it can
//     echo input (an entity parse error quotes the text);
//   - a group upgraded to a supergroup names the new chat id, a number.
func ErrorFor(resp *kit.Response, now time.Time) *kit.Error {
	if resp == nil {
		return kit.ErrorFor(nil, now)
	}
	var be botError
	body := bytes.TrimSpace(resp.Body)
	if len(body) <= 64<<10 {
		_ = json.Unmarshal(body, &be)
	}
	status := resp.Status
	if status >= 200 && status <= 299 {
		if be.OK == nil || *be.OK {
			return nil
		}
		status = be.ErrorCode
		if status < 400 || status > 599 {
			status = statusBadRequest
		}
	}
	e := &kit.Error{Status: status, Message: msgUnknownPrefix + " (status " + strconv.Itoa(status) + ")"}
	switch {
	case status == statusUnauthorized:
		e.Class, e.Message = kit.ErrAuthInvalid, msgAuth
		return e
	case status == statusTooManyRequests:
		e.Class = kit.ErrRateLimited
		if n := be.Parameters.RetryAfter; n > 0 {
			e.RetryAfter = min(n, 86400)
		} else {
			e.RetryAfter = kit.RetryAfter(resp.Header, now)
		}
		return e
	case status == statusForbidden:
		e.Class = kit.ErrSourceForbidden
	case status == statusNotFound:
		e.Class = kit.ErrNotFound
	case status == statusConflict:
		e.Class = kit.ErrConflict
	case status == statusRequestTimeout || status >= 500:
		e.Class = kit.ErrTransient
		if status == 503 {
			e.RetryAfter = kit.RetryAfter(resp.Header, now)
		}
	case status >= 300 && status < 400:
		e.Class, e.Message = kit.ErrNotFound, msgRedirect
		return e
	default:
		e.Class = kit.ErrInvalidInput
	}
	if e.Class == kit.ErrTransient {
		return e
	}
	for _, d := range descriptions {
		if strings.Contains(be.Description, d.fragment) {
			e.Class, e.Message = d.class, d.msg
			break
		}
	}
	if id := be.Parameters.MigrateToChatID; id != 0 && id >= -MaxID && id <= MaxID {
		e.Class, e.Message = kit.ErrNotFound, msgMigrated+"; its id is now "+strconv.FormatInt(id, 10)
	}
	return e
}

// now returns the Ctx's clock when it has one.
func now(ctx kit.Ctx) time.Time {
	if c, ok := ctx.(kit.Clock); ok {
		return c.Now()
	}
	return time.Now()
}
