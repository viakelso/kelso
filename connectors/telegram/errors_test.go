package telegram_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/telegram"
)

var errNow = time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)

// botErr is a Bot API error answer with the status as its error_code.
func botErr(status int, description string, params string) *kit.Response {
	body := `{"ok":false,"error_code":` + itoa(status) + `,"description":` + quote(description)
	if params != "" {
		body += `,"parameters":` + params
	}
	return jsonResp(status, body+`}`)
}

// TestErrorFor: the Bot API's statuses and descriptions map to the kit's classes with fixed messages; the service's
// description is never quoted (it can echo input), so a credential or a text in it never reaches the message.
func TestErrorFor(t *testing.T) {
	leak := canary.New("telegram-error")
	tests := []struct {
		name  string
		resp  *kit.Response
		class kit.ErrorClass
		msg   string // substring of the message; "" means don't care
		retry int
	}{
		{"unauthorized", botErr(401, "Unauthorized", ""), kit.ErrAuthInvalid, "refused the bot token", 0},
		{"chat not found", botErr(400, "Bad Request: chat not found", ""), kit.ErrNotFound, "doesn't know this chat", 0},
		{"edit target gone", botErr(400, "Bad Request: message to edit not found", ""), kit.ErrNotFound, "no such message", 0},
		{"reply target gone", botErr(400, "Bad Request: message to be replied not found", ""), kit.ErrNotFound, "reply to", 0},
		{"react target gone", botErr(400, "Bad Request: MESSAGE_ID_INVALID", ""), kit.ErrNotFound, "no such message", 0},
		{"not own", botErr(400, "Bad Request: message can't be edited", ""), kit.ErrInvalidInput, "only messages it sent", 0},
		{"not modified", botErr(400, "Bad Request: message is not modified: specified new message content and reply markup are exactly the same", ""), kit.ErrConflict, telegram.MsgNotModified, 0},
		{"too long", botErr(400, "Bad Request: message is too long", ""), kit.ErrInvalidInput, "longer", 0},
		{"reaction", botErr(400, "Bad Request: REACTION_INVALID", ""), kit.ErrInvalidInput, "reaction", 0},
		{"blocked", botErr(403, "Forbidden: bot was blocked by the user", ""), kit.ErrSourceForbidden, "blocked", 0},
		{"kicked", botErr(403, "Forbidden: bot was kicked from the supergroup chat", ""), kit.ErrSourceForbidden, "not a member", 0},
		{"not member", botErr(403, "Forbidden: bot is not a member of the channel chat", ""), kit.ErrSourceForbidden, "not a member", 0},
		{"rights", botErr(400, "Bad Request: not enough rights to send text messages to the chat", ""), kit.ErrSourceForbidden, "rights", 0},
		{"private admins", botErr(400, "Bad Request: there are no administrators in the private chat", ""), kit.ErrInvalidInput, "private chat", 0},
		{"migrated", botErr(400, "Bad Request: group chat was upgraded to a supergroup chat", `{"migrate_to_chat_id":-1001000000555}`), kit.ErrNotFound, "is now -1001000000555", 0},
		{"migrated id out of range", botErr(400, "Bad Request: group chat was upgraded to a supergroup chat", `{"migrate_to_chat_id":-99999999999999999}`), kit.ErrNotFound, "new id", 0},
		{"poll conflict", botErr(409, "Conflict: terminated by other getUpdates request; make sure that only one bot instance is running", ""), kit.ErrConflict, "another program uses this bot token", 0},
		{"webhook", botErr(409, "Conflict: can't use getUpdates method while webhook is active; use deleteWebhook to delete the webhook first", ""), kit.ErrConflict, "another program uses this bot token", 0},
		{"flood", botErr(429, "Too Many Requests: retry after 17", `{"retry_after":17}`), kit.ErrRateLimited, "", 17},
		{"flood capped", botErr(429, "Too Many Requests", `{"retry_after":999999}`), kit.ErrRateLimited, "", 86400},
		{"flood by header", jsonResp(429, `{"ok":false}`, "Retry-After", "4"), kit.ErrRateLimited, "", 4},
		{"flood without hints", jsonResp(429, ``), kit.ErrRateLimited, "", kit.DefaultRetryAfter},
		{"server error", jsonResp(502, `<html>bad gateway</html>`), kit.ErrTransient, "status 502", 0},
		{"timeout", jsonResp(408, ``), kit.ErrTransient, "", 0},
		{"unknown 400 not quoted", botErr(400, "Bad Request: can't parse entities: "+leak, ""), kit.ErrInvalidInput, "status 400", 0},
		{"unknown 403 not quoted", botErr(403, "Forbidden: "+leak, ""), kit.ErrSourceForbidden, "status 403", 0},
		{"plain 404", jsonResp(404, `{"ok":false,"error_code":404,"description":"Not Found"}`), kit.ErrNotFound, "status 404", 0},
		{"redirect", jsonResp(302, ``, "Location", "https://example.org/"), kit.ErrNotFound, "redirected", 0},
		{"2xx with ok false", jsonResp(200, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`), kit.ErrNotFound, "doesn't know", 0},
		{"2xx with ok false, odd code", jsonResp(200, `{"ok":false,"error_code":7}`), kit.ErrInvalidInput, "status 400", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := telegram.ErrorFor(tt.resp, errNow)
			if e == nil || e.Class != tt.class {
				t.Fatalf("got %+v, want class %s", e, tt.class)
			}
			if tt.msg != "" && !strings.Contains(e.Message, tt.msg) {
				t.Errorf("message %q, want it to contain %q", e.Message, tt.msg)
			}
			if tt.retry != 0 && e.RetryAfter != tt.retry {
				t.Errorf("retry after %d, want %d", e.RetryAfter, tt.retry)
			}
			if canary.Contains([]byte(e.Message)) || canary.Contains([]byte(e.Error())) || strings.Contains(e.Message, "Bad Request") {
				t.Errorf("service text in %q", e.Message)
			}
		})
	}
	for _, ok := range []*kit.Response{jsonResp(200, `{"ok":true,"result":true}`), jsonResp(200, `{}`), jsonResp(204, ``), jsonResp(200, `not json`)} {
		if e := telegram.ErrorFor(ok, errNow); e != nil {
			t.Errorf("%d %s: %+v", ok.Status, ok.Body, e)
		}
	}
	if e := telegram.ErrorFor(nil, errNow); e == nil || e.Class != kit.ErrTransient {
		t.Errorf("nil response: %+v", e)
	}
}

// FuzzErrorFor: any status, body and Retry-After give a classified error (or nil for a 2xx without "ok": false)
// without a panic, a fixed message within the cap, a wait within a day, and never the bot token.
func FuzzErrorFor(f *testing.F) {
	f.Add(400, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`, "")
	f.Add(200, `{"ok":false,"error_code":409,"description":"Conflict: terminated by other getUpdates request"}`, "")
	f.Add(429, `{"ok":false,"parameters":{"retry_after":-5}}`, "99999999999999999999")
	f.Add(400, `{"ok":false,"parameters":{"migrate_to_chat_id":1e30}}`, "")
	f.Add(503, `x`, "3")
	leak := fakes.TelegramBotToken
	f.Fuzz(func(t *testing.T, status int, body, retry string) {
		if status < 200 || status > 599 {
			status = 400
		}
		h := http.Header{}
		h.Set("Retry-After", retry)
		e := telegram.ErrorFor(&kit.Response{Status: status, Header: h, Body: []byte(strings.ReplaceAll(body, "TOKEN", leak))}, errNow)
		if e == nil {
			if status > 299 {
				t.Fatalf("ErrorFor(%d, %q) = nil", status, body)
			}
			return
		}
		if e.Class == "" || len([]rune(e.Message)) > kit.MaxErrorMessage+1 || e.RetryAfter < 0 || e.RetryAfter > 86400 {
			t.Fatalf("ErrorFor(%d, %q) = %+v", status, body, e)
		}
		if canary.Contains([]byte(e.Message)) || strings.Contains(e.Message, "TOKEN") {
			t.Fatalf("service text in %q", e.Message)
		}
	})
}
