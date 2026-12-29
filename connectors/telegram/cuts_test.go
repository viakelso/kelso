package telegram_test

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/telegram"
)

// An administrator without a user id is cut from telegram.chat.admin.list's items; a reaction of a kind kelso
// doesn't know is cut from the update's old or new.
func TestObjectsNameTheirCuts(t *testing.T) {
	m := loadManifest(t)
	conn := conformance.CannedConn{Credential: fakes.TelegramBotToken}
	out, err := conformance.InvokeCanned(t, telegram.Connector(), m, conn, "telegram.chat.admin.list", `{"chat_id":-1001}`,
		conformance.Canned{"/getChatAdministrators": `{"ok":true,"result":[{"status":"creator","user":{"id":7,"first_name":"a"}},{"status":"administrator","user":{"id":0}}]}`})
	if c, _ := out["truncated"].(map[string]any); err != nil || c["items"] != float64(2) || len(out["items"].([]any)) != 1 {
		t.Errorf("admins: %v %v", err, out)
	}
	u, ok := telegram.ParseUpdate(json.RawMessage(`{"update_id":5,"message_reaction":{"chat":{"id":-1001,"type":"supergroup","title":"g"},` +
		`"message_id":3,"date":1768469000,"old_reaction":[],"new_reaction":[{"type":"emoji","emoji":"👍"},{"type":"sticker"}]}}`))
	if !ok || u.Reaction == nil {
		t.Fatalf("update: %+v %v", u, ok)
	}
	if n := u.Reaction.Truncated["new"]; len(u.Reaction.New) != 1 || n == nil || *n != 2 || len(u.Reaction.Truncated) != 1 {
		t.Errorf("reaction: %+v", u.Reaction)
	}
}
