package fakes_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

// tgCall calls a Bot API method on the Telegram fake with the token in the path and the parameters as a query.
func tgCall(t *testing.T, env *fakes.Env, token, method string, q url.Values) (int, map[string]any) {
	t.Helper()
	u := "https://" + fakes.HostTelegram + "/bot" + token + "/" + method
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	resp, err := env.Client().Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %s", method, b)
	}
	return resp.StatusCode, m
}

// updateIDs returns the update_ids of a getUpdates answer.
func updateIDs(m map[string]any) []int64 {
	var out []int64
	rs, _ := m["result"].([]any)
	for _, r := range rs {
		u, _ := r.(map[string]any)
		id, _ := u["update_id"].(float64)
		out = append(out, int64(id))
	}
	return out
}

func TestTelegramGetMeAndTokens(t *testing.T) {
	env := fakes.Start(t)
	st, m := tgCall(t, env, fakes.TelegramBotToken, "getMe", nil)
	r, _ := m["result"].(map[string]any)
	if st != 200 || m["ok"] != true || r["id"] != float64(fakes.TelegramBotID) || r["username"] != fakes.TelegramBotUsername {
		t.Fatalf("getMe %d %v", st, m)
	}
	st, m = tgCall(t, env, fakes.TelegramOtherToken, "getMe", nil)
	if r, _ := m["result"].(map[string]any); st != 200 || r["id"] != float64(fakes.TelegramOtherBotID) {
		t.Fatalf("other bot %d %v", st, m)
	}
	if st, m = tgCall(t, env, "1:nope", "getMe", nil); st != 401 || m["ok"] != false || m["error_code"] != float64(401) {
		t.Fatalf("unknown token %d %v", st, m)
	}
	// A token is only accepted in the path; anywhere else the request is not found.
	resp, err := env.Client().Get("https://" + fakes.HostTelegram + "/getMe?token=" + url.QueryEscape(fakes.TelegramBotToken))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("token in the query: %d", resp.StatusCode)
	}
}

// getUpdates: without an offset nothing is confirmed; an offset confirms every update below it, for every chat.
func TestTelegramUpdatesOffsetConfirms(t *testing.T) {
	env := fakes.Start(t)
	tg := env.Telegram
	first := int64(fakes.TelegramFirstUpdate)
	if _, m := tgCall(t, env, fakes.TelegramBotToken, "getUpdates", nil); len(updateIDs(m)) != 2 {
		t.Fatalf("fixture updates %v", m)
	}
	if _, m := tgCall(t, env, fakes.TelegramBotToken, "getUpdates", url.Values{"limit": {"1"}}); len(updateIDs(m)) != 1 {
		t.Fatalf("limit 1: %v", updateIDs(m))
	}
	if got := tg.Pending(); len(got) != 2 {
		t.Fatalf("a peek confirmed updates: %v", got)
	}
	_, m := tgCall(t, env, fakes.TelegramBotToken, "getUpdates", url.Values{"offset": {strconv.FormatInt(first+1, 10)}})
	if ids := updateIDs(m); len(ids) != 1 || ids[0] != first+1 {
		t.Fatalf("offset: %v", ids)
	}
	if got := tg.Pending(); len(got) != 1 || got[0] != first+1 {
		t.Fatalf("pending after the offset: %v", got)
	}
}

// A held getUpdates returns at the scripted change, on the script's clock, or empty at its timeout; a second
// getUpdates ends a held one with 409; a webhook makes every getUpdates 409.
func TestTelegramLongPollAndConflicts(t *testing.T) {
	env := fakes.Start(t)
	tg := env.Telegram
	next := strconv.Itoa(fakes.TelegramFirstUpdate + 2)
	type answer struct {
		st int
		m  map[string]any
	}
	hold := func(q url.Values) chan answer {
		ch := make(chan answer, 1)
		go func() {
			st, m := tgCall(t, env, fakes.TelegramBotToken, "getUpdates", q)
			ch <- answer{st, m}
		}()
		return ch
	}
	held := url.Values{"offset": {next}, "timeout": {"50"}}

	ch := hold(held)
	if !env.Clock.WaitPending(1, nil) {
		t.Fatal("not held")
	}
	tg.Script.At(fakes.Change{At: env.Clock.Now().Add(10 * time.Second), Kind: fakes.ChangeMessage,
		Target: strconv.Itoa(fakes.TelegramSupergroup), Data: map[string]any{"text": "Build is green."}})
	tg.Script.Advance(10 * time.Second)
	a := <-ch
	if ids := updateIDs(a.m); a.st != 200 || len(ids) != 1 {
		t.Fatalf("held poll: %d %v", a.st, a.m)
	}
	if h, served := tg.Held(updateIDs(a.m)[0]); !h || !served {
		t.Errorf("the update the held poll returned: held %v, served %v", h, served)
	}
	next = strconv.FormatInt(updateIDs(a.m)[0]+1, 10)
	held.Set("offset", next)

	ch = hold(held)
	env.Clock.WaitPending(1, nil)
	tg.Script.Advance(50 * time.Second)
	if a := <-ch; a.st != 200 || len(updateIDs(a.m)) != 0 {
		t.Fatalf("timeout: %d %v", a.st, a.m)
	}

	ch = hold(held)
	env.Clock.WaitPending(1, nil)
	if st, _ := tgCall(t, env, fakes.TelegramBotToken, "getUpdates", url.Values{"offset": {next}}); st != 200 {
		t.Fatalf("second consumer %d", st)
	}
	if a := <-ch; a.st != http.StatusConflict || a.m["error_code"] != float64(409) {
		t.Fatalf("held poll after a second getUpdates: %d %v", a.st, a.m)
	}

	tg.SetWebhook("https://hooks.example/bot")
	if st, m := tgCall(t, env, fakes.TelegramBotToken, "getUpdates", nil); st != http.StatusConflict {
		t.Fatalf("webhook set: %d %v", st, m)
	}
	tg.SetWebhook("")
	if st, _ := tgCall(t, env, fakes.TelegramBotToken, "getUpdates", nil); st != 200 {
		t.Fatalf("webhook removed: %d", st)
	}
}

// Held tells an update the waiting consumer got (a held request, or the request it came straight back with after
// an answer with updates) from one a later request fetched after an empty answer, and from one not returned yet.
func TestTelegramHeld(t *testing.T) {
	env := fakes.Start(t)
	tg := env.Telegram
	change := func(text string) {
		tg.Script.At(fakes.Change{At: env.Clock.Now(), Kind: fakes.ChangeMessage,
			Target: strconv.Itoa(fakes.TelegramSupergroup), Data: map[string]any{"text": text}})
	}
	get := func(offset int64) []int64 {
		t.Helper()
		_, m := tgCall(t, env, fakes.TelegramBotToken, "getUpdates", url.Values{"offset": {strconv.FormatInt(offset, 10)}})
		return updateIDs(m)
	}
	// The fixtures' two updates answer the first request; the consumer comes back with an update queued meanwhile.
	first := get(0)
	if len(first) != 2 {
		t.Fatalf("first answer %v", first)
	}
	change("Deploy started.")
	ids := get(first[1] + 1)
	if len(ids) != 1 {
		t.Fatalf("second answer %v", ids)
	}
	if h, served := tg.Held(ids[0]); !h || !served {
		t.Errorf("an update queued while the consumer came back: held %v, served %v", h, served)
	}
	// An empty answer, then an update no request waits for: the next request fetched it.
	if got := get(ids[0] + 1); len(got) != 0 {
		t.Fatalf("empty answer %v", got)
	}
	change("Deploy finished.")
	later := get(ids[0] + 1)
	if len(later) != 1 {
		t.Fatalf("fourth answer %v", later)
	}
	if h, served := tg.Held(later[0]); h || !served {
		t.Errorf("an update fetched after an empty answer: held %v, served %v", h, served)
	}
	if h, served := tg.Held(later[0] + 1); h || served {
		t.Errorf("an update not queued: held %v, served %v", h, served)
	}
}

// An update queued right after a held getUpdates ended empty at its timeout is the long poll's too: the consumer
// comes straight back with the next request, which waits for it (or finds it).
func TestTelegramHeldAfterAnEmptyTimeout(t *testing.T) {
	env := fakes.Start(t)
	tg := env.Telegram
	next := strconv.Itoa(fakes.TelegramFirstUpdate + 2) // past the fixtures
	ch := make(chan []int64, 1)
	go func() {
		_, m := tgCall(t, env, fakes.TelegramBotToken, "getUpdates", url.Values{"offset": {next}, "timeout": {"5"}})
		ch <- updateIDs(m)
	}()
	if !env.Clock.WaitPending(1, nil) {
		t.Fatal("not held")
	}
	tg.Script.Advance(5 * time.Second)
	if ids := <-ch; len(ids) != 0 {
		t.Fatalf("the held request's timeout: %v", ids)
	}
	tg.Script.At(fakes.Change{At: env.Clock.Now(), Kind: fakes.ChangeMessage,
		Target: strconv.Itoa(fakes.TelegramSupergroup), Data: map[string]any{"text": "Deploy started."}})
	_, m := tgCall(t, env, fakes.TelegramBotToken, "getUpdates", url.Values{"offset": {next}, "timeout": {"5"}})
	ids := updateIDs(m)
	if len(ids) != 1 {
		t.Fatalf("the next request: %v", ids)
	}
	if h, served := tg.Held(ids[0]); !h || !served {
		t.Errorf("an update queued right after an empty held answer: held %v, served %v", h, served)
	}
}

// Scripted changes become the updates of their chat's kind; reactions arrive only when allowed_updates names them.
func TestTelegramScriptedUpdates(t *testing.T) {
	env := fakes.Start(t)
	tg := env.Telegram
	at := env.Clock.Now()
	sg, ch := strconv.Itoa(fakes.TelegramSupergroup), strconv.Itoa(fakes.TelegramChannel)
	tg.Script.At(
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: sg, Data: map[string]any{"text": "One", "reply_to": 10}},
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, Target: sg, ID: "10", Data: map[string]any{"text": "The deploy is green."}},
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, Target: sg, ID: "10", Data: map[string]any{"reaction": "👍", "from": fakes.TelegramCarol}},
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: ch, Data: map[string]any{"text": "Post"}},
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: sg, Data: map[string]any{"service": "new_chat_members", "from": fakes.TelegramCarol}},
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: "-999", Data: map[string]any{"text": "nowhere"}},
		fakes.Change{At: at, Kind: fakes.ChangeDelete, Target: sg, ID: "12"},
	)
	offset := strconv.Itoa(fakes.TelegramFirstUpdate + 2)
	kinds := func(q url.Values) []string {
		_, m := tgCall(t, env, fakes.TelegramBotToken, "getUpdates", q)
		var out []string
		for _, r := range m["result"].([]any) {
			for k := range r.(map[string]any) {
				if k != "update_id" {
					out = append(out, k)
				}
			}
		}
		return out
	}
	got := kinds(url.Values{"offset": {offset}})
	want := []string{"message", "edited_message", "channel_post", "message"}
	if len(got) != len(want) {
		t.Fatalf("default kinds %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("default kinds %v, want %v", got, want)
		}
	}
	all, _ := json.Marshal([]string{"message", "edited_message", "channel_post", "edited_channel_post", "message_reaction"})
	if got := kinds(url.Values{"offset": {offset}, "allowed_updates": {string(all)}}); len(got) != 5 || got[2] != "message_reaction" {
		t.Fatalf("with reactions %v", got)
	}
	if _, ok := tg.Message(fakes.TelegramSupergroup, 12); ok {
		t.Fatal("deleted message still there")
	}
	if r := tg.Reactions(fakes.TelegramSupergroup, 10, fakes.TelegramCarol); len(r) != 1 || r[0].Emoji != "👍" {
		t.Fatalf("reaction %v", r)
	}
}

// TestTelegramChannelEditRights: in a channel where the bot is an administrator with can_edit_messages Telegram lets
// it edit anyone's post (the case connectors/telegram refuses, since ownership can't be read); without the right only
// its own posts; getChatMember reports the bot's rights.
func TestTelegramChannelEditRights(t *testing.T) {
	env := fakes.Start(t)
	edit := func(chat int64, id int) (int, map[string]any) {
		return tgCall(t, env, fakes.TelegramBotToken, "editMessageText", url.Values{
			"chat_id": {strconv.FormatInt(chat, 10)}, "message_id": {strconv.Itoa(id)}, "text": {"Edited."}})
	}
	if st, m := edit(fakes.TelegramEditorChannel, 51); st != 200 || m["ok"] != true {
		t.Errorf("editor channel, another's post: %d %v", st, m)
	}
	if st, m := edit(fakes.TelegramChannel, 31); st != 400 || m["ok"] != false {
		t.Errorf("channel without edit rights, another's post: %d %v", st, m)
	}
	if st, m := edit(fakes.TelegramChannel, 30); st != 200 || m["ok"] != true {
		t.Errorf("channel, own post: %d %v", st, m)
	}
	rights := func(chat int64, user int) map[string]any {
		st, m := tgCall(t, env, fakes.TelegramBotToken, "getChatMember", url.Values{
			"chat_id": {strconv.FormatInt(chat, 10)}, "user_id": {strconv.Itoa(user)}})
		r, _ := m["result"].(map[string]any)
		if st != 200 || r == nil {
			t.Fatalf("getChatMember %d %d: %d %v", chat, user, st, m)
		}
		return r
	}
	if r := rights(fakes.TelegramEditorChannel, fakes.TelegramBotID); r["status"] != "administrator" || r["can_edit_messages"] != true {
		t.Errorf("editor channel rights %v", r)
	}
	if r := rights(fakes.TelegramChannel, fakes.TelegramBotID); r["can_edit_messages"] != false {
		t.Errorf("channel rights %v", r)
	}
	if r := rights(fakes.TelegramGroup, fakes.TelegramBotID); r["status"] != "member" {
		t.Errorf("group rights %v", r)
	}
	if st, _ := tgCall(t, env, fakes.TelegramBotToken, "getChatMember", url.Values{
		"chat_id": {strconv.FormatInt(fakes.TelegramForeign, 10)}, "user_id": {strconv.Itoa(fakes.TelegramBotID)}}); st != 400 {
		t.Errorf("a chat the bot is not in: %d", st)
	}
}
