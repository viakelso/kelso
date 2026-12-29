package telegram_test

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/pkg/manifest"
)

func itoa(n int) string        { return strconv.Itoa(n) }
func quote(s string) string    { b, _ := json.Marshal(s); return string(b) }
func okResult(r string) string { return `{"ok":true,"result":` + r + `}` }

// writeInputs is a valid input for every write op.
var writeInputs = map[string]string{
	"telegram.message.send":     `{"chat_id":-1001000000042,"text":"The fix is deployed, @alice_tester."}`,
	"telegram.message.reply":    `{"chat_id":-1001000000042,"message_id":10,"text":"On it."}`,
	"telegram.message.update":   `{"chat_id":-1001000000042,"message_id":11,"text":"Fixed."}`,
	"telegram.message.react":    `{"chat_id":-1001000000042,"message_id":10,"emoji":"👍"}`,
	"telegram.document.send":    `{"chat_id":-1001000000042,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`,
	"telegram.media.group.send": `{"chat_id":-1001000000042,"files":[{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},{"stage":"stg_bbbbbbbbbbbbbbbbbbbbbbbbbb"}]}`,
}

// sentMessage is a sendMessage or editMessageText answer for a message in the supergroup.
const sentMessage = `{"message_id":44,"date":1764669600,"chat":{"id":-1001000000042,"type":"supergroup","title":"Widgets Team"},` +
	`"from":{"id":7000000001,"is_bot":true,"first_name":"Kelso","username":"kelso_test_bot"},"text":"On it."}`

// TestPreviewsWriteNothing: every write's preview sends no request and has a text and risk notes.
func TestPreviewsWriteNothing(t *testing.T) {
	m := loadManifest(t)
	seen := 0
	for _, op := range telegram.Ops() {
		d := op.Definition()
		in, ok := writeInputs[d.ID]
		if !ok {
			continue
		}
		seen++
		ctx := newStub(t, m, d.ID, nil)
		p, err := op.RenderPreview(ctx, []byte(in))
		if err != nil || len(ctx.sent) != 0 || len(ctx.bad) != 0 {
			t.Errorf("%s: preview %+v, %v, sent %d, refused %v", d.ID, p, err, len(ctx.sent), ctx.bad)
		}
		if p.Text == "" || len(p.RiskNotes) == 0 {
			t.Errorf("%s: preview without text or risk notes: %+v", d.ID, p)
		}
	}
	if seen != len(writeInputs) {
		t.Errorf("%d of %d inputs have an op", seen, len(writeInputs))
	}
}

func TestCanonicalChat(t *testing.T) {
	good := map[string]string{
		"501": "501", "+501": "501", "000501": "501", "-4001": "-4001", "-004001": "-4001",
		"-1001000000042": "-1001000000042", "9007199254740991": "9007199254740991", "-9007199254740991": "-9007199254740991",
	}
	for in, want := range good {
		if got, err := telegram.CanonicalChat(nil, in); err != nil || got != want {
			t.Errorf("CanonicalChat(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "-0", "+0", "-", "+", "--5", "+-5", " 501", "501 ", "5 01", "@widgets_team",
		"widgets_team", "9007199254740992", "-9007199254740992", "99999999999999999999", "0x1f5", "5e2", "501.0", "٥٠١", "-١"} {
		if got, err := telegram.CanonicalChat(nil, in); err == nil {
			t.Errorf("CanonicalChat(%q) = %q, want an error", in, got)
		}
	}
}

func TestCanonicalMessage(t *testing.T) {
	good := map[string]string{"10": "10", "010": "10", "2147483647": "2147483647"}
	for in, want := range good {
		if got, err := telegram.CanonicalMessage(nil, in); err != nil || got != want {
			t.Errorf("CanonicalMessage(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "-10", "+10", "2147483648", "1e3", " 10", "١٠"} {
		if got, err := telegram.CanonicalMessage(nil, in); err == nil {
			t.Errorf("CanonicalMessage(%q) = %q, want an error", in, got)
		}
	}
}

// FuzzCanonicalChat: the canonicaliser never panics; its output is a non-zero decimal without "+" or leading zeros
// within MaxID, and it is idempotent.
func FuzzCanonicalChat(f *testing.F) {
	for _, s := range []string{"501", "-004001", "+7", "0", "", "@x", "9007199254740991", "-9007199254740992"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		got, err := telegram.CanonicalChat(nil, v)
		if err != nil {
			return
		}
		n, perr := strconv.ParseInt(got, 10, 64)
		if perr != nil || n == 0 || n > telegram.MaxID || n < -telegram.MaxID || strconv.FormatInt(n, 10) != got {
			t.Fatalf("CanonicalChat(%q) = %q", v, got)
		}
		if again, err := telegram.CanonicalChat(nil, got); err != nil || again != got {
			t.Fatalf("not idempotent: %q → %q → %q, %v", v, got, again, err)
		}
	})
}

// TestTargetsAndBind: every op but the bot read has the canonical chat target (and the message target where it
// names a message), and the bind fields are input fields the request body carries.
func TestTargetsAndBind(t *testing.T) {
	m := loadManifest(t)
	for _, op := range telegram.Ops() {
		d := op.Definition()
		// The bot, and files: the Bot API can't tell which chat a file came from, so the file ops have the
		// whole connection as their target.
		// The bot's membership changes (1.6.0) are of every chat: the whole connection is their target.
		if d.ID == "telegram.bot.get" || d.ID == "telegram.file.get" || d.ID == "telegram.file.download" ||
			d.ID == "telegram.bot.membership.list" {
			if len(kit.Canonicalizers(op)) != 0 {
				t.Errorf("%s: targets %v", d.ID, kit.Canonicalizers(op))
			}
			continue
		}
		cs := kit.Canonicalizers(op)
		if cs["chat_id"] == nil {
			t.Errorf("%s: no chat canonicaliser", d.ID)
		}
		in, ok := writeInputs[d.ID]
		if !ok {
			in = `{"chat_id":-1001000000042}`
		}
		desc, err := op.Describe(newStub(t, m, d.ID, nil), json.RawMessage(in))
		if err != nil || !slices.Equal(desc.Targets["chat_id"], []string{"-1001000000042"}) {
			t.Errorf("%s: targets %v, %v", d.ID, desc.Targets, err)
		}
		if strings.Contains(in, "message_id") && (cs["message_id"] == nil || !slices.Equal(desc.Targets["message_id"], []string{"10"}) && !slices.Equal(desc.Targets["message_id"], []string{"11"})) {
			t.Errorf("%s: message targets %v", d.ID, desc.Targets)
		}
	}
}

// TestHasCommand: a "/" with a word character after it, at the start or after anything but a word character or a
// slash, is a command; paths, URLs and fractions are not.
func TestHasCommand(t *testing.T) {
	yes := []string{"/start", "/start@kelso_test_bot", "run /stop", "(/help)", "a\n/ban", "x,/y", "\"/q\"", "-/a",
		"/_", "/1", "\u200b/close", "é /x", "a\u2028/close", "»/x", "/é"}
	no := []string{"", "/", "a/b", "1/2", "https://example.org/a/b", "a//b", "//x", "/ x", "/-", "path/to/file",
		"éa/x", "_/x", "x/", "see /", "a /.", "ü/x"}
	for _, s := range yes {
		if !telegram.HasCommand(s) {
			t.Errorf("HasCommand(%q) = false", s)
		}
	}
	for _, s := range no {
		if telegram.HasCommand(s) {
			t.Errorf("HasCommand(%q) = true", s)
		}
	}
}

// tdCommand models the Telegram clients' bot command finder: a "/" not preceded by a word character (a Unicode
// letter or number, or "_") or a "/", followed by an ASCII letter, digit or "_".
func tdCommand(s string) bool {
	prev := rune(-1)
	for i, r := range s {
		wordOrSlash := unicode.IsLetter(prev) || unicode.IsNumber(prev) || prev == '_' || prev == '/'
		if r == '/' && (prev == -1 || !wordOrSlash) {
			if i+1 < len(s) {
				c := s[i+1]
				if c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
					return true
				}
			}
		}
		prev = r
	}
	return false
}

// FuzzHasCommand: whatever the model of Telegram's command finder finds, the guard refuses; the guard never panics.
func FuzzHasCommand(f *testing.F) {
	for _, s := range []string{"/start", "a/b", "²/x", "\xff/x", "x́/y", "a\n/b", "日/x", "/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if tdCommand(s) && !telegram.HasCommand(s) {
			t.Fatalf("Telegram finds a command in %q, and the guard lets it through", s)
		}
	})
}

// TestTextRefused: a text Telegram would refuse or interpret is refused by the preview and the call before
// anything is sent.
func TestTextRefused(t *testing.T) {
	m := loadManifest(t)
	long := strings.Repeat("a", telegram.MaxText+1)
	emoji := strings.Repeat("😀", telegram.MaxText/2) + "a" // 4097 UTF-16 code units in 2049 runes
	for _, text := range []string{"", " \n\t", long, emoji, "a\x00b", "a\x1bb", "a\u0085b", "run /stop", "/start"} {
		for _, id := range []string{"telegram.message.send", "telegram.message.reply", "telegram.message.update"} {
			var op kit.AnyOp
			for _, o := range telegram.Ops() {
				if o.Definition().ID == id {
					op = o
				}
			}
			var in map[string]any
			_ = json.Unmarshal([]byte(writeInputs[id]), &in)
			in["text"] = text
			b, _ := json.Marshal(in)
			ctx := newStub(t, m, id, nil)
			_, perr := op.RenderPreview(ctx, b)
			_, err := op.Invoke(ctx, b)
			var ke *kit.Error
			var ce *kit.CallError
			refused := errorsAs(err, &ke) && ke.Class == kit.ErrInvalidInput || errorsAs(err, &ce) && ce.Code == problem.InvalidInput
			if perr == nil || err == nil || !refused || len(ctx.sent) != 0 {
				t.Errorf("%s %q: preview %v, call %v, sent %d", id, trunc(text), perr, err, len(ctx.sent))
			}
			if ke != nil && strings.TrimSpace(text) != "" && strings.Contains(ke.Message, strings.TrimSpace(text)) {
				t.Errorf("%s: the message quotes the text: %q", id, ke.Message)
			}
		}
	}
	// The longest text Telegram takes goes through.
	ctx := newStub(t, m, "telegram.message.send", func(*kit.Prepared) *kit.Response { return jsonResp(200, okResult(sentMessage)) })
	if _, err := telegram.MessageSend.Invoke(ctx, []byte(`{"chat_id":-1001000000042,"text":"`+strings.Repeat("a", telegram.MaxText)+`"}`)); err != nil {
		t.Errorf("4096 characters: %v", err)
	}
}

func trunc(s string) string {
	if len(s) > 20 {
		return s[:20] + "…"
	}
	return s
}

// TestSendBody: a send is plain text with link previews off and binds the chat; a reply names its message and
// refuses to send without it.
func TestSendBody(t *testing.T) {
	m := loadManifest(t)
	for _, id := range []string{"telegram.message.send", "telegram.message.reply"} {
		ctx := newStub(t, m, id, func(*kit.Prepared) *kit.Response { return jsonResp(200, okResult(sentMessage)) })
		op := opByID(t, id)
		if _, err := op.Invoke(ctx, []byte(writeInputs[id])); err != nil || len(ctx.sent) != 1 {
			t.Fatalf("%s: %v, sent %d", id, err, len(ctx.sent))
		}
		var body map[string]any
		if err := json.Unmarshal(ctx.sent[0].Body, &body); err != nil {
			t.Fatal(err)
		}
		if _, ok := body["parse_mode"]; ok || body["chat_id"] != float64(-1001000000042) {
			t.Errorf("%s: body %v", id, body)
		}
		if lp, _ := body["link_preview_options"].(map[string]any); lp["is_disabled"] != true {
			t.Errorf("%s: link previews %v", id, body["link_preview_options"])
		}
		if id == "telegram.message.reply" {
			rp, _ := body["reply_parameters"].(map[string]any)
			if rp["message_id"] != float64(10) || rp["allow_sending_without_reply"] != false {
				t.Errorf("reply parameters %v", rp)
			}
		}
	}
}

func opByID(t testing.TB, id string) kit.AnyOp {
	t.Helper()
	for _, o := range telegram.Ops() {
		if o.Definition().ID == id {
			return o
		}
	}
	t.Fatalf("no op %s", id)
	return nil
}

// TestSendOutcomes: a send whose 2xx answer doesn't confirm a message in the chat is unknown_outcome (it may have
// been sent; at most once, never retried), one kelso can't read upstream_error, which the gateway makes unknown_outcome; a refusal keeps its class; a migrated group names its new id.
func TestSendOutcomes(t *testing.T) {
	m := loadManifest(t)
	other := strings.Replace(sentMessage, "-1001000000042", "-1001000000043", 1)
	tests := []struct {
		name   string
		resp   *kit.Response
		code   problem.Code // a CallError code, or ""
		class  kit.ErrorClass
		substr string
	}{
		{"no result", jsonResp(200, `{"ok":true}`), problem.UpstreamError, "", ""},
		{"result not a message", jsonResp(200, okResult(`true`)), problem.UnknownOutcome, "", ""},
		{"message without chat", jsonResp(200, okResult(`{"message_id":44,"date":1764669600}`)), problem.UnknownOutcome, "", ""},
		{"message in another chat", jsonResp(200, okResult(other)), problem.UnknownOutcome, "", ""},
		{"broken body", jsonResp(200, `{"ok":tr`), problem.UpstreamError, "", ""},
		{"flood", botErr(429, "Too Many Requests: retry after 3", `{"retry_after":3}`), "", kit.ErrRateLimited, ""},
		{"migrated", botErr(400, "Bad Request: group chat was upgraded to a supergroup chat", `{"migrate_to_chat_id":-1001000000555}`), "", kit.ErrNotFound, "-1001000000555"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := newStub(t, m, "telegram.message.send", func(*kit.Prepared) *kit.Response { return tt.resp })
			_, err := telegram.MessageSend.Invoke(ctx, []byte(writeInputs["telegram.message.send"]))
			var ce *kit.CallError
			var ke *kit.Error
			switch {
			case tt.code != "":
				if !errorsAs(err, &ce) || ce.Code != tt.code {
					t.Fatalf("got %v, want %s", err, tt.code)
				}
			case !errorsAs(err, &ke) || ke.Class != tt.class || !strings.Contains(ke.Message, tt.substr):
				t.Fatalf("got %v, want %s", err, tt.class)
			}
		})
	}
}

// TestUpdateListNeverConfirms: the peek sends no offset (it never confirms an update), no long-poll timeout, the
// largest limit and the watch's update kinds, and returns only the chat's updates, at most limit of them.
func TestUpdateListNeverConfirms(t *testing.T) {
	m := loadManifest(t)
	page := okResult(`[` +
		`{"update_id":1,"message":{"message_id":1,"date":1764669600,"chat":{"id":501,"type":"private"},"text":"a"}},` +
		`{"update_id":2,"message":{"message_id":9,"date":1764669600,"chat":{"id":-4001,"type":"group"},"text":"b"}},` +
		`{"update_id":3,"message":{"message_id":2,"date":1764669601,"chat":{"id":501,"type":"private"},"text":"c"}},` +
		`{"update_id":4,"message":{"message_id":3,"date":1764669602,"chat":{"id":501,"type":"private"},"text":"d"}}]`)
	ctx := newStub(t, m, "telegram.update.list", func(*kit.Prepared) *kit.Response { return jsonResp(200, page) })
	out, err := telegram.UpdateList.Invoke(ctx, []byte(`{"chat_id":501,"limit":2}`))
	if err != nil || len(ctx.sent) != 1 {
		t.Fatalf("%v, sent %d", err, len(ctx.sent))
	}
	b, _ := json.Marshal(out)
	var got telegram.Updates
	_ = json.Unmarshal(b, &got)
	if got.ChatID != 501 || len(got.Items) != 2 || got.Items[0].UpdateID != 1 || got.Items[1].UpdateID != 3 {
		t.Errorf("output %s", b)
	}
	q := ctx.sent[0].RawQuery
	if strings.Contains(q, "offset") || !strings.Contains(q, "timeout=0") || !strings.Contains(q, "limit=100") || !strings.Contains(q, "message_reaction") {
		t.Errorf("query %s", q)
	}
	for _, in := range []string{`{"chat_id":501,"offset":5}`, `{}`, `{"chat_id":0}`} {
		if _, err := telegram.UpdateList.Invoke(ctx, []byte(in)); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

// TestUpdateListLeavesOtherChats: peeking at one chat against the fake confirms nothing: every chat's update is
// still pending afterwards, and a second peek at another chat still sees its own.
func TestUpdateListLeavesOtherChats(t *testing.T) {
	env := fakes.Start(t)
	ctx := newFakeCtx(t, env, "telegram.update.list")
	before := env.Telegram.Pending()
	if len(before) < 2 {
		t.Fatalf("fixtures pending %v", before)
	}
	sg, err := telegram.UpdateList.Invoke(ctx, []byte(`{"chat_id":`+strconv.Itoa(fakes.TelegramSupergroup)+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if after := env.Telegram.Pending(); !slices.Equal(after, before) {
		t.Fatalf("pending %v after the peek, was %v", after, before)
	}
	pr, err := telegram.UpdateList.Invoke(ctx, []byte(`{"chat_id":`+strconv.Itoa(fakes.TelegramAlice)+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if a, b := sg.(telegram.Updates), pr.(telegram.Updates); len(a.Items) != 1 || len(b.Items) != 1 || a.Items[0].UpdateID == b.Items[0].UpdateID {
		t.Errorf("supergroup %+v, private %+v", a, b)
	}
	for _, r := range env.Requests(fakes.HostTelegram) {
		if strings.Contains(r.Query, "offset") {
			t.Errorf("a peek sent an offset: %s", r.Query)
		}
	}
}

// FuzzOps runs every op with an untrusted input and an untrusted service answer: nothing panics, every request op
// code builds passes kit.Prepare, a read sends only GETs, and every error is a kit error class or code.
func FuzzOps(f *testing.F) {
	f.Add(uint8(0), `{}`, 200, okResult(`{"id":7000000001,"is_bot":true,"first_name":"K","username":"kelso_test_bot"}`))
	f.Add(uint8(1), `{"chat_id":501}`, 200, okResult(`{"id":501,"type":"private","first_name":"A"}`))
	f.Add(uint8(2), `{"chat_id":-4001}`, 200, okResult(`[{"status":"creator","user":{"id":1,"first_name":"x"}},{"user":null}]`))
	f.Add(uint8(3), `{"chat_id":5,"limit":3}`, 200, okResult(`[{"update_id":1,"message":{"message_id":1,"date":1,"chat":{"id":5,"type":"private"}}},{"update_id":"x"}]`))
	f.Add(uint8(4), writeInputs["telegram.message.send"], 200, okResult(sentMessage))
	f.Add(uint8(5), writeInputs["telegram.message.reply"], 400, `{"ok":false,"description":"Bad Request: message to be replied not found"}`)
	f.Add(uint8(6), writeInputs["telegram.message.update"], 400, `{"ok":false,"description":"Bad Request: message is not modified"}`)
	f.Add(uint8(7), writeInputs["telegram.message.react"], 200, okResult(`true`))
	f.Add(uint8(7), `{"chat_id":1,"message_id":1,"emoji":"❤️"}`, 200, okResult(`false`))
	m := loadManifest(f)
	ops := telegram.Ops()
	f.Fuzz(func(t *testing.T, which uint8, input string, status int, body string) {
		op := ops[int(which)%len(ops)]
		d := op.Definition()
		var mo manifest.Op
		for _, o := range m.Ops {
			if o.ID == d.ID {
				mo = o
			}
		}
		if status < 100 || status > 599 {
			status = 200
		}
		ctx := newStub(t, m, d.ID, func(*kit.Prepared) *kit.Response { return jsonResp(status, body) })
		_, _ = op.Describe(ctx, json.RawMessage(input))
		if mo.Kind == manifest.KindWrite {
			_, _ = op.RenderPreview(ctx, json.RawMessage(input))
		}
		_, err := op.Invoke(ctx, json.RawMessage(input))
		if len(ctx.bad) > 0 {
			t.Fatalf("%s built refused requests %v for %q", d.ID, ctx.bad, input)
		}
		for _, p := range ctx.sent {
			if mo.Kind == manifest.KindRead && p.Method != "GET" {
				t.Fatalf("read %s sent %s %s", d.ID, p.Method, p.Path)
			}
		}
		if err != nil {
			var se *kit.Error
			var ce *kit.CallError
			if !errorsAs(err, &se) && !errorsAs(err, &ce) {
				t.Fatalf("%s: unclassified error %T %v", d.ID, err, err)
			}
		}
	})
}

// TestEditOwnershipCheck: the edit reads the chat, and in a channel the bot's rights, before writing; it refuses
// when the bot may edit others' posts (also when an administrator answer omits the right), asks getMe for the bot's
// id when the connection has no account yet, and never sends the edit when a read fails or names another chat or
// user.
func TestEditOwnershipCheck(t *testing.T) {
	m := loadManifest(t)
	channel := okResult(`{"id":-1001000000042,"type":"channel","title":"News"}`)
	member := func(body string) string {
		return okResult(`{"user":{"id":7000000001,"is_bot":true,"first_name":"K"},` + body + `}`)
	}
	tests := []struct {
		name    string
		account string
		answers map[string]string // path → body (200)
		edits   bool              // the edit is sent
		class   kit.ErrorClass
		code    problem.Code
	}{
		{"supergroup", "7000000001", map[string]string{"/getChat": okResult(`{"id":-1001000000042,"type":"supergroup"}`)}, true, "", ""},
		{"channel without the right", "7000000001", map[string]string{"/getChat": channel,
			"/getChatMember": member(`"status":"administrator","can_post_messages":true,"can_edit_messages":false`)}, true, "", ""},
		{"channel with the right", "7000000001", map[string]string{"/getChat": channel,
			"/getChatMember": member(`"status":"administrator","can_edit_messages":true`)}, false, "", problem.InvalidInput},
		{"administrator without the field", "7000000001", map[string]string{"/getChat": channel,
			"/getChatMember": member(`"status":"administrator"`)}, false, "", problem.InvalidInput},
		{"creator", "7000000001", map[string]string{"/getChat": channel, "/getChatMember": member(`"status":"creator"`)}, false, "", problem.InvalidInput},
		{"no account: getMe", "", map[string]string{"/getChat": channel, "/getMe": okResult(`{"id":7000000001,"is_bot":true,"first_name":"K"}`),
			"/getChatMember": member(`"status":"administrator","can_edit_messages":false`)}, true, "", ""},
		{"member answer for another user", "7000000001", map[string]string{"/getChat": channel,
			"/getChatMember": okResult(`{"user":{"id":5,"first_name":"x"},"status":"member"}`)}, false, "", problem.UpstreamError},
		{"chat answer for another chat", "7000000001", map[string]string{"/getChat": okResult(`{"id":-1001000000555,"type":"supergroup"}`)}, false, "", problem.UpstreamError},
		{"chat not found", "7000000001", map[string]string{}, false, kit.ErrNotFound, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := newStub(t, m, "telegram.message.update", func(p *kit.Prepared) *kit.Response {
				if p.Path == "/editMessageText" {
					return jsonResp(200, okResult(strings.Replace(sentMessage, `"text":"On it."`, `"text":"Fixed."`, 1)))
				}
				if b, ok := tt.answers[p.Path]; ok {
					return jsonResp(200, b)
				}
				return nil
			})
			ctx.account = tt.account
			in := `{"chat_id":-1001000000042,"message_id":44,"text":"Fixed."}`
			_, err := telegram.MessageUpdate.Invoke(ctx, []byte(in))
			edited := false
			for _, p := range ctx.sent {
				edited = edited || p.Path == "/editMessageText"
			}
			if edited != tt.edits || len(ctx.bad) > 0 {
				t.Fatalf("edit sent %v, refused requests %v, err %v", edited, ctx.bad, err)
			}
			var ke *kit.Error
			var ce *kit.CallError
			switch {
			case tt.edits:
				if err != nil {
					t.Fatal(err)
				}
			case tt.class != "":
				if !errorsAs(err, &ke) || ke.Class != tt.class {
					t.Fatalf("got %v, want %s", err, tt.class)
				}
			case !errorsAs(err, &ce) || ce.Code != tt.code:
				t.Fatalf("got %v, want %s", err, tt.code)
			}
		})
	}
}

// TestHasStartLink: links that start a bot, a mini app or a group with a payload are refused, in any spelling
// Telegram links; plain links to a chat or a bot, and look-alike hosts, are not.
func TestHasStartLink(t *testing.T) {
	yes := []string{"t.me/other_bot?start=pay", "https://t.me/other_bot?start=x", "T.ME/x?Start=1", "see telegram.me/b?startgroup=a",
		"telegram.dog/b?startapp=z", "t.me/b?x=1&start=2", "t.me/b?startattach", "tg://resolve?domain=b&start=x", "TG://msg?text=hi",
		"(t.me/b?startchannel=1)"}
	no := []string{"t.me/widgets_team", "https://t.me/kelso_news/30", "t.me/b?text=start", "chat.me/b?start=1", "example.org/?start=1",
		"t.me/b startup", "notg://x", "t.me/b?restart=1"}
	for _, s := range yes {
		if !telegram.HasStartLink(s) {
			t.Errorf("HasStartLink(%q) = false", s)
		}
	}
	for _, s := range no {
		if telegram.HasStartLink(s) {
			t.Errorf("HasStartLink(%q) = true", s)
		}
	}
	ctx := newStub(t, loadManifest(t), "telegram.message.send", nil)
	if _, err := telegram.MessageSend.Invoke(ctx, []byte(`{"chat_id":-4001,"text":"Try t.me/other_bot?start=abc"}`)); err == nil || len(ctx.sent) != 0 {
		t.Errorf("a start link was sent: %v", err)
	}
}

// newFakeCtx is a conformance Ctx for one op against the Telegram fake, with the test bot's token.
func newFakeCtx(t *testing.T, env *fakes.Env, opID string) *conformance.Ctx {
	t.Helper()
	m := loadManifest(t)
	for _, o := range m.Ops {
		if o.ID == opID {
			return conformance.NewCtx(t.Context(), m, o, connection,
				&conformance.Backend{Client: env.Client(), Credential: fakes.TelegramBotToken}, env.Clock.Now())
		}
	}
	t.Fatalf("no manifest op %s", opID)
	return nil
}
