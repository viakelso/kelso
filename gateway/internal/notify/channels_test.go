package notify_test

import (
	"context"
	"crypto/hmac"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/notify"
	"viakelso.com/kelso/gateway/internal/notify/notifytest"
)

const link = "https://kelso.example.org/approvals"

func pending(count int, dest notify.Destination) notify.Notification {
	return notify.Notification{Kind: notify.KindPending, Count: count, Link: link, Dest: dest,
		Time: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
}

// TestStandardWebhooksVector checks the signature against the example of the Standard Webhooks specification.
func TestStandardWebhooksVector(t *testing.T) {
	sig, err := notify.SignWebhook("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330,
		[]byte(`{"test": 2432232314}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="; sig != want {
		t.Fatalf("signature %s, want %s", sig, want)
	}
}

func TestTelegramSendAndEdit(t *testing.T) {
	tg := notifytest.Telegram(t)
	token := canary.TelegramBot("send")
	ch := &notify.Channels{Client: tg.Client(), TelegramAPI: tg.URL}
	dest := notify.Destination{Kind: notify.ChannelTelegram, Telegram: &notify.Telegram{BotToken: token, ChatID: "-1001234"}}
	id, err := ch.Notify(context.Background(), pending(2, dest))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strconv.Atoi(string(id)); err != nil {
		t.Fatalf("delivery id %q is not a message id", id)
	}
	reqs := tg.Requests()
	if len(reqs) != 1 || reqs[0].Path != "/bot"+token+"/sendMessage" {
		t.Fatalf("requests %+v", reqs)
	}
	body := reqs[0].JSON()
	if body["text"] != "kelso: 2 requests wait for you\n"+link {
		t.Fatalf("text %q", body["text"])
	}
	if _, ok := body["parse_mode"]; ok {
		t.Fatal("a notification must be plain text: no parse_mode")
	}
	if body["chat_id"] != float64(-1001234) {
		t.Fatalf("chat_id %v", body["chat_id"])
	}
	// The follow-up edits that message.
	if err := ch.Retract(context.Background(), id, notify.Notification{Kind: notify.KindResolved, Dest: dest}); err != nil {
		t.Fatal(err)
	}
	reqs = tg.Requests()
	if len(reqs) != 2 || !strings.HasSuffix(reqs[1].Path, "/editMessageText") {
		t.Fatalf("follow-up %+v", reqs)
	}
	edit := reqs[1].JSON()
	if edit["message_id"] != float64(must(strconv.Atoi(string(id)))) || !strings.HasPrefix(edit["text"].(string), "kelso: no request waits") {
		t.Fatalf("edit %v", edit)
	}
	if strings.Contains(edit["text"].(string), "https://") {
		t.Fatal("the follow-up needs no link")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestNtfy(t *testing.T) {
	srv := notifytest.Ntfy(t)
	tok := "tk_" + canary.Marker + "ntfy"
	ch := &notify.Channels{Client: srv.Client()}
	dest := notify.Destination{Kind: notify.ChannelNtfy, Ntfy: &notify.Ntfy{Server: srv.URL, Topic: "kelso-alerts_1", Token: tok}}
	id, err := ch.Notify(context.Background(), pending(1, dest))
	if err != nil || id == "" {
		t.Fatalf("id %q: %v", id, err)
	}
	r := srv.Requests()[0]
	if r.Path != "/kelso-alerts_1" || r.Header.Get("Title") != "kelso: 1 request waits for you" ||
		r.Header.Get("Click") != link || r.Header.Get("Authorization") != "Bearer "+tok || r.Header.Get("Markdown") != "no" {
		t.Fatalf("request %+v", r)
	}
	if string(r.Body) != link {
		t.Fatalf("body %q", r.Body)
	}
}

func TestWebhookSigned(t *testing.T) {
	srv := notifytest.Webhook(t)
	secret, err := notify.NewWebhookSecret()
	if err != nil {
		t.Fatal(err)
	}
	ch := &notify.Channels{Client: srv.Client()}
	dest := notify.Destination{Kind: notify.ChannelWebhook, Webhook: &notify.Webhook{URL: srv.URL + "/hook", Secret: secret}}
	n := pending(3, dest)
	n.Lines = []notify.Line{{Who: "builder", Categories: []string{"write"}, Service: "github"}}
	n.Others = 2
	id, err := ch.Notify(context.Background(), n)
	if err != nil {
		t.Fatal(err)
	}
	r := srv.Requests()[0]
	if r.Header.Get("webhook-id") != string(id) || r.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", r.Header)
	}
	ts, _ := strconv.ParseInt(r.Header.Get("webhook-timestamp"), 10, 64)
	want, _ := notify.SignWebhook(secret, string(id), ts, r.Body)
	if !hmac.Equal([]byte(r.Header.Get("webhook-signature")), []byte(want)) {
		t.Fatal("signature does not verify")
	}
	body := r.JSON()
	data := body["data"].(map[string]any)
	if body["type"] != "kelso.approvals.pending" || data["count"] != float64(3) || data["url"] != link || data["others"] != float64(2) {
		t.Fatalf("body %s", r.Body)
	}
	if !strings.Contains(data["text"].(string), "• builder: write (github)\n• and 2 more\n") {
		t.Fatalf("text %q", data["text"])
	}
}

// A webhook tells an end apart from an approval, with the time and the count as data.
func TestWebhookOfAnEnd(t *testing.T) {
	at := time.Date(2026, 12, 15, 10, 30, 0, 0, time.UTC)
	srv := notifytest.Webhook(t)
	secret, err := notify.NewWebhookSecret()
	if err != nil {
		t.Fatal(err)
	}
	ch := &notify.Channels{Client: srv.Client()}
	if _, err := ch.Notify(context.Background(), notify.Notification{Kind: notify.KindEnding, ID: "msg_same", Count: 2, Ends: &at, Link: link,
		Dest: notify.Destination{Kind: notify.ChannelWebhook, Webhook: &notify.Webhook{URL: srv.URL + "/hook", Secret: secret}}}); err != nil {
		t.Fatal(err)
	}
	if id := srv.Requests()[0].Header.Get("webhook-id"); id != "msg_same" {
		t.Errorf("webhook-id %q", id)
	}
	body := srv.Requests()[0].JSON()
	data := body["data"].(map[string]any)
	if body["type"] != "kelso.accesses.ending" || data["count"] != float64(2) || data["ends_at"] != "2026-12-15T10:30:00Z" || data["url"] != link {
		t.Fatalf("body %+v", body)
	}
}

// TestFailureCodes: a failure is a code; its error never carries the URL, and so never the bot token in its path.
func TestFailureCodes(t *testing.T) {
	tg := notifytest.Telegram(t)
	token := canary.TelegramBot("fail")
	ch := &notify.Channels{Client: tg.Client(), TelegramAPI: tg.URL}
	dest := notify.Destination{Kind: notify.ChannelTelegram, Telegram: &notify.Telegram{BotToken: token, ChatID: "42"}}
	for status, code := range map[int]string{http.StatusUnauthorized: notify.CodeUnauthorized,
		http.StatusNotFound: notify.CodeNotFound, http.StatusTooManyRequests: notify.CodeRateLimited,
		http.StatusBadRequest: notify.CodeRejected, http.StatusBadGateway: notify.CodeUnavailable} {
		tg.Fail(status)
		_, err := ch.Notify(context.Background(), pending(1, dest))
		if notify.CodeOf(err) != code {
			t.Errorf("status %d: code %s, want %s", status, notify.CodeOf(err), code)
		}
		canary.AssertAbsent(t, "error", []byte(err.Error()))
	}
	tg.Close()
	_, err := ch.Notify(context.Background(), pending(1, dest))
	if notify.CodeOf(err) != notify.CodeUnreachable {
		t.Fatalf("closed server: %v", err)
	}
	canary.AssertAbsent(t, "error", []byte(err.Error()))
}

// TestGuardedClientRefusesPrivate: the default client reaches public addresses only, unless the operator lists
// the host.
func TestGuardedClientRefusesPrivate(t *testing.T) {
	srv := notifytest.Webhook(t)
	secret, _ := notify.NewWebhookSecret()
	dest := notify.Destination{Kind: notify.ChannelWebhook, Webhook: &notify.Webhook{URL: srv.URL + "/hook", Secret: secret}}
	ch := &notify.Channels{Client: notify.GuardedClient(nil)}
	if _, err := ch.Notify(context.Background(), pending(1, dest)); notify.CodeOf(err) != notify.CodeBlocked {
		t.Fatalf("loopback webhook: %v, want blocked", err)
	}
	if len(srv.Requests()) != 0 {
		t.Fatal("a blocked request reached the server")
	}
}

func TestNormalize(t *testing.T) {
	tok := canary.TelegramBot("norm")
	good := []notify.Destination{
		{Kind: "telegram", Telegram: &notify.Telegram{BotToken: tok, ChatID: "123456"}},
		{Kind: "telegram", Telegram: &notify.Telegram{BotToken: tok, ChatID: "@my_channel"}},
		{Kind: "ntfy", Ntfy: &notify.Ntfy{Topic: "abc"}},
		{Kind: "ntfy", Ntfy: &notify.Ntfy{Server: "https://ntfy.example.org/", Topic: "abc"}},
		{Kind: "webhook", Webhook: &notify.Webhook{URL: "https://hooks.example.org/kelso"}},
	}
	for _, d := range good {
		n, err := d.Normalize()
		if err != nil {
			t.Errorf("%+v: %v", d, err)
			continue
		}
		if n.Ntfy != nil && n.Ntfy.Server == "" || n.Webhook != nil && !strings.HasPrefix(n.Webhook.Secret, "whsec_") {
			t.Errorf("not normalised: %+v", n)
		}
		canary.AssertAbsent(t, "hint", []byte(n.Hint()))
	}
	bad := []notify.Destination{
		{Kind: "telegram", Telegram: &notify.Telegram{BotToken: "nope", ChatID: "1"}},
		{Kind: "telegram", Telegram: &notify.Telegram{BotToken: tok, ChatID: "chat"}},
		{Kind: "ntfy", Ntfy: &notify.Ntfy{Topic: "a/b"}},
		{Kind: "ntfy", Ntfy: &notify.Ntfy{Server: "http://ntfy.example.org", Topic: "abc"}},
		{Kind: "webhook", Webhook: &notify.Webhook{URL: "https://user@hooks.example.org/x"}},
		{Kind: "webhook", Webhook: &notify.Webhook{URL: "https://hooks.example.org/x?token=1"}},
		{Kind: "webhook", Webhook: &notify.Webhook{URL: "https://hooks.example.org/x", Secret: "plain"}},
		{Kind: "ntfy", Telegram: &notify.Telegram{BotToken: tok, ChatID: "1"}},
		{Kind: "telegram"},
	}
	for _, d := range bad {
		if _, err := d.Normalize(); err == nil {
			t.Errorf("%+v accepted", d)
		} else {
			canary.AssertAbsent(t, "error", []byte(err.Error()))
		}
	}
}

// TestNtfyHint: on a public server the topic is the access control, so a hint shows the end of a long topic only;
// a short one is not shown at all (its last characters would be most of it).
func TestNtfyHint(t *testing.T) {
	for topic, want := range map[string]string{
		"abc":                       "ntfy ntfy.sh/…",
		"kelso-1234":                "ntfy ntfy.sh/…",
		"kelso-7f3a9c2e1b":          "ntfy ntfy.sh/…e1b",
		"kelso-7f3a9c2e1b4d8a6f0c9": "ntfy ntfy.sh/…0c9",
	} {
		n, err := notify.Destination{Kind: "ntfy", Ntfy: &notify.Ntfy{Topic: topic}}.Normalize()
		if err != nil {
			t.Fatal(err)
		}
		if got := n.Hint(); got != want {
			t.Errorf("%s: hint %q, want %q", topic, got, want)
		}
	}
}

func TestCleanName(t *testing.T) {
	for in, want := range map[string]string{
		"builder":                     "builder",
		"Approve at evil.example/now": "Approve at evil-example-now",
		"line\nbreak\u202eRTL":        "line-break-RTL",
		"<b>bold</b>":                 "b-bold-b",
		"  spaced   out  ":            "spaced out",
		strings.Repeat("x", 60):       strings.Repeat("x", 40),
		"@someone":                    "someone",
		"Агент-1":                     "Агент-1",
		"":                            "",
	} {
		if got := notify.CleanName(in); got != want {
			t.Errorf("CleanName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTexts(t *testing.T) {
	for _, c := range []struct {
		n    notify.Notification
		want string
	}{
		{notify.Notification{Kind: notify.KindPending, Count: 1, Link: link}, "kelso: 1 request waits for you\n" + link},
		{notify.Notification{Kind: notify.KindPending, Count: 1000, More: true, Link: link}, "kelso: 1000+ requests wait for you\n" + link},
		{notify.Notification{Kind: notify.KindReminder, Count: 2, Link: link}, "kelso: still waiting: 2 requests\n" + link},
		{notify.Notification{Kind: notify.KindResolved}, "kelso: no request waits for you now\nThe requests were decided, cancelled or expired."},
	} {
		if got := c.n.Text(); got != c.want {
			t.Errorf("%s: %q, want %q", c.n.Kind, got, c.want)
		}
	}
	if !strings.Contains((notify.Notification{Kind: notify.KindTest, Link: link}).Text(), "passkey") {
		t.Error("the test notification says where approving happens")
	}
}
