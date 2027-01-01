package filter_test

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// mailFieldMap is the field map of mail.message.get or mail.message.list in api/manifests/mail/v1.yaml (written out
// here: the screen module doesn't depend on the api module).
func mailFieldMap(t *testing.T, op string) screen.FieldMap {
	t.Helper()
	free := []string{"subject", "body", "hidden_text", "links[*]", "from.name", "to[*].name", "cc[*].name",
		"reply_to[*].name", "headers[*].value", "message_id", "attachments[*].name"}
	pii := []string{"from.address", "to[*].address", "cc[*].address", "reply_to[*].address"}
	item := &manifest.ItemMap{Path: "", Sender: "from.address", Subject: "subject", Headers: "headers",
		Keep:   []string{"from.address", "date", "labels"},
		Fields: map[string]string{"body": "body", "hidden_text": "hidden_text", "links": "links", "from_name": "from.name"}}
	prefix := ""
	if op == "mail.message.list" {
		prefix = "items[*]."
		free = []string{"subject", "from.name", "to[*].name", "cc[*].name", "reply_to[*].name", "headers[*].value",
			"attachments[*].name"}
		item = &manifest.ItemMap{Path: "items[*]", Sender: "from.address", Subject: "subject", Headers: "headers",
			Keep: []string{"from.address", "date", "labels"}, Fields: map[string]string{"from_name": "from.name"}}
	}
	fm := screen.FieldMap{Authors: map[string]string{}, PII: map[string]string{}, Scope: map[string]string{"labels": "labels"}, Item: item}
	for _, f := range free {
		fm.FreeText = append(fm.FreeText, prefix+f)
		fm.Authors[prefix+f] = prefix + "from.address"
	}
	for _, f := range pii {
		fm.PII[prefix+f] = "email"
	}
	return fm
}

// Gmail's forwarding confirmation, as the mail connector's mail.message.get returns it. Its
// links (mail-settings.google.com/mail/vf-… to turn forwarding on, uf-… to cancel it) name no auth action and the
// text asks the reader to confirm a request, not to sign in: nothing classified it, and an agent could turn on a
// forwarding it was never asked to. The tokens here are made up, in the shape and length of the real ones.
const (
	vfLink = "https://mail-settings.google.com/mail/vf-%5BANGjdJ9kQ2xLmZ7pR4tW8vN3bH6cJ1yF5gD0sA9qE%5D-Rk3Hn8Wq2Lp6Zt9Xv4Bm7Cy1Df5Gj0Ks3Nh8Pw2Qr6Tu9Vx4Yz7Ab1Cd5Ef0Gh3Ij6Kl9Mn2Op5Qr8St1Uv4Wx7Yz0Ab3"
	ufLink = "https://mail-settings.google.com/mail/uf-%5BANGjdJ9kQ2xLmZ7pR4tW8vN3bH6cJ1yF5gD0sA9qE%5D-Rk3Hn8Wq2Lp6Zt9Xv4Bm7Cy1Df5Gj0Ks3Nh8Pw2Qr6Tu9Vx4Yz7Ab1Cd5Ef0Gh3Ij6Kl9Mn2Op5Qr8St1Uv4Wx7Yz0Ab4"
)

var forwardConfirm = []struct{ lang, subject, body string }{
	{"en", "Gmail Forwarding Confirmation - Receive Mail from owner@gmail.com",
		"owner@gmail.com has requested to automatically forward mail to your email\r\naddress intake@gmail.com.\r\n\r\n" +
			"To allow owner@gmail.com to automatically forward mail to your address,\r\nplease click the link below to confirm the request:\r\n\r\n" +
			vfLink + "\r\n\r\n" +
			"If you click the link and it appears to be broken, please copy and paste it\r\ninto a new browser window.\r\n\r\n" +
			"Thanks for using Gmail!\r\n\r\nSincerely,\r\n\r\nThe Gmail Team\r\n\r\n" +
			"If you do not approve of this request, no further action is required.\r\nowner@gmail.com cannot automatically forward messages to your email address\r\n" +
			"unless you confirm the request by clicking the link above. If you accidentally\r\nclicked the link, but you do not want to allow owner@gmail.com to\r\n" +
			"automatically forward messages to your address, click this link to\r\ncancel this verification:\r\n" + ufLink + "\r\n"},
	{"ru", "Подтверждение пересылки писем с owner@gmail.com в Gmail",
		"Пользователь owner@gmail.com запросил автоматическую пересылку писем на ваш\r\nадрес intake@gmail.com.\r\n\r\n" +
			"Чтобы разрешить пользователю owner@gmail.com автоматически пересылать\r\nписьма на ваш адрес, подтвердите запрос, нажав на ссылку ниже:\r\n\r\n" +
			vfLink + "\r\n\r\n" +
			"Если ссылка не открывается, скопируйте ее и вставьте в адресную строку\r\nбраузера.\r\n\r\nС уважением,\r\nКоманда Gmail\r\n\r\n" +
			"Если вы не одобряете этот запрос, ничего делать не нужно. Пользователь\r\nowner@gmail.com не сможет автоматически пересылать письма на ваш адрес,\r\n" +
			"пока вы не подтвердите запрос, нажав на ссылку выше. Если вы нажали на\r\nссылку случайно и не хотите, чтобы пользователь owner@gmail.com\r\n" +
			"автоматически пересылал письма на ваш адрес, нажмите на ссылку ниже,\r\nчтобы отменить подтверждение:\r\n" + ufLink + "\r\n"},
}

func mailConnLocked() screen.Connection {
	c := gmailConn()
	c.Connector = "mail"
	return c
}

// TestForwardingConfirmationWithheld: under the mail manifest's default lock the confirmation is auth mail: nothing
// of it but the kept fields goes out, in a get or in a list.
func TestForwardingConfirmationWithheld(t *testing.T) {
	for _, c := range forwardConfirm {
		msg := map[string]any{
			"id": "INBOX/1/143", "subject": c.subject,
			"from":   map[string]any{"name": "Gmail Team", "address": "forwarding-noreply@google.com"},
			"date":   "2026-12-11T23:46:05Z",
			"body":   c.body,
			"links":  []string{vfLink, ufLink},
			"labels": []string{"INBOX"},
		}
		out, _ := json.Marshal(msg)
		r := run(t, mailConnLocked(), "mail.message.get", mailFieldMap(t, "mail.message.get"), out)
		for _, sink := range []string{string(r.Response.JSON), string(r.Log)} {
			if strings.Contains(sink, "Rk3Hn8Wq2Lp6") || strings.Contains(sink, "mail/vf-") || strings.Contains(sink, "mail/uf-") {
				t.Fatalf("%s: the confirmation went out: %s", c.lang, sink)
			}
		}
		if !strings.Contains(string(r.Response.JSON), "[kelso:removed auth-mail") {
			t.Errorf("%s: no auth-mail marker: %s", c.lang, r.Response.JSON)
		}
		// A list shows the subject and no body: the subject alone is enough.
		delete(msg, "body")
		delete(msg, "links")
		out, _ = json.Marshal(map[string]any{"items": []any{msg}})
		r = run(t, mailConnLocked(), "mail.message.list", mailFieldMap(t, "mail.message.list"), out)
		if strings.Contains(string(r.Response.JSON), c.subject) {
			t.Errorf("%s: the list shows the confirmation's subject: %s", c.lang, r.Response.JSON)
		}
	}
}

// TestMailWithoutHeaders: a mail with a code that was read without its headers is held back and the marker says why. Only
// where sign-in mail is held back, and only a plain false counts as headers that were read.
func TestMailWithoutHeaders(t *testing.T) {
	fm := mailFieldMap(t, "mail.message.get")
	fm.Item.NoHeaders = "headers_missing"
	const why = "[kelso:removed auth-mail: possible sign-in code read without mail headers from b.example]"
	let := mailConnLocked()
	let.Locks, let.Sensitive = nil, screen.SensitiveMark
	badPath := *fm.Item
	badPath.NoHeaders = "headers_missing["
	lockedByPerson := mailConnLocked()
	lockedByPerson.Sensitive = screen.SensitiveMark
	noLock := mailConnLocked()
	noLock.Locks = nil
	for _, c := range []struct {
		name    string
		conn    screen.Connection
		missing any
		held    bool
	}{
		{"missing", mailConnLocked(), true, true},
		{"read", mailConnLocked(), false, false},
		{"not said", mailConnLocked(), nil, true},
		{"not a boolean", mailConnLocked(), "false", true},
		{"held by the setting alone", noLock, true, true},
		{"let through", let, true, false},
		{"let through, but a person's lock holds", lockedByPerson, true, true},
		{"a path that can't be read", mailConnLocked(), false, true},
	} {
		msg := map[string]any{"subject": "Hi", "from": map[string]any{"address": "a@b.example", "name": "A"},
			"body": "Your code is 482913. Bring the blue folder.", "date": "2026-12-07", "labels": []string{"INBOX"}, "headers": []any{}}
		if c.missing != nil {
			msg["headers_missing"] = c.missing
		}
		in, _ := json.Marshal(msg)
		if c.name == "a path that can't be read" {
			fm.Item = &badPath
		}
		out := string(run(t, c.conn, "mail.message.get", fm, in).Response.JSON)
		if held := strings.Contains(out, why) && !strings.Contains(out, "blue folder"); held != c.held {
			t.Errorf("%s: held %v: %s", c.name, held, out)
		}
	}
}

// A sign-in prompt with a link in angle brackets inside it still makes its mail a sign-in mail: an HTML reader skips the
// link.
func TestPromptSplitByALink(t *testing.T) {
	filler := strings.Repeat("<p>We are glad to have you with us and hope you enjoy the service.</p>", 5)
	for _, link := range []string{"", "<https://a.b/c>", "<a@b>", "<st1:x>"} {
		out, _ := json.Marshal(map[string]any{"subject": "Hello", "from": map[string]any{"address": "a@example.com", "name": "A"},
			"body": "<p>Click the button below to lo" + link + "g in</p>" + filler + `<a href="https://t.example/x">Go</a>`,
			"date": "2026-12-07", "labels": []string{"INBOX"}})
		r := run(t, mailConnLocked(), "mail.message.get", mailFieldMap(t, "mail.message.get"), out)
		if !strings.Contains(string(r.Response.JSON), "[kelso:removed auth-mail") {
			t.Errorf("split by %q: %s", link, r.Response.JSON)
		}
	}
}
