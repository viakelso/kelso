package fakes

import (
	"encoding/base64"
	"encoding/json"
	"html"
	"mime"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
)

// Sending mail and writing drafts by the tools of Google's Gmail MCP server.

// toolMail is what the tools take to compose a mail: plain addresses and a plain text.
type toolMail struct {
	To, Cc, Bcc                     []string
	Subject, Body                   string
	ReplyThreadID, ReplyToMessageID string
}

// toolLink is a web address in a text, which the tools lead through google.com.
var toolLink = regexp.MustCompile(`https?://[^\s<>"]*[^\s<>".,;:)]`)

// raw composes the mail as Google does: an HTML form next to the text, and the new draft of a reply in that form alone, with the
// quote after the end of the document. A mail that is sent has no reply headers, also in a conversation: answers is for drafts.
// ok is false for an address with a name, which the tools don't take.
func (m toolMail) raw(answers *GmailMessage, quote string, fresh bool) (raw string, ok bool) {
	var b strings.Builder
	for _, h := range []struct {
		name  string
		addrs []string
	}{{"To", m.To}, {"Cc", m.Cc}, {"Bcc", m.Bcc}} {
		for _, a := range h.addrs {
			if p, err := mail.ParseAddress(a); err != nil || p.Address != a {
				return "", false
			}
		}
		if len(h.addrs) > 0 {
			b.WriteString(h.name + ": " + strings.Join(h.addrs, ", ") + "\r\n")
		}
	}
	b.WriteString("Subject: " + mime.BEncoding.Encode("UTF-8", m.Subject) + "\r\n")
	if answers != nil {
		b.WriteString("In-Reply-To: " + answers.MessageID + "\r\nReferences: " + answers.MessageID + "\r\n")
	}
	text := toolLink.ReplaceAllStringFunc(m.Body, func(l string) string {
		return "https://www.google.com/url?q=" + strings.NewReplacer("%", "%25", "&", "%26", "=", "%3D", "+", "%2B", "#", "%23").Replace(l) +
			"&source=gmail&ust=1798980014028000&sa=E"
	})
	form := `<html><body><div dir="auto">` + strings.ReplaceAll(html.EscapeString(text), "\n", "<br/>") + `</div>`
	part := func(kind, s string) string {
		return "--b\r\nContent-Type: " + kind + "; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString([]byte(s)) + "\r\n"
	}
	b.WriteString("MIME-Version: 1.0\r\n")
	if fresh && quote != "" {
		b.WriteString("Content-Type: multipart/mixed; boundary=b\r\n\r\n" + part("text/html", form+"</body></html>"+quote))
	} else {
		b.WriteString("Content-Type: multipart/alternative; boundary=b\r\n\r\n" + part("text/plain", text) + part("text/html", form+quote+"</body></html>"))
	}
	b.WriteString("--b--\r\n")
	return b.String(), true
}

// toolQuote is what a reply draft gets below its text.
func toolQuote(m *GmailMessage) string {
	return `<br><div class="gmail_extra"><div>On Thu, Jan 15, 2026 09:30 AM, ` + html.EscapeString(m.From) + ` wrote:<br>` +
		`<blockquote class="gmail_quote" style="margin:0 0 0 .8ex;"><div>` + strings.ReplaceAll(html.EscapeString(m.Body), "\n", "<br>") + `</div></blockquote></div></div>`
}

var toolQuoteIn = regexp.MustCompile(`(?s)<br><div class="gmail_extra">.*</blockquote></div></div>`)

// newest is the last message of a conversation, nil when there is none.
func (g *Gmail) newest(thread string) *GmailMessage {
	var last *GmailMessage
	for _, m := range g.messages() {
		if m.ThreadID() == thread && (last == nil || !m.received().Before(last.received())) {
			last = &m
		}
	}
	return last
}

// toolSend sends a mail. Given a draft it sends that as it is now and ignores the rest.
func (g *Gmail) toolSend(draft string, m toolMail) json.RawMessage {
	if draft != "" {
		return toolError("the fake sends no draft by its id: kelso doesn't either")
	}
	if len(m.To)+len(m.Cc)+len(m.Bcc) == 0 {
		return toolError("At least one recipient is required.")
	}
	if m.ReplyThreadID != "" && g.newest(m.ReplyThreadID) == nil {
		return toolError("Requested entity was not found.")
	}
	raw, ok := m.raw(nil, "", false)
	if !ok {
		return toolError("Invalid email address.")
	}
	id, thread := g.deliver(raw, m.ReplyThreadID)
	return toolResult(map[string]any{"id": id, "threadId": thread})
}

// toolNewDraft saves a draft. To a reply Google adds the text of the message answered.
func (g *Gmail) toolNewDraft(m toolMail) json.RawMessage {
	var answers *GmailMessage
	thread, quote := "", ""
	if m.ReplyToMessageID != "" {
		to, ok := g.message(m.ReplyToMessageID)
		if !ok {
			return toolError("Requested entity was not found.")
		}
		answers, thread, quote = &to, to.ThreadID(), toolQuote(&to)
	}
	raw, ok := m.raw(answers, quote, true)
	if !ok {
		return toolError("Invalid email address.")
	}
	d, _ := g.newDraft(raw, thread).(map[string]any)
	msg, _ := d["message"].(map[string]any)
	return toolResult(map[string]any{"id": d["id"], "messageId": msg["id"], "threadId": msg["threadId"]})
}

// toolChangeDraft merges: what is empty stays as it was, and the draft stays in its conversation.
func (g *Gmail) toolChangeDraft(id string, m toolMail) json.RawMessage {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	_, d := s.findDraft(id)
	if d == nil {
		return toolError("The requested draft could not be found.")
	}
	was := d.toolWire("FULL_CONTENT")
	keep := func(now *[]string, field string) {
		if old, ok := was[field].([]string); ok && len(*now) == 0 {
			*now = old
		}
	}
	keep(&m.To, "toRecipients")
	keep(&m.Cc, "ccRecipients")
	keep(&m.Bcc, "bccRecipients")
	if m.Subject == "" {
		m.Subject, _ = was["subject"].(string)
	}
	if m.Body == "" {
		m.Body, _ = was["plaintextBody"].(string)
	}
	var answers *GmailMessage
	if ref := gmailHeaderValue(gmailRawHeaders(d.Raw), "In-Reply-To"); ref != "" {
		answers = &GmailMessage{MessageID: ref}
	}
	quote := ""
	if wire, ok := d.wire("full")["message"].(map[string]any); ok {
		if payload, ok := wire["payload"].(map[string]any); ok {
			quote = toolQuoteIn.FindString(gmailText(payload, "text/html"))
		}
	}
	raw, ok := m.raw(answers, quote, false)
	if !ok {
		return toolError("Invalid email address.")
	}
	s.draftSeq++
	d.MsgID, d.Raw = "md"+strconv.Itoa(5100+s.draftSeq), raw
	return toolResult(map[string]any{"id": d.ID, "messageId": d.MsgID, "threadId": d.ThreadID})
}
