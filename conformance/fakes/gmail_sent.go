package fakes

import (
	"encoding/base64"
	"io"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// Sent mail. As Gmail does, a message the API sends (messages.send, its upload form, drafts.send) is stored in the
// mailbox with the SENT label, in the request's threadId (or a thread of its own), with a messageAdded history
// record, so it can be read, searched, watched (a SENT watch) and answered. Gmail adds a Message-ID, a Date and a
// From to a message sent without them; so does the fake, and the stored message is the raw message with them.

// deliver records a raw message sent through the API and stores it in the mailbox; it returns its id and thread id.
func (g *Gmail) deliver(raw, threadID string) (id, thread string) {
	g.mu.Lock()
	g.sent = append(g.sent, raw)
	id = "sent" + strconv.Itoa(len(g.sent))
	g.mu.Unlock()
	thread = threadID
	if thread == "" {
		thread = id
	}
	at := g.now().UTC()
	get := func(name string) string { return gmailHeaderValue(gmailRawHeaders(raw), name) }
	var added string
	if get("Message-ID") == "" {
		added += "Message-ID: <" + id + "." + strconv.FormatInt(at.UnixNano(), 36) + "@mail.gmail.com>\r\n"
	}
	if get("Date") == "" {
		added += "Date: " + at.Format(time.RFC1123Z) + "\r\n"
	}
	if get("From") == "" {
		added += "From: " + GmailAddress + "\r\n"
	}
	raw = added + raw
	m := GmailMessage{ID: id, Thread: thread, Labels: []string{"SENT"}, Received: at, Raw: raw,
		From: get("From"), To: get("To"), Cc: get("Cc"), ReplyTo: get("Reply-To"), Subject: get("Subject"),
		Date: get("Date"), MessageID: get("Message-ID"), InReplyTo: get("In-Reply-To"), References: strings.Fields(get("References"))}
	if p, ok := gmailFullPayload(raw, id); ok {
		m.Body = gmailPayloadText(p)
	}
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.added = append(s.added, m)
	s.record(gmailHistoryRec{MsgID: m.ID, ThreadID: m.ThreadID(), Labels: m.Labels, Kind: "messagesAdded"})
	return id, thread
}

// gmailRawHeaders returns the header fields of a raw RFC 5322 message in their order, folded lines unfolded, values
// as written (encoded words not decoded, as Gmail serves them).
func gmailRawHeaders(raw string) []map[string]string {
	var hs []map[string]string
	for line := range strings.Lines(raw) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && len(hs) > 0 {
			hs[len(hs)-1]["value"] += " " + strings.TrimSpace(line)
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		hs = append(hs, map[string]string{"name": textproto.TrimString(name), "value": strings.TrimSpace(value)})
	}
	return hs
}

// gmailHeaderValue returns the first value of a header (name case ignored), or "".
func gmailHeaderValue(hs []map[string]string, name string) string {
	for _, h := range hs {
		if strings.EqualFold(h["name"], name) {
			return h["value"]
		}
	}
	return ""
}

// gmailPayloadText returns the first text/plain part of a full-format payload, decoded, or "".
func gmailPayloadText(p map[string]any) string {
	if parts, ok := p["parts"].([]map[string]any); ok {
		for _, c := range parts {
			if t := gmailPayloadText(c); t != "" {
				return t
			}
		}
		return ""
	}
	if p["mimeType"] != "text/plain" || p["filename"] != "" {
		return ""
	}
	body, _ := p["body"].(map[string]any)
	data, _ := body["data"].(string)
	b, err := base64.URLEncoding.DecodeString(data)
	if err != nil {
		return ""
	}
	return string(b)
}

// gmailRawAttachment returns the bytes of a part with a file name of a raw message whose id is msgID.
func gmailRawAttachment(raw, msgID, part string) ([]byte, bool) {
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		return nil, false
	}
	files := map[string][]byte{}
	body, err := io.ReadAll(m.Body)
	if err != nil {
		return nil, false
	}
	if _, ok := gmailPart(textproto.MIMEHeader(m.Header), body, "", msgID, files, 0); !ok {
		return nil, false
	}
	b, ok := files[part]
	return b, ok
}
