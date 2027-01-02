package microsoft

import (
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// SignalHeaders are the headers a message projection lists under headers: the automation signals of the auth_mail item
// class (10 Item classes) and list headers. Other headers stay out of outputs.
var SignalHeaders = []string{"Auto-Submitted", "X-Auto-Response-Suppress", "List-Id", "List-Unsubscribe", "Precedence"}

// --- Graph wire shapes ---

type graphAddress struct {
	EmailAddress struct {
		Name    string `json:"name"`
		Address string `json:"address"`
	} `json:"emailAddress"`
}

type graphMessage struct {
	ID             string         `json:"id"`
	ConversationID string         `json:"conversationId"`
	FolderID       string         `json:"parentFolderId"`
	Subject        string         `json:"subject"`
	Preview        string         `json:"bodyPreview"`
	From           *graphAddress  `json:"from"`
	To             []graphAddress `json:"toRecipients"`
	Cc             []graphAddress `json:"ccRecipients"`
	ReplyTo        []graphAddress `json:"replyTo"`
	Received       string         `json:"receivedDateTime"`
	MessageID      string         `json:"internetMessageId"`
	IsRead         bool           `json:"isRead"`
	IsDraft        bool           `json:"isDraft"`
	Flag           struct {
		Status string `json:"flagStatus"`
	} `json:"flag"`
	Categories     []string `json:"categories"`
	HasAttachments bool     `json:"hasAttachments"`
	// Headers is nil when Graph left them out: a draft and mail that never travelled have none.
	Headers []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"internetMessageHeaders"`
	Body struct {
		ContentType string `json:"contentType"`
		Content     string `json:"content"`
	} `json:"body"`
}

// summaryFields are the properties a summary reads. Graph gives the headers only to a request that selects them.
const summaryFields = "id,conversationId,parentFolderId,subject,bodyPreview,from,toRecipients,ccRecipients,replyTo," +
	"receivedDateTime,internetMessageId,isRead,isDraft,flag,categories,hasAttachments,internetMessageHeaders"

// --- projections ---

// Header is one header of a message.
type Header struct {
	Name      string        `json:"name" doc:"Header name, one of the signal headers."`
	Value     string        `json:"value" doc:"Header value as the sender wrote it, on one line (screened free text)."`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// Mailbox is one address of a message. The display name is text the sender chose (screened as free text); only Address
// identifies anyone.
type Mailbox struct {
	Name    string `json:"name,omitempty" doc:"Display name as the sender wrote it; not proof of identity."`
	Address string `json:"address" doc:"The mail address, lower case; empty when Microsoft gives no valid one (then name holds what it gives)."`
	// NameShowsOtherAddress: the display name contains a mail address other than Address, a common spoofing trick.
	NameShowsOtherAddress bool          `json:"name_shows_other_address,omitempty" doc:"The display name shows a mail address that is not this mailbox's address: likely spoofing."`
	Truncated             kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// MessageSummary is a message as list, search and thread return it: metadata and the start of the text.
type MessageSummary struct {
	ID             string    `json:"id" doc:"Message id; it stays when the message moves to another folder."`
	ThreadID       string    `json:"thread_id" doc:"Conversation id; pass it to microsoft.thread.get."`
	FolderID       string    `json:"folder_id,omitempty" doc:"The folder the message is in, as microsoft.folder.list names it."`
	From           Mailbox   `json:"from" doc:"Sender."`
	To             []Mailbox `json:"to" doc:"Recipients."`
	Cc             []Mailbox `json:"cc,omitempty" doc:"Copy recipients."`
	ReplyTo        []Mailbox `json:"reply_to,omitempty" doc:"Where replies go, if not to the sender."`
	Subject        string    `json:"subject" doc:"Subject."`
	Date           string    `json:"date" doc:"When the mailbox received the message (RFC 3339, UTC); not the sender's Date header."`
	Unread         bool      `json:"unread" doc:"Not read yet."`
	Flagged        bool      `json:"flagged,omitempty" doc:"Flagged for follow-up."`
	Draft          bool      `json:"draft,omitempty" doc:"A draft: not sent."`
	Categories     []string  `json:"categories,omitempty" doc:"The categories the mailbox's owner gave the message."`
	Snippet        string    `json:"snippet" doc:"The start of the text, up to 255 characters."`
	HasAttachments bool      `json:"has_attachments,omitempty" doc:"The message has attachments; microsoft.message.get lists them. Images inside the text don't count."`
	Headers        []Header  `json:"headers" doc:"Automation and list headers present on the message (SignalHeaders)."`
	// HeadersMissing has no omitempty: the content filter takes only a plain false for "read with its headers" (no_headers).
	HeadersMissing bool `json:"headers_missing" doc:"Microsoft gave no mail headers for the message, as for a draft: headers, in_reply_to and references are unknown, not empty."`
	// Thread identity (RFC 5322 3.6.4), the sender's claim: each a valid <id@host>.
	MessageID  string        `json:"message_id,omitempty" doc:"The Message-ID header. The sender's claim."`
	InReplyTo  string        `json:"in_reply_to,omitempty" doc:"The In-Reply-To header: the message_id of the message this one answers. The sender's claim."`
	References []string      `json:"references,omitempty" doc:"The References header's message ids, root first; at most max_items (the root and the nearest). The sender's claim."`
	Truncated  kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// summarize projects what every message output shares.
func summarize(m *graphMessage, z sizes) MessageSummary {
	s := MessageSummary{ID: m.ID, ThreadID: m.ConversationID, Date: receivedAt(m.Received),
		Unread: !m.IsRead, Flagged: m.Flag.Status == "flagged", Draft: m.IsDraft, HasAttachments: m.HasAttachments,
		Snippet: oneLine(m.Preview), Headers: []Header{}, HeadersMissing: m.Headers == nil}
	if validID(m.FolderID) {
		s.FolderID = m.FolderID
	}
	if m.From != nil {
		s.From = mailboxOf(*m.From, z.chars)
	}
	s.Subject = cutText(oneLine(m.Subject), z.chars, "subject", &s.Truncated)
	s.To = mailboxes(m.To, z, "to", &s.Truncated)
	s.Cc = mailboxes(m.Cc, z, "cc", &s.Truncated)
	s.ReplyTo = mailboxes(m.ReplyTo, z, "reply_to", &s.Truncated)
	for i, c := range m.Categories {
		if i == z.items {
			s.Truncated.Cut("categories", len(m.Categories))
			break
		}
		s.Categories = append(s.Categories, oneLine(c))
	}
	if ids := kit.MailMessageIDs(m.MessageID, maxMessageID); len(ids) > 0 {
		s.MessageID = ids[0]
	}
	for _, h := range m.Headers {
		switch i := slices.IndexFunc(SignalHeaders, func(n string) bool { return strings.EqualFold(n, h.Name) }); {
		case i >= 0:
			hd := Header{Name: SignalHeaders[i]}
			hd.Value = cutText(oneLine(h.Value), z.chars, "value", &hd.Truncated)
			s.Headers = append(s.Headers, hd)
		case strings.EqualFold(h.Name, "In-Reply-To") && s.InReplyTo == "":
			if ids := kit.MailMessageIDs(h.Value, maxMessageID); len(ids) > 0 {
				s.InReplyTo = ids[0]
			}
		case strings.EqualFold(h.Name, "References") && s.References == nil:
			all := kit.MailMessageIDs(h.Value, maxMessageID)
			if s.References = kit.MailReferences(all, z.items); len(all) > len(s.References) {
				s.Truncated.Cut("references", len(all))
			}
		}
	}
	return s
}

// maxMessageID bounds a Message-ID (RFC 5322 2.1.1: a line has at most 998 characters).
const maxMessageID = 900

func mailboxes(as []graphAddress, z sizes, field string, t *kit.Truncated) []Mailbox {
	out := make([]Mailbox, 0, min(len(as), z.recipients))
	for i, a := range as {
		if i == z.recipients {
			t.Cut(field, len(as))
			break
		}
		out = append(out, mailboxOf(a, z.chars))
	}
	return out
}

// mailboxOf projects an address. Exchange can give an internal one (/O=EXCHANGELABS/…) instead of a mail address: it
// identifies nobody outside the directory, so it is shown as a name.
func mailboxOf(a graphAddress, chars int) Mailbox {
	m := Mailbox{Name: oneLine(a.EmailAddress.Name)}
	if addr := strings.TrimSpace(a.EmailAddress.Address); kit.CheckMailAddress(addr) == nil {
		m.Address = strings.ToLower(addr)
		m.NameShowsOtherAddress = kit.MailNameShowsOtherAddress(m.Name, m.Address) // before the cut
	} else if m.Name == "" {
		m.Name = oneLine(addr)
	}
	if strings.EqualFold(m.Name, m.Address) {
		m.Name = "" // Outlook repeats the address as the name when the sender gave none
	}
	m.Name = cutText(m.Name, chars, "name", &m.Truncated)
	return m
}

// receivedAt renders Graph's time as RFC 3339 in UTC, or "".
func receivedAt(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// oneLine makes a value safe to show: invalid UTF-8 is replaced, line breaks and other control characters become spaces.
func oneLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD")))
}

// cleanText normalises line ends, replaces control characters other than new line and tab with spaces and trims.
func cleanText(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\r\n", "\n"), "\r", "\n")
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029') {
			return ' '
		}
		return r
	}, s))
}

// cutText is s cut to n characters as field of an output, recording a cut in t with the text's length.
func cutText(s string, n int, field string, t *kit.Truncated) string {
	total := utf8.RuneCountInString(s)
	if total <= n {
		return s
	}
	t.Cut(field, total)
	return string([]rune(s)[:n])
}
