package mail

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// Mailbox is one address of a From, To, Cc or Reply-To header. The display name is text the sender chose (screened
// as free text); only Address identifies anyone.
type Mailbox struct {
	Name    string `json:"name,omitempty" doc:"Display name as the sender wrote it; not proof of identity."`
	Address string `json:"address" doc:"The mail address, lower case; empty when the header holds no valid address."`
	// NameShowsOtherAddress: the display name contains a mail address other than Address, a common spoofing trick.
	NameShowsOtherAddress bool `json:"name_shows_other_address,omitempty" doc:"The display name shows a mail address that is not this mailbox's address: likely spoofing."`
	// Truncated: name past the connection's max_body_chars, with its length.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// Header is one signal header of a message (SignalHeaders).
type Header struct {
	Name  string `json:"name" doc:"Header name, one of the signal headers."`
	Value string `json:"value" doc:"Header value as the sender wrote it, on one line (screened free text)."`
	// Truncated: value past the connection's max_body_chars, with its length.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// Attachment is one attachment part of a message, from its structure.
type Attachment struct {
	Part string `json:"part" doc:"The part's section number (1, 1.2, …)."`
	Name string `json:"name" doc:"File name as the sender wrote it (screened free text)."`
	Type string `json:"type,omitempty" doc:"Declared media type, lower case."`
	Size int64  `json:"size" doc:"Size of the part as stored (before decoding its transfer encoding)."`
	// Encoding (1.6.0) is the part's transfer encoding, one of transferEncodings; the download bounds the decoded
	// size with it (decodedAtMost).
	Encoding string `json:"encoding,omitempty" doc:"The part's transfer encoding as stored: base64, quoted-printable, 7bit, 8bit or binary."`
	// Download is the download op and its arguments (32 Attachments).
	Download *kit.FileRef `json:"download,omitempty" doc:"The download op and arguments for this attachment."`
}

// SenderAuth is an intake message's original sender authentication, as the forwarder recorded it.
type SenderAuth = kit.MailSenderAuth

// MessageSummary is a message as list, search and thread return it: metadata, no text.
type MessageSummary struct {
	ID          string       `json:"id" doc:"The message ref, folder/uidvalidity/uid; pass it to mail.message.get."`
	Folder      string       `json:"folder" doc:"The folder the message is in."`
	From        Mailbox      `json:"from" doc:"Sender, as the From header claims it."`
	To          []Mailbox    `json:"to" doc:"Recipients."`
	Cc          []Mailbox    `json:"cc,omitempty" doc:"Copy recipients."`
	ReplyTo     []Mailbox    `json:"reply_to,omitempty" doc:"Where replies go, if not to the sender."`
	Subject     string       `json:"subject" doc:"Subject."`
	Date        string       `json:"date" doc:"When the server received the message (RFC 3339, UTC); not the sender's Date header."`
	Labels      []string     `json:"labels" doc:"The folder, then the message's flags and keywords (\\Seen, \\Flagged, …)."`
	Size        int64        `json:"size" doc:"The message's size in bytes."`
	Headers     []Header     `json:"headers" doc:"Automation and list headers present on the message (SignalHeaders)."`
	Attachments []Attachment `json:"attachments,omitempty" doc:"The message's attachment parts (name, type, size)."`
	// Intake connections only.
	Forwarded  string      `json:"forwarded,omitempty" doc:"Intake connections: verified when the message provably came through a forwarder, unverified otherwise."`
	SenderAuth *SenderAuth `json:"sender_auth,omitempty" doc:"Intake connections: the original sender's DKIM, SPF and DMARC results as the forwarder recorded them (source arc), or source unknown."`
	// Thread identity (RFC 5322 3.6.4), the sender's claim: msg-ids read from the headers, each a valid <id@host>.
	MessageID  string   `json:"message_id,omitempty" doc:"The Message-ID header; pass it as in_reply_to to reply. The sender's claim."`
	InReplyTo  string   `json:"in_reply_to,omitempty" doc:"The In-Reply-To header: the message_id of the message this one answers. The sender's claim."`
	References []string `json:"references,omitempty" doc:"The References header's message ids, root first; at most max_items (the root and the nearest); pass them as references, with message_id as in_reply_to, to reply. The sender's claim."`
	// Truncated names what a bound cut: to, cc and reply_to at max_recipients, references at max_items,
	// attachments at 100; on mail.message.get also body and hidden_text at max_body_chars, links at 100.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// Message is one message with its text.
type Message struct {
	MessageSummary
	Body          string   `json:"body,omitempty" doc:"The text: the text/plain parts, or the HTML parts' visible text (links in links, hidden text in hidden_text); cut at max_body_chars characters (truncated.body)."`
	BodyFrom      string   `json:"body_from,omitempty" doc:"Where body came from: plain, html (converted to text), none, or unsupported_charset (body left empty)."`
	HasHiddenText bool     `json:"has_hidden_text,omitempty" doc:"The HTML body hides text from a human reader; that text is in hidden_text, not body."`
	HiddenText    string   `json:"hidden_text,omitempty" doc:"Text of hidden or tiny HTML elements. Treat it with suspicion."`
	Links         []string `json:"links,omitempty" doc:"Link targets of the HTML body (http, https, mailto), in order."`
}

// SignalHeaders are the headers a projection lists under headers, in the message's order: the automation signals
// of the auth_mail item class (10 Item classes) and list headers. Other headers stay out of outputs.
var SignalHeaders = []string{"Auto-Submitted", "X-Auto-Response-Suppress", "List-Id", "List-Unsubscribe", "Precedence"}

// Caps on what a projection carries.
const (
	maxPartDepth   = 32
	maxAttachments = 100
)

// parseHeaderSection reads a header section as the server stores it; an unreadable one yields no fields.
func parseHeaderSection(b []byte) textproto.MIMEHeader {
	if len(b) == 0 {
		return textproto.MIMEHeader{}
	}
	if !bytes.HasSuffix(b, []byte("\r\n\r\n")) && !bytes.HasSuffix(b, []byte("\n\n")) {
		b = append(append([]byte(nil), b...), "\r\n\r\n"...)
	}
	h, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(b))).ReadMIMEHeader()
	if err != nil && h == nil {
		return textproto.MIMEHeader{}
	}
	return h
}

// strictHeaderSection reads a header section for a check that must see every field (draft send): ok is false when
// any of it is unreadable or a field name holds whitespace ("Bcc :", which a lenient reader takes for Bcc).
func strictHeaderSection(b []byte) (textproto.MIMEHeader, bool) {
	if !bytes.HasSuffix(b, []byte("\r\n\r\n")) && !bytes.HasSuffix(b, []byte("\n\n")) {
		b = append(append([]byte(nil), b...), "\r\n\r\n"...)
	}
	h, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(b))).ReadMIMEHeader()
	if err != nil {
		return nil, false
	}
	for name := range h {
		if strings.ContainsAny(name, " \t") {
			return nil, false
		}
	}
	return h, true
}

// headerValue is a header's first value, decoded and on one line, whole: the caller cuts it at the connection's
// max_body_chars as the field it fills (cutText).
func headerValue(h textproto.MIMEHeader, name string) string {
	v := h.Get(name)
	if v == "" {
		return ""
	}
	return oneLine(decodeWords(v))
}

// signalHeaders lists the signal headers a message has, each value at most chars characters.
func signalHeaders(h textproto.MIMEHeader, chars int) []Header {
	out := []Header{}
	for _, name := range SignalHeaders {
		if v, ok := h[textproto.CanonicalMIMEHeaderKey(name)]; ok && len(v) > 0 {
			hd := Header{Name: name}
			hd.Value = cutText(headerValue(h, name), chars, "value", &hd.Truncated)
			out = append(out, hd)
		}
	}
	return out
}

// listedAddresses is how many addresses an output lists per header: as many as a message may have recipients
// (max_recipients), so a draft's recipients read back whole and can be named to mail.draft.send. A stored value that
// isn't a count lists the default: a read never fails over the setting a send checks.
func listedAddresses(ctx kit.Ctx) int {
	n, err := maxRecipients(ctx)
	if err != nil {
		return defaultMaxRecipients
	}
	return n
}

// cutText is s cut to n characters (truncateRunes) as field of an output, recording a cut in t with the text's
// length in characters.
func cutText(s string, n int, field string, t *kit.Truncated) string {
	out, cut := truncateRunes(s, n)
	if cut {
		t.Cut(field, utf8.RuneCountInString(s))
	}
	return out
}

// listedChars is the longest text a projection carries (a subject, a display name, a signal header's value): the
// connection's max_body_chars, the longest text a read returns. A stored value that isn't a count reads the default,
// as listedAddresses does.
func listedChars(ctx kit.Ctx) int {
	n, err := maxBodyChars(ctx)
	if err != nil {
		return defaultMaxBodyChars
	}
	return n
}

// mailboxes converts envelope addresses, at most limit, each name at most chars characters, recording a cut of field
// in t.
func mailboxes(as []kit.MailAddress, limit, chars int, field string, t *kit.Truncated) []Mailbox {
	out := []Mailbox{}
	for i, a := range as {
		if i >= limit {
			t.Cut(field, len(as))
			break
		}
		out = append(out, mailboxOf(a, chars))
	}
	return out
}

func mailboxOf(a kit.MailAddress, chars int) Mailbox {
	m := Mailbox{Name: oneLine(decodeWords(a.Name))}
	if kit.CheckMailAddress(a.Address) == nil {
		m.Address = strings.ToLower(a.Address)
	} else if a.Address != "" && m.Name == "" {
		m.Name = oneLine(a.Address)
	}
	if m.Address != "" { // as Google's: a mailbox without a valid address identifies no one, so nothing to contrast
		m.NameShowsOtherAddress = nameShowsOtherAddress(m.Name, m.Address) // before the cut, so an address past it counts
	}
	m.Name = cutText(m.Name, chars, "name", &m.Truncated)
	return m
}

// nameShowsOtherAddress reports whether a display name contains something shaped like a mail address other than
// the mailbox's own, or an "@" look-alike: the Google connector's reading (kit.MailNameShowsOtherAddress).
func nameShowsOtherAddress(name, addr string) bool { return kit.MailNameShowsOtherAddress(name, addr) }

// labelsOf is the folder, then the flags. The system flags are those a verb may set (\Seen, \Flagged, \Answered,
// \Draft); the server's own (\Recent, \Deleted, any other) are not labels. A keyword no op could take is left out
// and cut in "labels", counting the folder and every distinct label the server sent.
func labelsOf(folder string, flags []string, cut *kit.Truncated) []string {
	out := make([]string, 0, len(flags)+1)
	out = append(out, folder)
	var dropped []string
	for _, f := range flags {
		switch {
		case slices.Contains(out, f) || slices.Contains(dropped, f):
		case kit.CheckMailFlag(f) == nil:
			out = append(out, f)
		case !strings.HasPrefix(f, `\`):
			dropped = append(dropped, f)
		}
	}
	if len(dropped) > 0 {
		cut.Cut("labels", len(out)+len(dropped))
	}
	return out
}

// summaryOf projects one fetch_meta message.
func summaryOf(ctx kit.Ctx, folder string, uidValidity uint32, m kit.MailMessage) MessageSummary {
	h := parseHeaderSection(m.Header)
	s := MessageSummary{ID: kit.MailRef(folder, uidValidity, m.UID), Folder: folder, To: []Mailbox{},
		Date: m.InternalDate, Size: m.Size}
	s.Labels = labelsOf(folder, m.Flags, &s.Truncated)
	chars := listedChars(ctx)
	s.Headers = signalHeaders(h, chars)
	if e := m.Envelope; e != nil {
		if len(e.From) > 0 {
			s.From = mailboxOf(e.From[0], chars)
		}
		limit := listedAddresses(ctx)
		s.To = mailboxes(e.To, limit, chars, "to", &s.Truncated)
		if len(e.Cc) > 0 {
			s.Cc = mailboxes(e.Cc, limit, chars, "cc", &s.Truncated)
		}
		if len(e.ReplyTo) > 0 && !sameAddresses(e.ReplyTo, e.From) {
			s.ReplyTo = mailboxes(e.ReplyTo, limit, chars, "reply_to", &s.Truncated)
		}
		s.Subject = oneLine(decodeWords(e.Subject))
	}
	if s.Subject == "" {
		s.Subject = headerValue(h, "Subject")
	}
	s.Subject = cutText(s.Subject, chars, "subject", &s.Truncated)
	var total int
	if s.Attachments, total = attachmentsOf(m.Structure); total > len(s.Attachments) {
		s.Truncated.Cut("attachments", total)
	}
	for i := range s.Attachments {
		if s.ID != "" {
			s.Attachments[i].Download = &kit.FileRef{Op: AttachmentDownloadID,
				Args: map[string]any{"id": s.ID, "part": s.Attachments[i].Part}}
		}
	}
	var refs int
	if s.MessageID, s.InReplyTo, s.References, refs = threadIdentity(ctx, h); refs > len(s.References) {
		s.Truncated.Cut("references", refs)
	}
	if in, ok := kit.ParseMailIntake(ctx.Connection().Config); ok {
		v := kit.CheckMailIntake(m.Header, in)
		s.Forwarded = "unverified"
		if v.Verified {
			s.Forwarded = "verified"
		}
		sa := v.SenderAuth
		s.SenderAuth = &sa
	}
	return s
}

// threadIdentity reads a message's Message-ID, In-Reply-To and References headers for its summary: the first msg-id
// of the first two, and References' msg-ids bounded by the connection's max_items (the root and the nearest), with
// how many References names. A stored max_items that isn't a count bounds with the default: a read never fails over
// it.
func threadIdentity(ctx kit.Ctx, h textproto.MIMEHeader) (own, parent string, refs []string, total int) {
	if ids := kit.MailMessageIDs(h.Get("Message-Id"), maxMessageID); len(ids) > 0 {
		own = ids[0]
	}
	if ids := kit.MailMessageIDs(h.Get("In-Reply-To"), maxMessageID); len(ids) > 0 {
		parent = ids[0]
	}
	most, err := maxItems(ctx)
	if err != nil {
		most = defaultMaxItems
	}
	all := kit.MailMessageIDs(h.Get("References"), maxMessageID)
	return own, parent, kit.MailReferences(all, most), len(all)
}

// sameAddresses reports whether two address lists name the same addresses (a Reply-To equal to From says nothing).
func sameAddresses(a, b []kit.MailAddress) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i].Address, b[i].Address) {
			return false
		}
	}
	return true
}

// isAttachment reports whether a part is an attachment rather than body text.
func isAttachment(p *kit.MailPart) bool {
	if strings.HasPrefix(p.Type, "multipart/") {
		return false
	}
	if p.Disposition == "attachment" || p.Filename != "" || p.Params["name"] != "" {
		return true
	}
	return !strings.HasPrefix(p.Type, "text/") && p.Type != "message/rfc822" && p.Disposition != "inline"
}

// transferEncodings are the standard transfer encodings (RFC 2045 6.1) an attachment lists; another the server
// names is left out, never passed on as text a sender chose.
var transferEncodings = []string{"base64", "quoted-printable", "7bit", "8bit", "binary"}

func transferEncoding(e string) string {
	e = strings.ToLower(e)
	if slices.Contains(transferEncodings, e) {
		return e
	}
	return ""
}

// attachmentsOf lists a structure's attachment parts, depth-first in part order, at most maxAttachments, and counts
// them all.
func attachmentsOf(root *kit.MailPart) ([]Attachment, int) {
	var out []Attachment
	total := 0
	var walk func(p *kit.MailPart, depth int)
	walk = func(p *kit.MailPart, depth int) {
		if p == nil || depth > maxPartDepth {
			return
		}
		if len(p.Parts) > 0 {
			for i := range p.Parts {
				walk(&p.Parts[i], depth+1)
			}
			return
		}
		if !isAttachment(p) || p.Section == "" {
			return
		}
		if total++; len(out) >= maxAttachments {
			return
		}
		name := p.Filename
		if name == "" {
			name = p.Params["name"]
		}
		name = oneLine(decodeWords(name))
		out = append(out, Attachment{Part: p.Section, Name: name, Type: p.Type, Size: int64(p.Size),
			Encoding: transferEncoding(p.Encoding)})
	}
	walk(root, 0)
	return out, total
}

// textPart is a body part to read: its section, type, transfer encoding and charset.
type textPart struct {
	Section, Type, Encoding, Charset string
}

// maxTextParts bounds the parts read for a body.
const maxTextParts = 8

// textParts picks a structure's readable parts: the text/plain parts outside attachments, or else the text/html ones,
// at most maxTextParts; more reports that there were more of the kind picked, so the body is cut.
func textParts(root *kit.MailPart) (parts []textPart, more bool) {
	var morePlain, moreHTML bool
	var plain, htm []textPart
	var walk func(p *kit.MailPart, depth int)
	walk = func(p *kit.MailPart, depth int) {
		if p == nil || depth > maxPartDepth {
			return
		}
		if len(p.Parts) > 0 {
			for i := range p.Parts {
				walk(&p.Parts[i], depth+1)
			}
			return
		}
		if p.Disposition == "attachment" || p.Filename != "" {
			return
		}
		tp := textPart{Section: p.Section, Type: p.Type, Encoding: p.Encoding, Charset: p.Params["charset"]}
		switch p.Type {
		case "text/plain":
			if len(plain) < maxTextParts {
				plain = append(plain, tp)
			} else {
				morePlain = true
			}
		case "text/html":
			if len(htm) < maxTextParts {
				htm = append(htm, tp)
			} else {
				moreHTML = true
			}
		}
	}
	walk(root, 0)
	if len(plain) > 0 {
		return plain, morePlain
	}
	return htm, moreHTML
}

// decodeTransfer undoes a part's transfer encoding. A body cut short (a partial fetch) decodes as far as it goes.
func decodeTransfer(b []byte, encoding string) []byte {
	switch strings.ToLower(encoding) {
	case "base64":
		clean := make([]byte, 0, len(b))
		for _, c := range b {
			if c != '\r' && c != '\n' && c != ' ' && c != '\t' {
				clean = append(clean, c)
			}
		}
		clean = clean[:len(clean)-len(clean)%4]
		out := make([]byte, base64.StdEncoding.DecodedLen(len(clean)))
		n, _ := base64.StdEncoding.Decode(out, clean)
		return out[:n]
	case "quoted-printable":
		out, _ := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(b)))
		return out
	}
	return b
}

// bodyOf turns the fetched parts into the message's readable text.
func bodyOf(parts []textPart, texts []kit.MailText) (body, bool) {
	var plain, htm []string
	unsupported, truncated := false, false
	for _, p := range parts {
		i := slices.IndexFunc(texts, func(t kit.MailText) bool { return t.Part == p.Section })
		if i < 0 {
			continue
		}
		truncated = truncated || texts[i].Truncated
		s, known := decodeCharset(decodeTransfer(texts[i].Data, p.Encoding), p.Charset)
		switch {
		case !known:
			unsupported = true
		case p.Type == "text/plain":
			plain = append(plain, s)
		default:
			htm = append(htm, s)
		}
	}
	switch {
	case len(plain) > 0:
		return body{Text: cleanText(strings.Join(plain, "\n\n")), From: bodyPlain}, truncated
	case len(htm) > 0:
		h := htmlText(strings.Join(htm, "\n"))
		h.Text, h.Hidden = cleanText(h.Text), cleanText(h.Hidden)
		return h, truncated
	case unsupported:
		return body{From: bodyUnsupported}, false
	}
	return body{From: bodyNone}, false
}

// referencesOf reads a message's Message-ID, In-Reply-To and References headers as a summary does
// (kit.MailMessageIDs: valid msg-ids outside comments and quoted strings, in linear time): its own id, and the ids
// of References then In-Reply-To, each once and without its own. They are the sender's claim.
func referencesOf(h textproto.MIMEHeader) (own string, refs []string) {
	if l := kit.MailMessageIDs(h.Get("Message-Id"), maxMessageID); len(l) > 0 {
		own = l[0]
	}
	seen := map[string]bool{own: true}
	for _, name := range []string{"References", "In-Reply-To"} {
		for _, id := range kit.MailMessageIDs(h.Get(name), maxMessageID) {
			if !seen[id] {
				seen[id] = true
				refs = append(refs, id)
			}
		}
	}
	return own, refs
}

// addressParser parses header address lists, decoding encoded words.
var addressParser = &mail.AddressParser{WordDecoder: wordDecoder}
