package google

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// Page sizes. A list or search page costs one request plus one per message, so pages are kept small, and the
// largest is sized from the request cap of one op run (kit.MaxRequests): the list request and one metadata read
// per message fit it. The connection's max_items lowers both when it is smaller. A larger limit is served as the
// largest page, with a cursor.
const (
	defaultPage = 20
	maxPage     = kit.MaxRequests - 1
)

// pageLimit is the page a list op serves: the limit asked for, else def, at most maxLimit and the connection's
// max_items.
func pageLimit(ctx kit.Ctx, requested, def, maxLimit int) (int, error) {
	most, err := maxItems(ctx)
	if err != nil {
		return 0, err
	}
	return kit.Limit(requested, min(def, most), min(maxLimit, most)), nil
}

// defaultBodyChars is the body a read returns when it asks for no length; the connection's max_body_chars bounds
// what it may ask for.
const defaultBodyChars = 20000

// bodyLimit is the body length a read returns: asked (defaultBodyChars when not positive), at most the connection's
// max_body_chars.
func bodyLimit(ctx kit.Ctx, asked int) (int, error) {
	most, err := maxBodyChars(ctx)
	if err != nil {
		return 0, err
	}
	if asked <= 0 {
		asked = defaultBodyChars
	}
	return min(asked, most), nil
}

// MailPage is a page of messages, newest first.
type MailPage struct {
	kit.Page[MessageSummary]
	ByConversation bool               `json:"by_conversation,omitempty" doc:"Google searched for conversations, not for single messages: items holds the newest messages of each one found, up to five. A search doesn't say which message matched, and it may be one that isn't here (conversations). Spam is never shown."`
	Conversations  []ConversationRest `json:"conversations,omitempty" doc:"With by_conversation: the conversations of which messages are missing here. google.thread.get reads them whole."`
}

// ConversationRest is a conversation of which a page doesn't hold every message.
type ConversationRest struct {
	ThreadID string `json:"thread_id" doc:"Gmail thread id."`
	More     int    `json:"more" doc:"How many of its messages this page leaves out."`
}

// --- google.message.list ---

// MessageListIn lists messages by label.
type MessageListIn struct {
	kit.PageInput
	Labels           []string `json:"labels,omitempty" kelso:"summary,target" doc:"Only messages that carry all of these label ids (INBOX, UNREAD, STARRED, SENT, CATEGORY_PROMOTIONS, Label_12). None: all mail except spam and trash." jsonschema:"minLength=1,maxLength=100,pattern=^[A-Za-z0-9_-]+$"`
	IncludeSpamTrash bool     `json:"include_spam_trash,omitempty" kelso:"summary" doc:"Also list messages in spam and trash."`
}

// MessageList lists messages by label, newest first.
var MessageList = kit.Op[MessageListIn, MailPage]{
	ID: "google.message.list", Version: 1, Title: "List mail",
	Summary: "List mail in {connection} with labels {labels}",
	Run: func(ctx kit.Ctx, in MessageListIn) (MailPage, error) {
		if kit.ByTool(ctx) {
			return listByTool(ctx, in)
		}
		q := url.Values{}
		for _, l := range in.Labels {
			q.Add("labelIds", l)
		}
		return listMessages(ctx, in.PageInput, in.IncludeSpamTrash, q)
	},
}

// --- google.message.search ---

// MessageSearchIn searches messages with a Gmail query.
type MessageSearchIn struct {
	kit.PageInput
	Query            string `json:"q" kelso:"summary_trim=60" doc:"Gmail search query, as in the Gmail search box: from:ann is:unread newer_than:7d invoice." jsonschema:"minLength=1,maxLength=2000"`
	IncludeSpamTrash bool   `json:"include_spam_trash,omitempty" kelso:"summary" doc:"Also search spam and trash. A q with in:spam, in:trash or in:anywhere searches there regardless."`
}

// MessageSearch lists messages matching a Gmail query, newest first.
var MessageSearch = kit.Op[MessageSearchIn, MailPage]{
	ID: "google.message.search", Version: 1, Title: "Search mail",
	Summary: `Search mail in {connection} for "{q|trim:60}"`,
	Run: func(ctx kit.Ctx, in MessageSearchIn) (MailPage, error) {
		if strings.TrimSpace(in.Query) == "" {
			return MailPage{}, invalidInput("input.q: must not be blank")
		}
		if kit.ByTool(ctx) {
			return searchThreads(ctx, in.PageInput, in.Query, in.IncludeSpamTrash, nil)
		}
		return listMessages(ctx, in.PageInput, in.IncludeSpamTrash, url.Values{"q": {in.Query}})
	},
}

// listMessages runs users.messages.list and reads each message's metadata. The service's page token is the
// cursor; the kit seals it. A message deleted between the list and its read is skipped; one whose read answers with
// something that isn't a message (an id that isn't one, a body that doesn't decode) is left out and counted in
// omitted (incomplete: withheld), so one odd message never fails the page.
func listMessages(ctx kit.Ctx, page kit.PageInput, spamTrash bool, q url.Values) (MailPage, error) {
	limit, err := pageLimit(ctx, page.Limit, defaultPage, maxPage)
	if err != nil {
		return MailPage{}, err
	}
	sz, err := summarySizesOf(ctx)
	if err != nil {
		return MailPage{}, err
	}
	opts := []kit.RequestOption{kit.QueryValues(q), kit.Query("maxResults", limit),
		kit.QueryIf("pageToken", page.Cursor), kit.QueryIf("includeSpamTrash", spamTrash)}
	var list gmailList
	if err := do(ctx, ctx.Request("GET", routeMessages, opts...), &list); err != nil {
		return MailPage{}, err
	}
	out := MailPage{Page: kit.Page[MessageSummary]{Items: make([]MessageSummary, 0, min(len(list.Messages), limit)), Complete: list.NextPageToken == ""}}
	if len(list.Messages) > limit {
		list.Messages = list.Messages[:limit] // never more requests than the page asked for, whatever the service says
	}
	for _, ref := range list.Messages {
		if !validID(ref.ID) {
			out.Withhold() // an id that can't go into a path, or be passed back
			continue
		}
		var m gmailMessage
		if err := do(ctx, getRequest(ctx, ref.ID, "metadata"), &m); err != nil {
			if se := (*kit.Error)(nil); errors.As(err, &se) && se.Class == kit.ErrNotFound {
				continue // deleted between the list and the read
			}
			if errors.Is(err, kit.ErrUpstreamBody) {
				out.Withhold() // one message the service answers oddly for never fails the list
				continue
			}
			return MailPage{}, err
		}
		out.Items = append(out.Items, summarize(&m, sz))
	}
	out.Next = list.NextPageToken
	return out, nil
}

// validID reports whether s looks like a Gmail message id ([A-Za-z0-9_-], as the get op's input pattern says). Ids
// from list answers are checked before they go into a path, so a broken or hostile answer can't steer a request.
func validID(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !alnum(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// getRequest builds users.messages.get for one id in a format (metadata asks only for the projected headers).
func getRequest(ctx kit.Ctx, id, format string) *kit.Request {
	opts := []kit.RequestOption{kit.Path(id), kit.Query("format", format)}
	if format == "metadata" {
		for _, h := range metadataHeaders {
			opts = append(opts, kit.Query("metadataHeaders", h))
		}
	}
	return ctx.Request("GET", routeMessage, opts...)
}

// --- google.message.get ---

// MessageGetIn names one message.
type MessageGetIn struct {
	ID           string `json:"id" kelso:"summary" doc:"Gmail message id, from google.message.list or google.message.search." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	MaxBodyChars int    `json:"max_body_chars,omitempty" doc:"Longest body returned, in characters (default 20000, at most the connection's max_body_chars, 200000 unless the owner set it)." jsonschema:"minimum=0"`
	kit.View
}

// MessageGet reads one message with its body as plain text.
var MessageGet = kit.Op[MessageGetIn, Message]{
	ID: "google.message.get", Version: 1, Title: "Read a mail message",
	Summary: "Read mail message {id} in {connection}",
	Run: func(ctx kit.Ctx, in MessageGetIn) (Message, error) {
		format := "full"
		if in.Fields == kit.FieldsMinimal {
			format = "metadata" // the body would be hidden anyway
		}
		limit, err := bodyLimit(ctx, in.MaxBodyChars)
		if err != nil {
			return Message{}, err
		}
		sz, err := summarySizesOf(ctx)
		if err != nil {
			return Message{}, err
		}
		if kit.ByTool(ctx) {
			return getMessageByTool(ctx, in, limit, sz)
		}
		var m gmailMessage
		if err := do(ctx, getRequest(ctx, in.ID, format), &m); err != nil {
			return Message{}, err
		}
		return messageOf(summarize(&m, sz), &m, format == "full", limit), nil
	},
}

// messageOf is the output for a message whose summary is s, with the body and the attachments of m's payload if withBody.
func messageOf(s MessageSummary, m *gmailMessage, withBody bool, limit int) Message {
	out := Message{ID: s.ID, ThreadID: s.ThreadID, From: s.From, To: s.To, Cc: s.Cc, ReplyTo: s.ReplyTo,
		Subject: s.Subject, Date: s.Date, Labels: s.Labels, Snippet: s.Snippet, Headers: s.Headers, HeadersMissing: s.HeadersMissing,
		MessageID: s.MessageID, InReplyTo: s.InReplyTo, References: s.References, Truncated: s.Truncated}
	if !withBody {
		return out
	}
	b := bodyText(m.Payload)
	out.Body = cutText(b.Text, limit, "body", &out.Truncated)
	out.BodyFrom = string(b.From)
	if b.Hidden != "" {
		out.HasHiddenText = true
		out.HiddenText = cutText(b.Hidden, limit, "hidden_text", &out.Truncated)
	}
	if out.Links = b.Links; b.LinksTotal > len(b.Links) {
		out.Truncated.Cut("links", b.LinksTotal)
	}
	var total int
	if out.Attachments, total = attachmentsOf(m.ID, m.Payload); total > len(out.Attachments) { // download.go
		out.Truncated.Cut("attachments", total)
	}
	return out
}

// --- google.message.send ---

// addressPattern is the JSON Schema shape of a recipient; parseAddress checks the rest (dot-atom, label lengths).
// The struct tags below repeat it, since tags must be literals.
const addressPattern = `^(((\x22[^\x00-\x1f\x7f\x22\x5c]+\x22|[^\x00-\x1f\x7f<>\x22\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\x60{|}~.-]+@[A-Za-z0-9.-]+)$`

// MessageSendIn is a new message, or a reply when thread_id and in_reply_to are set. Recipients are always given
// explicitly, so policy and the approval see every one of them before anything is sent.
//
// Recipient targets are the bare addresses in lower case. Gmail delivers boss+x@gmail.com and b.o.s.s@gmail.com to
// boss@gmail.com, and other domains have their own aliases, so recipient rules should be allow-lists: a deny of one
// spelling doesn't stop the others.
type MessageSendIn struct {
	To        []string `json:"to,omitempty" kelso:"summary,target" doc:"Recipients: ann@example.com or Ann <ann@example.com>. ASCII addresses only." jsonschema:"maxLength=400,pattern=^(((\\x22[^\\x00-\\x1f\\x7f\\x22\\x5c]+\\x22|[^\\x00-\\x1f\\x7f<>\\x22\\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+)$"`
	Cc        []string `json:"cc,omitempty" kelso:"summary,target" doc:"Copy recipients, as to." jsonschema:"maxLength=400,pattern=^(((\\x22[^\\x00-\\x1f\\x7f\\x22\\x5c]+\\x22|[^\\x00-\\x1f\\x7f<>\\x22\\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+)$"`
	Bcc       []string `json:"bcc,omitempty" kelso:"summary,target" doc:"Blind copy recipients, as to; other recipients don't see them." jsonschema:"maxLength=400,pattern=^(((\\x22[^\\x00-\\x1f\\x7f\\x22\\x5c]+\\x22|[^\\x00-\\x1f\\x7f<>\\x22\\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+)$"`
	Subject   string   `json:"subject" kelso:"summary_trim=60,free_text" doc:"Subject, one line. For a reply, the original subject with Re: in front keeps the conversation together." jsonschema:"maxLength=500"`
	Body      string   `json:"body" kelso:"free_text" doc:"Message text (plain text), up to the connection's max_body_chars characters (200000 unless the owner set it)."`
	ThreadID  string   `json:"thread_id,omitempty" kelso:"summary" doc:"Reply: the thread_id of the message answered, from google.message.get. Give in_reply_to too; only a call that goes by Google's MCP server does without, and has no reply headers then." jsonschema:"maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	InReplyTo string   `json:"in_reply_to,omitempty" doc:"Reply: the message_id (Message-ID header) of the message answered, like <id@host>, from google.message.get." jsonschema:"maxLength=900,pattern=^<[^<>\\s]+@[^<>\\s]+>$"`
	// References (1.12.0) makes a reply's References header the full chain (RFC 5322 3.6.4).
	References []string `json:"references,omitempty" doc:"Reply, with in_reply_to: the references of the message answered, from google.message.get, root first. The reply's References header is these ids, then in_reply_to; without them it is in_reply_to alone. Each a Message-ID like <id@host>; at most the connection's max_items." jsonschema:"maxLength=900,pattern=^<[^<>\\s]+@[^<>\\s]+>$"`
}

// Sent is what google.message.send returns.
type Sent struct {
	ID       string   `json:"id"`
	ThreadID string   `json:"thread_id"`
	Labels   []string `json:"labels" doc:"The sent message's labels. Google's MCP server doesn't say them: then truncated names them."`
	// DraftKept: Google's MCP server sends a draft as it is then, not as it was approved, so kelso sends the approved text as a mail.
	DraftKept bool          `json:"draft_kept,omitempty" doc:"google.draft.send: the draft's text was sent as a new mail and the draft is still in the mailbox. Don't send it again; it can be deleted in Gmail."`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// recipientTarget is the computed rule field with every recipient (to, cc and bcc), so targets.recipient rules
// hold for all of them (09 Operation definition: computed rule fields).
const recipientTarget = "recipient"

// canonicalAddress canonicalises a recipient for policy: the bare address in lower case. Display names and case
// are aliases of the same recipient.
func canonicalAddress(_ kit.Ctx, v string) (string, error) {
	a, err := parseAddress(v)
	if err != nil {
		return "", err
	}
	return a.canonical(), nil
}

var sendTargets = kit.Targets{"to": canonicalAddress, "cc": canonicalAddress, "bcc": canonicalAddress, recipientTarget: canonicalAddress}

// toDraft checks a send input and turns it into a draft. Errors are invalid_input with fixed reasons, and conflict
// for a stored setting that isn't a count.
func toDraft(ctx kit.Ctx, in MessageSendIn) (draft, error) {
	d := draft{Subject: in.Subject, Body: in.Body, InReplyTo: in.InReplyTo}
	lists := []struct {
		name string
		from []string
		into *[]address
	}{{"to", in.To, &d.To}, {"cc", in.Cc, &d.Cc}, {"bcc", in.Bcc, &d.Bcc}}
	seen := map[string]bool{}
	for _, l := range lists {
		for i, s := range l.from {
			a, err := parseAddress(s)
			if err != nil {
				return draft{}, invalidInput("input." + l.name + "[" + strconv.Itoa(i) + "]: " + err.Error())
			}
			if seen[a.canonical()] {
				continue // one copy per recipient; the first list that names it wins
			}
			seen[a.canonical()] = true
			*l.into = append(*l.into, a)
		}
	}
	most, err := maxRecipients(ctx)
	if err != nil {
		return draft{}, err
	}
	switch n := len(d.To) + len(d.Cc) + len(d.Bcc); {
	case n == 0:
		return draft{}, invalidInput("input: give at least one recipient in to, cc or bcc")
	case n > most:
		return draft{}, invalidInput("input: at most " + strconv.Itoa(most) + " recipients in to, cc and bcc together (the connection's max_recipients)")
	}
	if strings.TrimSpace(in.Subject) == "" {
		return draft{}, invalidInput("input.subject: must not be blank")
	}
	if err := checkSubject(in.Subject); err != nil {
		return draft{}, invalidInput("input.subject: " + err.Error())
	}
	if in.InReplyTo != "" && !validMessageID(in.InReplyTo) {
		return draft{}, invalidInput("input.in_reply_to: not a Message-ID like <id@host>")
	}
	byTool := kit.ByTool(ctx)
	if in.ThreadID == "" && in.InReplyTo != "" || in.ThreadID != "" && in.InReplyTo == "" && !byTool {
		return draft{}, invalidInput("input: a reply gives both thread_id and in_reply_to")
	}
	if in.InReplyTo == "" && len(in.References) > 0 {
		return draft{}, invalidInput("input.references: give in_reply_to too; references name the thread of the message answered")
	}
	mostRefs, err := maxItems(ctx)
	if err != nil {
		return draft{}, err
	}
	if len(in.References) > mostRefs {
		return draft{}, invalidInput("input.references: at most " + strconv.Itoa(mostRefs) + " ids (the connection's max_items)")
	}
	for i, id := range in.References {
		if !validMessageID(id) {
			return draft{}, invalidInput("input.references[" + strconv.Itoa(i) + "]: not a Message-ID like <id@host>")
		}
	}
	d.References = kit.MailReplyReferences(in.InReplyTo, in.References)
	longest, err := maxBodyChars(ctx)
	if err != nil {
		return draft{}, err
	}
	if utf8.RuneCountInString(in.Body) > longest {
		return draft{}, invalidInput("input.body: longer than " + strconv.Itoa(longest) + " characters (the connection's max_body_chars)")
	}
	if byTool {
		d = d.asTool()
	}
	return d, nil
}

// MessageSend sends a message as the connection's account. It is outward and final: never retried, so a timeout
// is an unknown outcome rather than a second message.
var MessageSend = kit.Op[MessageSendIn, Sent]{
	ID: "google.message.send", Version: 1, Title: "Send mail",
	Summary: `Send mail from {connection} to {to} cc {cc} bcc {bcc}: "{subject|trim:60}"`,
	Targets: sendTargets,
	RuleFields: func(in MessageSendIn) map[string][]string {
		all := make([]string, 0, len(in.To)+len(in.Cc)+len(in.Bcc))
		all = append(append(append(all, in.To...), in.Cc...), in.Bcc...)
		return map[string][]string{recipientTarget: all}
	},
	Preview: func(ctx kit.Ctx, in MessageSendIn) (kit.Preview, error) {
		d, err := toDraft(ctx, in)
		if err != nil {
			return kit.Preview{}, err
		}
		return previewOf(ctx, d, in.ThreadID), nil
	},
	Run: func(ctx kit.Ctx, in MessageSendIn) (Sent, error) {
		d, err := toDraft(ctx, in)
		if err != nil {
			return Sent{}, err
		}
		if kit.ByTool(ctx) {
			return sendByTool(ctx, d, in.ThreadID)
		}
		raw, err := d.rfc5322()
		if err != nil {
			return Sent{}, invalidInput("input: the message can't be composed")
		}
		body := map[string]string{"raw": encodeRaw(raw)}
		if in.ThreadID != "" {
			body["threadId"] = in.ThreadID
		}
		var m gmailMessage
		if err := do(ctx, ctx.Request("POST", routeSend, kit.JSON(body)), &m); err != nil {
			return Sent{}, err
		}
		return Sent{ID: m.ID, ThreadID: m.ThreadID, Labels: append([]string{}, m.LabelIDs...)}, nil
	},
}

// previewOf renders what the approver of a send sees: the header block and the text, and the risk notes.
func previewOf(ctx kit.Ctx, d draft, threadID string) kit.Preview {
	text, lookalikes := renderMail(ctx, d, threadID)
	n := len(d.To) + len(d.Cc) + len(d.Bcc)
	notes := []string{"Sends mail as this account to " + strconv.Itoa(n) + " recipient(s); sent mail can't be recalled."}
	if len(d.Bcc) > 0 {
		notes = append(notes, "Bcc recipients are hidden from the others.")
	}
	notes = append(notes, linkNotes(ctx, d.Body)...)
	return kit.Preview{After: normalizeNewlines(d.Body), Text: text, RiskNotes: append(notes, lookalikes...)}
}

// renderMail renders a composed message for an approver: the header block and the text. Each recipient shows its
// address first and the display name after it in parentheses, so a name can't pose as another address; a name that
// contains a different address is called out in the returned notes.
func renderMail(ctx kit.Ctx, d draft, threadID string) (string, []string) {
	var b strings.Builder
	var notes []string
	line := func(name string, as []address) {
		if len(as) == 0 {
			return
		}
		parts := make([]string, len(as))
		for i, a := range as {
			parts[i] = a.Addr
			if a.Name != "" {
				parts[i] += " (" + a.Name + ")"
				if showsOtherAddress(a.Name, a.Addr) {
					notes = append(notes, "The display name of "+a.Addr+" shows a different mail address; the mail goes to "+a.Addr+".")
				}
			}
		}
		b.WriteString(name + ": " + strings.Join(parts, ", ") + "\n")
	}
	b.WriteString("From: " + ctx.Connection().Label + "\n")
	line("To", d.To)
	line("Cc", d.Cc)
	line("Bcc", d.Bcc)
	b.WriteString("Subject: " + d.Subject + "\n")
	if threadID != "" {
		b.WriteString("Reply in thread " + threadID)
		if d.InReplyTo != "" {
			b.WriteString(" to " + d.InReplyTo)
		}
		b.WriteString("\n")
	}
	if len(d.References) > 1 {
		b.WriteString("References: " + strings.Join(d.References, " ") + "\n")
	}
	b.WriteString("\n" + normalizeNewlines(d.Body))
	return b.String(), notes
}
