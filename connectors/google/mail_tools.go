package google

import (
	"encoding/base64"
	"errors"
	"html"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// Reading mail through the tools of Google's Gmail MCP server, for callers a provider's rule keeps off the API
// (kit.ByTool). The outputs are the API's. What the tools don't give is said in them: a message read without its headers has
// headers_missing, and a page made of conversations has by_conversation.

// The tools, by their addresses in the manifest.
const (
	toolSearchThreads = "gmail/search_threads"
	toolGetThread     = "gmail/get_thread"
	toolGetMessage    = "gmail/get_message"
	toolListLabels    = "gmail/list_labels"
)

// toolMessage is a message as the tools return it.
type toolMessage struct {
	ID           string   `json:"id"`
	ThreadID     string   `json:"threadId"`
	Sender       string   `json:"sender"`
	To           []string `json:"toRecipients"`
	Cc           []string `json:"ccRecipients"`
	DisplayNames []struct {
		Name    string `json:"displayName"`
		Address string `json:"emailAddress"`
	} `json:"addressDisplayNames"`
	Date         string   `json:"date"`         // when Gmail received it (RFC 3339)
	InternalDate string   `json:"internalDate"` // the same in milliseconds; the raw form has only this one
	LabelIDs     []string `json:"labelIds"`
	Subject      string   `json:"subject"`
	Snippet      string   `json:"snippet"`
	Plain        string   `json:"plaintextBody"`
	HTML         string   `json:"htmlBody"`
	Raw          string   `json:"raw"`
	Attachments  []struct {
		PartID   string `json:"partId"`
		Filename string `json:"filename"`
		MimeType string `json:"mimeType"`
	} `json:"attachments"`
}

// received is when Gmail received the message, as the API writes it: milliseconds since the epoch, "" when unknown.
func (m *toolMessage) received() string {
	if receivedAt(m.InternalDate) != "" {
		return m.InternalDate
	}
	t, err := time.Parse(time.RFC3339, m.Date)
	if err != nil {
		return ""
	}
	return strconv.FormatInt(t.UnixMilli(), 10)
}

func (m *toolMessage) key() threadKey {
	return keyOf(&gmailMessage{ID: m.ID, InternalDate: m.received()})
}

// summary projects the message as summarize does for the API's.
func (m *toolMessage) summary(sz summarySizes) MessageSummary {
	s := MessageSummary{ID: m.ID, ThreadID: m.ThreadID, From: m.mailbox(m.Sender, sz.chars), Date: receivedAt(m.received()),
		Labels: append([]string{}, m.LabelIDs...), Snippet: oneLine(html.UnescapeString(m.Snippet)), Headers: []Header{}, HeadersMissing: true}
	s.Subject = cutText(oneLine(decodeWords(m.Subject)), sz.chars, "subject", &s.Truncated)
	list := func(field string, addrs []string) []Mailbox {
		out := make([]Mailbox, 0, min(len(addrs), sz.recipients))
		for _, a := range addrs[:min(len(addrs), sz.recipients)] {
			out = append(out, m.mailbox(a, sz.chars))
		}
		if len(addrs) > len(out) {
			s.Truncated.Cut(field, len(addrs))
		}
		return out
	}
	s.To, s.Cc = list("to", m.To), optional(list("cc", m.Cc))
	return s
}

// mailbox reads one address of the message and adds the display name the tools give apart from it.
func (m *toolMessage) mailbox(raw string, chars int) Mailbox {
	mb := mailboxOf(raw, chars)
	if mb.Address == "" || mb.Name != "" {
		return mb
	}
	for _, d := range m.DisplayNames {
		if strings.EqualFold(d.Address, mb.Address) {
			if named, ok := toMailbox(&mail.Address{Name: decodeWords(d.Name), Address: mb.Address}); ok {
				return named.cutName(chars)
			}
		}
	}
	return mb
}

// payload is the message's text as a part tree, so that bodyText reads both forms alike.
func (m *toolMessage) payload() *gmailPart {
	p := &gmailPart{MimeType: "multipart/alternative"}
	for _, b := range [][2]string{{"text/plain", m.Plain}, {"text/html", m.HTML}} {
		if b[1] != "" {
			p.Parts = append(p.Parts, gmailPart{MimeType: b[0], Headers: []gmailHeader{{Name: "Content-Type", Value: b[0] + "; charset=utf-8"}},
				Body: gmailBody{Size: len(b[1]), Data: base64.URLEncoding.EncodeToString([]byte(b[1]))}})
		}
	}
	return p
}

// --- google.message.get ---

// snippetChars is about the length of Gmail's own snippets.
const snippetChars = 200

// snippetOf is the start of a text, for an answer that has no snippet of Google's.
func snippetOf(text string) string {
	s, _ := truncateRunes(strings.Join(strings.Fields(text), " "), snippetChars)
	return s
}

// refusesRaw reports whether err is Google's refusal of the raw form, which it gives for a mail with an attachment or a long
// text. It is a tool error without a code, like a used-up quota. What sets it apart are the values of the tool's own
// messageFormat in it: the one that was asked for and the one to ask for instead. They are part of the tool's definition, where
// the words around them may change.
func refusesRaw(err error) bool {
	var e *kit.Error
	return errors.As(err, &e) && e.FromTool && rawFormat.MatchString(e.Message) && fullFormat.MatchString(e.Message)
}

var (
	rawFormat  = regexp.MustCompile(`\bRAW\b`)
	fullFormat = regexp.MustCompile(`\bFULL_CONTENT\b`)
)

func getMessageByTool(ctx kit.Ctx, in MessageGetIn, limit int, sz summarySizes) (Message, error) {
	get := func(format string) (*toolMessage, error) {
		var m toolMessage
		if err := callTool(ctx, toolGetMessage, map[string]any{"messageId": in.ID, "messageFormat": format}, &m); err != nil {
			return nil, err
		}
		if m.ID != in.ID {
			return nil, kit.ErrUpstreamBody
		}
		return &m, nil
	}
	withBody := in.Fields != kit.FieldsMinimal
	if kit.HoldsBack(ctx) {
		// The content filter recognises sign-in mail by its headers too, and only the raw form has them. A second call follows
		// only when Google refuses that form or gives one that kelso can't parse: a person can read such a mail in Gmail.
		m, err := get("RAW")
		switch {
		case err == nil && m.Raw == "":
			return Message{}, kit.ErrUpstreamBody
		case err == nil:
			if p := m.rawPayload(); p != nil {
				g := &gmailMessage{ID: m.ID, ThreadID: m.ThreadID, LabelIDs: m.LabelIDs, InternalDate: m.received(), Payload: p}
				s := summarize(g, sz)
				s.Snippet = snippetOf(bodyText(p).Text) // Google gives none here
				return messageOf(s, g, withBody, limit), nil
			}
		case !refusesRaw(err):
			return Message{}, err
		}
	}
	format := "MINIMAL"
	if withBody {
		format = "FULL_CONTENT"
	}
	m, err := get(format)
	if err != nil {
		return Message{}, err
	}
	out := messageOf(m.summary(sz), &gmailMessage{ID: m.ID, Payload: m.payload()}, withBody, limit)
	if withBody {
		for _, a := range m.Attachments {
			if a.PartID == "" && a.Filename == "" && strings.HasPrefix(a.MimeType, "text/") {
				out.Truncated.CutUnknown("body") // a text of about 1 MB: Google names it here instead of giving it
				continue
			}
			if len(out.Attachments) == maxAttachments || !partIDPattern.MatchString(a.PartID) {
				out.Truncated.Cut("attachments", len(m.Attachments))
				continue
			}
			out.Attachments = append(out.Attachments, Attachment{PartID: a.PartID, Name: oneLine(decodeWords(a.Filename)), Type: kit.NormalizeMediaType(a.MimeType)})
		}
	}
	return out, nil
}

// rawPayload reads the raw form, nil when it can't be read. The tool may give the message as it is or in base64.
func (m *toolMessage) rawPayload() *gmailPart {
	raw, ok := decodeData(m.Raw)
	if !ok {
		raw = []byte(m.Raw)
	}
	p, err := parseRawMessage(raw)
	if err != nil {
		return nil
	}
	return p
}

// --- google.message.search, google.message.list ---

// toolThread is a conversation as the tools return it; a search gives at most five of its messages.
type toolThread struct {
	ID       string        `json:"id"`
	Count    int           `json:"messageCount"`
	Messages []toolMessage `json:"messages"`
}

// toolOmission says that Google left items out of an answer.
type toolOmission struct {
	Counts []struct {
		N int `json:"omittedCount"`
	} `json:"omittedReasonCounts"`
}

// searchThreads answers a page of messages from a search of conversations. A page is as many conversations as it may hold
// messages: each gives its newest message first, and what doesn't fit is named in conversations. Google shows the five newest
// messages of a conversation, whether they match or not. With labels only messages that carry them all are listed, whatever
// the search found.
func searchThreads(ctx kit.Ctx, page kit.PageInput, query string, spamTrash bool, labels []string) (MailPage, error) {
	limit, err := pageLimit(ctx, page.Limit, defaultPage, maxPage)
	if err != nil {
		return MailPage{}, err
	}
	sz, err := summarySizesOf(ctx)
	if err != nil {
		return MailPage{}, err
	}
	args := map[string]any{"query": query, "pageSize": limit, "view": "THREAD_VIEW_MINIMAL"}
	if page.Cursor != "" {
		args["pageToken"] = page.Cursor
	}
	if spamTrash {
		args["includeTrash"] = true
	}
	var found struct {
		Threads []toolThread `json:"threads"`
		Next    string       `json:"nextPageToken"`
		Omitted toolOmission `json:"omittedContent"`
	}
	if err := callTool(ctx, toolSearchThreads, args, &found); err != nil {
		return MailPage{}, err
	}
	out := MailPage{ByConversation: true}
	out.Items, out.Complete = []MessageSummary{}, true
	out.Next = out.Rest(found.Next != "", found.Next)
	if spamTrash {
		out.Short(kit.IncompleteServiceCap) // Google's tools never show spam
	}
	if len(found.Omitted.Counts) > 0 {
		out.WithholdUncounted()
	}
	if len(found.Threads) > limit {
		found.Threads = found.Threads[:limit]
		out.Short(kit.IncompleteServiceCap)
	}
	var newest, others []*toolMessage
	for i := range found.Threads {
		t := &found.Threads[i]
		if !validID(t.ID) {
			out.Withhold()
			continue
		}
		var fit []*toolMessage
		for j := range t.Messages {
			m := &t.Messages[j]
			if m.ThreadID = t.ID; !validID(m.ID) {
				out.Withhold()
			} else if hasLabels(m, labels) {
				fit = append(fit, m)
			}
		}
		if len(fit) == 0 {
			continue
		}
		slices.SortStableFunc(fit, newestFirst)
		newest, others = append(newest, fit[0]), append(others, fit[1:]...)
	}
	listed := map[string]int{}
	msgs := append(newest, others[:min(len(others), limit-len(newest))]...)
	for _, m := range msgs {
		listed[m.ThreadID]++
	}
	for i := range found.Threads {
		t := &found.Threads[i]
		more := t.Count - len(t.Messages)
		for j := range t.Messages {
			if validID(t.Messages[j].ID) && hasLabels(&t.Messages[j], labels) {
				more++
			}
		}
		if more -= listed[t.ID]; more > 0 && validID(t.ID) {
			out.Conversations = append(out.Conversations, ConversationRest{ThreadID: t.ID, More: more})
			out.Short(kit.IncompleteServiceCap)
		}
	}
	slices.SortStableFunc(msgs, newestFirst)
	for _, m := range msgs {
		out.Items = append(out.Items, m.summary(sz))
	}
	return out, nil
}

func newestFirst(a, b *toolMessage) int {
	switch ka, kb := a.key(), b.key(); {
	case kb.before(ka):
		return -1
	case ka.before(kb):
		return 1
	}
	return 0
}

func hasLabels(m *toolMessage, labels []string) bool {
	return !slices.ContainsFunc(labels, func(l string) bool { return !slices.Contains(m.LabelIDs, l) })
}

// labelTerms are the search terms of Gmail's own labels.
var labelTerms = map[string]string{"INBOX": "in:inbox", "SENT": "in:sent", "TRASH": "in:trash", "UNREAD": "is:unread", "STARRED": "is:starred",
	"IMPORTANT": "is:important", "CATEGORY_PERSONAL": "category:primary", "CATEGORY_SOCIAL": "category:social",
	"CATEGORY_PROMOTIONS": "category:promotions", "CATEGORY_UPDATES": "category:updates", "CATEGORY_FORUMS": "category:forums"}

// listByTool lists messages by label: the tools have no such list, so it is a search for the labels, whose result
// searchThreads checks against them. A search names the owner's labels by name, not by id.
func listByTool(ctx kit.Ctx, in MessageListIn) (MailPage, error) {
	var terms, ids []string
	var names map[string]string
	for i, l := range in.Labels {
		id := canonicalLabel(l)
		term, ok := labelTerms[id]
		if !ok {
			if names == nil {
				var own toolLabels
				if err := callTool(ctx, toolListLabels, nil, &own); err != nil {
					return MailPage{}, err
				}
				names = map[string]string{}
				for _, o := range own.Labels {
					if o.Type != "SYSTEM" {
						names[o.ID] = o.Name
					}
				}
			}
			name := names[id]
			if name == "" || name != oneLine(name) || strings.Contains(name, `"`) {
				return MailPage{}, invalidInput("input.labels[" + strconv.Itoa(i) + "]: Google's tools can't search for this label")
			}
			term = `label:"` + name + `"`
		}
		terms, ids = append(terms, term), append(ids, id)
	}
	trash := in.IncludeSpamTrash || slices.Contains(ids, "TRASH")
	return searchThreads(ctx, in.PageInput, strings.Join(terms, " "), trash, ids)
}

// --- google.thread.get, google.label.list ---

// threadByTool reads a conversation; the tool leaves drafts out. count is the tool's own.
func threadByTool(ctx kit.Ctx, id string, sz summarySizes) (threadID string, msgs []threadMessage, count int, err error) {
	var t toolThread
	if err := callTool(ctx, toolGetThread, map[string]any{"threadId": id, "messageFormat": "MINIMAL"}, &t); err != nil {
		return "", nil, 0, err
	}
	for i := range t.Messages {
		m := &t.Messages[i]
		m.ThreadID = t.ID
		msgs = append(msgs, threadMessage{key: m.key(), MessageSummary: m.summary(sz)})
	}
	return t.ID, msgs, t.Count, nil
}

type toolLabels struct {
	Labels []struct {
		ID   string `json:"labelId"`
		Name string `json:"name"`
		Type string `json:"labelType"`
	} `json:"labels"`
}

func labelsByTool(ctx kit.Ctx) (raw gmailLabels, err error) {
	var own toolLabels
	if err := callTool(ctx, toolListLabels, nil, &own); err != nil {
		return raw, err
	}
	for _, l := range own.Labels {
		raw.Labels = append(raw.Labels, gmailLabel{ID: l.ID, Name: l.Name, Type: l.Type})
	}
	return raw, nil
}
