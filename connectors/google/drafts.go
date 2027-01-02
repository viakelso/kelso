package google

import (
	"errors"
	"html"
	"maps"
	"mime"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Gmail drafts (google 1.6.0): users.drafts under the gmail.modify scope the connector already asks for. A draft is
// a message saved in the mailbox and not sent. Saving, replacing and deleting a draft stay in the owner's mailbox
// (no mail leaves it); sending one is outward and goes through google.draft.send at the risk of google.message.send.
//
// Drafts are composed as google.message.send composes mail (plain text, checked recipients and subject, the reply
// headers), so what a draft holds is what the approver of its send sees. A draft's version is its message id:
// Gmail stores a changed draft as a new message, so the id changes with every change, and google.draft.send sends
// only the version its input names.

// Gmail routes of the draft ops.
const (
	routeDrafts    = "/users/me/drafts"
	routeDraft     = "/users/me/drafts/{id}"
	routeDraftSend = "/users/me/drafts/send"
)

// Page sizes of google.draft.list: one request per draft after the list, as for message lists, so the largest
// page fits the request cap of one op run (kit.MaxRequests).
const (
	defaultDraftPage = 20
	maxDraftPage     = kit.MaxRequests - 1
)

type gmailDraft struct {
	ID      string        `json:"id"`
	Message *gmailMessage `json:"message"`
	byTool  bool          // read by Google's MCP server, see ownLinks
}

type gmailDraftList struct {
	Drafts []struct {
		ID string `json:"id"`
	} `json:"drafts"`
	NextPageToken string `json:"nextPageToken"`
}

// --- projections ---

// DraftSummary is a draft as google.draft.list returns it: recipients, subject and snippet, no body.
type DraftSummary struct {
	ID       string    `json:"id" doc:"Draft id."`
	Version  string    `json:"version,omitempty" doc:"The draft's message id, which changes whenever the draft does: google.draft.send takes it to send this version only. Absent when the service didn't say it: google.draft.get has it."`
	ThreadID string    `json:"thread_id,omitempty" doc:"Gmail thread id of the conversation the draft belongs to."`
	To       []Mailbox `json:"to" doc:"Recipients."`
	Cc       []Mailbox `json:"cc,omitempty" doc:"Copy recipients."`
	Bcc      []Mailbox `json:"bcc,omitempty" doc:"Blind copy recipients."`
	Subject  string    `json:"subject" doc:"Subject."`
	Snippet  string    `json:"snippet" doc:"Gmail's snippet: the start of the text."`
	// Truncated names what a bound cut: to, cc and bcc at max_recipients; on google.draft.get also body (20000
	// characters) and attachments (100).
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// Draft is one draft as google.draft.get returns it.
type Draft struct {
	DraftSummary
	InReplyTo   string       `json:"in_reply_to,omitempty" doc:"The Message-ID the draft answers, for a reply."`
	Body        string       `json:"body,omitempty" kelso:"view=standard" doc:"The text: the text/plain part, or the HTML part's visible text; cut at 20000 characters (truncated.body)."`
	Attachments []Attachment `json:"attachments,omitempty" doc:"The draft's attachments, as google.message.get lists a message's: name, type and size, and a download handle (download.op and download.args) for google.mail.attachment.download."`
	Formatted   bool         `json:"formatted,omitempty" doc:"The draft has formatting, of which body gives the text only. The HTML form that Google's MCP server adds to a plain text doesn't count."`
	Quoted      bool         `json:"quoted,omitempty" doc:"Below the draft's own text stands the text of the message it answers, as Google's MCP server adds it. body may leave it out."`
	Undisplayed bool         `json:"undisplayed,omitempty" doc:"The draft has content besides its attachments that body doesn't show: an inline image, an HTML part next to the text, a part in an unknown charset."`
	// DetailsMissing: Google's MCP server shows neither.
	DetailsMissing bool `json:"details_missing,omitempty" doc:"The draft was read without its headers and attachments: in_reply_to and attachments are unknown, not empty. Google's MCP server answers so for a draft that has an attachment or other content besides its text."`
}

// DraftSaved is what google.draft.create and google.draft.update return.
type DraftSaved struct {
	ID       string `json:"id" doc:"Draft id."`
	Version  string `json:"version,omitempty" doc:"The draft's message id after the change; pass it to google.draft.send. Absent when the service didn't say it: google.draft.get has it."`
	ThreadID string `json:"thread_id,omitempty" doc:"Gmail thread id."`
}

// Deleted reports a deletion (google.draft.delete, google.calendar.event.delete).
type Deleted struct {
	// Deleted is true when this call deleted it.
	Deleted bool `json:"deleted" doc:"This call deleted it."`
	// AlreadyGone: the service reported it gone, after an earlier attempt of the same call whose answer was lost
	// (natural idempotency allows the retry), or because someone else deleted it; this call deleted nothing.
	AlreadyGone bool `json:"already_gone,omitempty" doc:"It was already gone: nothing was deleted by this call."`
}

// summarizeDraft projects the metadata every draft output shares, listing up to rcpts addresses a header (the
// connection's max_recipients). ok is false for a draft without a valid id or message id, which is never projected.
func summarizeDraft(d *gmailDraft, rcpts, chars int) (DraftSummary, bool) {
	if d == nil || !validID(d.ID) || d.Message == nil || !validID(d.Message.ID) {
		return DraftSummary{}, false
	}
	m, p := d.Message, d.Message.Payload
	s := DraftSummary{ID: d.ID, Version: m.ID, Snippet: oneLine(html.UnescapeString(m.Snippet))}
	s.Subject = cutText(p.headerValue("Subject"), chars, "subject", &s.Truncated)
	s.To = addressField(p.rawHeader("To"), rcpts, chars, "to", false, &s.Truncated)
	s.Cc = addressField(p.rawHeader("Cc"), rcpts, chars, "cc", true, &s.Truncated)
	s.Bcc = addressField(p.rawHeader("Bcc"), rcpts, chars, "bcc", true, &s.Truncated)
	if validID(m.ThreadID) {
		s.ThreadID = m.ThreadID
	}
	return s, true
}

// draftRequest is users.drafts.get for one draft in a format. google.draft.raw.get builds exactly this request for
// its input (format raw), so a write's declared read (kit.Read of google.draft.raw.get) is bound to that op's input.
func draftRequest(ctx kit.Ctx, id, format string) *kit.Request {
	return ctx.Request("GET", routeDraft, kit.Path(id), kit.Query("format", format))
}

// gmailRawDraft is users.drafts.get in format raw: the draft's message as the RFC 5322 bytes Gmail sends.
type gmailRawDraft struct {
	ID      string `json:"id"`
	Message *struct {
		ID       string `json:"id"`
		ThreadID string `json:"threadId"`
		Snippet  string `json:"snippet"`
		Raw      string `json:"raw"`
	} `json:"message"`
}

// parse decodes the raw message and reads it as a part tree: the draft as format full would show it, and the
// exact bytes. A message that doesn't decode or parse is an upstream body error.
func (rd *gmailRawDraft) parse() (*gmailDraft, []byte, error) {
	if rd == nil || rd.Message == nil {
		return nil, nil, kit.ErrUpstreamBody
	}
	raw, ok := decodeData(rd.Message.Raw)
	if !ok || len(raw) == 0 {
		return nil, nil, kit.ErrUpstreamBody
	}
	p, err := parseRawMessage(raw)
	if err != nil {
		return nil, nil, kit.ErrUpstreamBody
	}
	m := rd.Message
	return &gmailDraft{ID: rd.ID, Message: &gmailMessage{ID: m.ID, ThreadID: m.ThreadID, Snippet: m.Snippet, Payload: p}}, raw, nil
}

// --- google.draft.list ---

// DraftListIn lists the mailbox's drafts.
type DraftListIn struct {
	kit.PageInput
}

// DraftList lists the mailbox's drafts, newest first, with recipients, subject and snippet. A draft the service
// answers for with something that isn't a draft (no message, an id that isn't one, a body that doesn't decode) is
// left out and counted in omitted (incomplete: withheld); the others are listed.
var DraftList = kit.Op[DraftListIn, kit.Page[DraftSummary]]{
	ID: "google.draft.list", Version: 1, Title: "List mail drafts",
	Summary: "List mail drafts in {connection}",
	Run: func(ctx kit.Ctx, in DraftListIn) (kit.Page[DraftSummary], error) {
		limit, err := pageLimit(ctx, in.Limit, defaultDraftPage, maxDraftPage)
		if err != nil {
			return kit.Page[DraftSummary]{}, err
		}
		rcpts, err := maxRecipients(ctx)
		if err != nil {
			return kit.Page[DraftSummary]{}, err
		}
		chars, err := maxBodyChars(ctx)
		if err != nil {
			return kit.Page[DraftSummary]{}, err
		}
		if kit.ByTool(ctx) {
			return listDraftsByTool(ctx, in.Cursor, limit, draftSizes{recipients: rcpts, chars: chars})
		}
		var list gmailDraftList
		req := ctx.Request("GET", routeDrafts, kit.Query("maxResults", limit), kit.QueryIf("pageToken", in.Cursor))
		if err := do(ctx, req, &list); err != nil {
			return kit.Page[DraftSummary]{}, err
		}
		if len(list.Drafts) > limit {
			list.Drafts = list.Drafts[:limit] // never more requests than the page asked for
		}
		out := kit.Page[DraftSummary]{Items: make([]DraftSummary, 0, len(list.Drafts)), Complete: list.NextPageToken == ""}
		for _, ref := range list.Drafts {
			if !validID(ref.ID) {
				out.Withhold() // an id that can't go into a path, or be passed back
				continue
			}
			var d gmailDraft
			if err := do(ctx, draftRequest(ctx, ref.ID, "metadata"), &d); err != nil {
				if se := (*kit.Error)(nil); errors.As(err, &se) && se.Class == kit.ErrNotFound {
					continue // deleted or sent between the list and the read
				}
				if errors.Is(err, kit.ErrUpstreamBody) {
					out.Withhold() // one draft the service answers oddly for never fails the list
					continue
				}
				return kit.Page[DraftSummary]{}, err
			}
			s, ok := summarizeDraft(&d, rcpts, chars)
			if !ok {
				// A draft without its message, or with an id that isn't one (a message that is a draft and a sent
				// one at once, left by an IMAP client): left out and counted, the other drafts still listed.
				out.Withhold()
				continue
			}
			out.Items = append(out.Items, s)
		}
		out.Next = list.NextPageToken
		return out, nil
	},
}

// --- google.draft.get ---

// DraftGetIn names one draft.
type DraftGetIn struct {
	ID string `json:"id" kelso:"summary" doc:"Draft id, from google.draft.list or google.draft.create." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	kit.View
}

// DraftGet reads one draft with its text, as google.message.get reads a message: Gmail's full format, the
// attachments listed with download handles and never inlined, so a draft of any size reads.
var DraftGet = kit.Op[DraftGetIn, Draft]{
	ID: "google.draft.get", Version: 1, Title: "Read a mail draft",
	Summary: "Read mail draft {id} in {connection}",
	Run: func(ctx kit.Ctx, in DraftGetIn) (Draft, error) {
		format := "full"
		if in.Fields == kit.FieldsMinimal {
			format = "metadata" // the body would be hidden anyway
		}
		sz, err := draftSizesOf(ctx)
		if err != nil {
			return Draft{}, err
		}
		if kit.ByTool(ctx) {
			return draftByTool(ctx, in.ID, format == "full", sz)
		}
		d := new(gmailDraft)
		if err := do(ctx, draftRequest(ctx, in.ID, format), d); err != nil {
			return Draft{}, err
		}
		return projectDraft(d, sz, format == "full", true)
	},
}

// draftSizes are the settings a draft read applies: the addresses it lists per header (max_recipients), its text
// (defaultBodyChars, less when max_body_chars is smaller) and its subject and display names (max_body_chars).
type draftSizes struct{ recipients, body, chars int }

// draftSizesOf reads them before the read is sent, so a stored setting that isn't a count costs no request.
func draftSizesOf(ctx kit.Ctx) (draftSizes, error) {
	r, err := maxRecipients(ctx)
	if err != nil {
		return draftSizes{}, err
	}
	b, err := bodyLimit(ctx, 0)
	if err != nil {
		return draftSizes{}, err
	}
	c, err := maxBodyChars(ctx)
	if err != nil {
		return draftSizes{}, err
	}
	return draftSizes{recipients: r, body: b, chars: c}, nil
}

// projectDraft is a draft as google.draft.get and google.draft.raw.get return it; full adds the text and the
// attachments, handles their download handles (a raw message's parts have no attachment ids). The text is
// sz.body characters long at most.
func projectDraft(d *gmailDraft, sz draftSizes, full, handles bool) (Draft, error) {
	s, ok := summarizeDraft(d, sz.recipients, sz.chars)
	if !ok {
		return Draft{}, kit.ErrUpstreamBody
	}
	out := Draft{DraftSummary: s}
	p := d.Message.Payload
	if id := p.headerValue("In-Reply-To"); validMessageID(id) {
		out.InReplyTo = id
	}
	if full {
		bt := bodyText(p)
		if d.byTool {
			bt.Text = ownLinks(bt.Text)
		}
		out.Body = cutText(bt.Text, sz.body, "body", &out.Truncated)
		var total int
		if out.Attachments, total = attachmentsOf(d.Message.ID, p); total > len(out.Attachments) {
			out.Truncated.Cut("attachments", total)
		}
		if !handles {
			for i := range out.Attachments {
				out.Attachments[i].AttachmentID, out.Attachments[i].Download = "", nil
			}
		}
		var plain bool
		plain, out.Quoted = toolForm(p)
		out.Formatted = !plain && hasHTML(p, 0)
		out.Undisplayed = undisplayed(p, bt.From)
	}
	return out, nil
}

// --- google.draft.raw.get ---

// DraftRawGetIn names one draft.
type DraftRawGetIn struct {
	ID string `json:"id" kelso:"summary" doc:"Draft id, from google.draft.list or google.draft.create." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
}

// DraftRawGet reads one draft in Gmail's raw format, the RFC 5322 bytes google.draft.send sends, and projects them
// as google.draft.get does (attachments without download handles); the raw message itself is never part of its
// output. google.draft.send and google.draft.update read it (kit.Read, bound to its input) for the bytes they check:
// send sends exactly those, so a change saved after the check is never sent. A draft larger than the response
// limit doesn't read this way (response_too_large); google.draft.get reads any draft.
var DraftRawGet = kit.Op[DraftRawGetIn, Draft]{
	ID: "google.draft.raw.get", Version: 1, Title: "Read a mail draft as it is sent",
	Summary: "Read mail draft {id} in {connection} as it is sent",
	Run: func(ctx kit.Ctx, in DraftRawGetIn) (Draft, error) {
		sz, err := draftSizesOf(ctx)
		if err != nil {
			return Draft{}, err
		}
		if kit.ByTool(ctx) {
			d, err := draftAsSentByTool(ctx, in.ID)
			if err != nil {
				return Draft{}, err
			}
			return projectDraft(d, sz, true, false)
		}
		var rd gmailRawDraft
		if err := do(ctx, draftRequest(ctx, in.ID, "raw"), &rd); err != nil {
			return Draft{}, err
		}
		d, _, err := rd.parse()
		if err != nil {
			return Draft{}, err
		}
		return projectDraft(d, sz, true, false)
	},
}

// --- google.draft.create, google.draft.update ---

// DraftCreateIn is a new draft: a message as google.message.send takes it, saved instead of sent.
type DraftCreateIn struct {
	To        []string `json:"to,omitempty" kelso:"summary,target" doc:"Recipients: ann@example.com or Ann <ann@example.com>. ASCII addresses only." jsonschema:"maxLength=400,pattern=^(((\\x22[^\\x00-\\x1f\\x7f\\x22\\x5c]+\\x22|[^\\x00-\\x1f\\x7f<>\\x22\\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+)$"`
	Cc        []string `json:"cc,omitempty" kelso:"summary,target" doc:"Copy recipients, as to." jsonschema:"maxLength=400,pattern=^(((\\x22[^\\x00-\\x1f\\x7f\\x22\\x5c]+\\x22|[^\\x00-\\x1f\\x7f<>\\x22\\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+)$"`
	Bcc       []string `json:"bcc,omitempty" kelso:"summary,target" doc:"Blind copy recipients, as to." jsonschema:"maxLength=400,pattern=^(((\\x22[^\\x00-\\x1f\\x7f\\x22\\x5c]+\\x22|[^\\x00-\\x1f\\x7f<>\\x22\\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+)$"`
	Subject   string   `json:"subject" kelso:"summary_trim=60,free_text" doc:"Subject, one line." jsonschema:"maxLength=500"`
	Body      string   `json:"body" kelso:"free_text" doc:"Message text (plain text), up to the connection's max_body_chars characters (200000 unless the owner set it)."`
	ThreadID  string   `json:"thread_id,omitempty" kelso:"summary" doc:"Reply draft: the thread_id of the message answered, from google.message.get. Give in_reply_to too. A call that goes by Google's MCP server does without; it answers the newest message of the conversation, and Google puts that message's text below the draft's." jsonschema:"maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	InReplyTo string   `json:"in_reply_to,omitempty" doc:"Reply draft: the message_id of the message answered, like <id@host>, from google.message.get." jsonschema:"maxLength=900,pattern=^<[^<>\\s]+@[^<>\\s]+>$"`
	// References (1.12.0): as google.message.send's.
	References []string `json:"references,omitempty" doc:"Reply draft, with in_reply_to: the references of the message answered, from google.message.get, root first. The reply's References header is these ids, then in_reply_to; without them it is in_reply_to alone. Each a Message-ID like <id@host>; at most the connection's max_items." jsonschema:"maxLength=900,pattern=^<[^<>\\s]+@[^<>\\s]+>$"`
}

// DraftUpdateIn replaces a draft's content: recipients, subject and text all come from the input.
type DraftUpdateIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"Draft id." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	DraftCreateIn
}

// sendIn is a draft input as google.message.send's input, which toDraft checks.
func (in DraftCreateIn) sendIn() MessageSendIn { return MessageSendIn(in) }

func (in DraftCreateIn) recipients() map[string][]string {
	all := make([]string, 0, len(in.To)+len(in.Cc)+len(in.Bcc))
	all = append(append(append(all, in.To...), in.Cc...), in.Bcc...)
	return map[string][]string{recipientTarget: all}
}

// draftID is the target canonicaliser of a draft id: checked, kept as it is.
func draftID(_ kit.Ctx, v string) (string, error) {
	if !validID(v) {
		return "", invalidInput("input.id: not a draft id")
	}
	return v, nil
}

var (
	draftTargets      = kit.Targets{"to": canonicalAddress, "cc": canonicalAddress, "bcc": canonicalAddress, recipientTarget: canonicalAddress}
	draftWriteTargets = kit.Targets{"id": draftID, "to": canonicalAddress, "cc": canonicalAddress, "bcc": canonicalAddress,
		recipientTarget: canonicalAddress}
)

// draftMessage is the message part of a draft write: the composed message and the thread it replies in.
func draftMessage(ctx kit.Ctx, in DraftCreateIn) (map[string]string, error) {
	d, err := toDraft(ctx, in.sendIn())
	if err != nil {
		return nil, err
	}
	raw, err := d.rfc5322()
	if err != nil {
		return nil, invalidInput("input: the message can't be composed")
	}
	msg := map[string]string{"raw": encodeRaw(raw)}
	if in.ThreadID != "" {
		msg["threadId"] = in.ThreadID
	}
	return msg, nil
}

// saved projects a draft write's answer.
func saved(d *gmailDraft) (DraftSaved, error) {
	s, ok := summarizeDraft(d, defaultMaxRecipients, defaultMaxBodyChars) // only the ids are kept
	if !ok {
		return DraftSaved{}, kit.ErrUpstreamBody
	}
	return DraftSaved{ID: s.ID, Version: s.Version, ThreadID: s.ThreadID}, nil
}

// draftNote is the risk note every draft write that doesn't send carries.
const draftNote = "Saves a draft in this mailbox only: nothing is sent, and sending it is google.draft.send, decided on its own."

// DraftCreate saves a new draft. It is not outward (nothing leaves the mailbox), so it is risk 2; the recipients
// are still target fields (to, cc, bcc and the rule field recipient), so a policy can keep drafts to the people
// mail may go to. A retry would save a second draft, so it is never retried.
var DraftCreate = kit.Op[DraftCreateIn, DraftSaved]{
	ID: "google.draft.create", Version: 1, Title: "Save a mail draft",
	Summary:    `Save a mail draft in {connection} to {to} cc {cc} bcc {bcc}: "{subject|trim:60}"`,
	Targets:    draftTargets,
	RuleFields: func(in DraftCreateIn) map[string][]string { return in.recipients() },
	Preview: func(ctx kit.Ctx, in DraftCreateIn) (kit.Preview, error) {
		d, err := toDraft(ctx, in.sendIn())
		if err != nil {
			return kit.Preview{}, err
		}
		text, lookalikes := renderMail(ctx, d, in.ThreadID)
		notes := []string{draftNote}
		if kit.ByTool(ctx) && in.ThreadID != "" {
			notes = append(notes, quoteNote)
		}
		notes = append(notes, linkNotes(ctx, d.Body)...)
		return kit.Preview{After: text, Text: text, RiskNotes: append(notes, lookalikes...)}, nil
	},
	Run: func(ctx kit.Ctx, in DraftCreateIn) (DraftSaved, error) {
		if kit.ByTool(ctx) {
			return createDraftByTool(ctx, in)
		}
		msg, err := draftMessage(ctx, in)
		if err != nil {
			return DraftSaved{}, err
		}
		var d gmailDraft
		if err := do(ctx, ctx.Request("POST", routeDrafts, kit.JSON(map[string]any{"message": msg})), &d); err != nil {
			return DraftSaved{}, err
		}
		return saved(&d)
	},
}

// previewDraft reads a draft for a preview: google.draft.get itself as a declared op read (kit.ReadOp), so the
// approver sees it screened as that op's output. Fields full reads the whole message (Gmail's full format, any size);
// fields minimal reads its headers and snippet only (metadata).
func previewDraft(ctx kit.Ctx, id string, fields kit.Fields) (Draft, error) {
	if !validID(id) {
		return Draft{}, invalidInput("input.id: not a draft id")
	}
	var d Draft
	err := kit.ReadOp(ctx, DraftGet.ID, DraftGetIn{ID: id, View: kit.View{Fields: fields}}, &d)
	return d, err
}

// readRawDraft reads a draft for the preview of a write whose Run reads it raw (send, update): google.draft.raw.get
// as a declared op read, so the approver sees the bytes Run checks and send sends (parseRawMessage), screened as that
// op's output, not Gmail's own reading of them.
func readRawDraft(ctx kit.Ctx, id string) (Draft, error) {
	if !validID(id) {
		return Draft{}, invalidInput("input.id: not a draft id")
	}
	var d Draft
	err := kit.ReadOp(ctx, DraftRawGet.ID, DraftRawGetIn{ID: id}, &d)
	return d, err
}

// undisplayedNote is the risk note of a preview whose draft has content its text doesn't show.
const undisplayedNote = "The draft contains content the preview cannot show (an inline image, an HTML part next to the text, " +
	"or a part in an unknown charset)."

// undisplayed reports whether a message has content, attachments aside, that bodyText (which read its text from the
// parts of kind from) doesn't show: a part of another media type, a text part of the kind bodyText passed over, a
// text part in a charset decodeCharset doesn't know, or parts nested deeper than it reads. Of a multipart/alternative
// only one alternative counts: a fully shown one when there is one.
func undisplayed(payload *gmailPart, from bodySource) bool {
	var walk func(p *gmailPart, depth int) (shown, hidden bool)
	walk = func(p *gmailPart, depth int) (bool, bool) {
		if depth > maxPartDepth {
			return false, true
		}
		if p.isAttachment() {
			return false, false
		}
		mt, _, _ := mime.ParseMediaType(p.MimeType)
		if mt == "" {
			mt = strings.ToLower(strings.TrimSpace(p.MimeType))
		}
		if strings.HasPrefix(mt, "multipart/") {
			shown, hidden := false, false
			for i := range p.Parts {
				s, h := walk(&p.Parts[i], depth+1)
				if mt == "multipart/alternative" && s && !h {
					return true, false
				}
				shown, hidden = shown || s, hidden || h
			}
			return shown, hidden
		}
		b, ok := decodeData(p.Body.Data)
		if !ok {
			return false, true
		}
		if len(b) == 0 {
			return false, false
		}
		switch mt {
		case "text/plain", "text/html":
			if _, known := decodeCharset(b, p.charset()); !known {
				return false, true
			}
			if (mt == "text/plain") == (from == bodyPlain) {
				return true, false
			}
		}
		return false, true
	}
	if payload == nil {
		return false
	}
	_, hidden := walk(payload, 0)
	return hidden
}

// renderDraft is the approver's view of a draft as read: recipients address first, subject and text, in the
// layout of renderMail.
func renderDraft(ctx kit.Ctx, d Draft) string {
	var b strings.Builder
	b.WriteString("From: " + ctx.Connection().Label + "\n")
	line := func(name string, ms []Mailbox) {
		if len(ms) == 0 {
			return
		}
		parts := make([]string, len(ms))
		for i, m := range ms {
			parts[i] = previewMailbox(m)
		}
		b.WriteString(name + ": " + strings.Join(parts, ", ") + "\n")
	}
	line("To", d.To)
	line("Cc", d.Cc)
	line("Bcc", d.Bcc)
	b.WriteString("Subject: " + oneLine(d.Subject) + "\n")
	if d.ThreadID != "" && d.InReplyTo != "" {
		b.WriteString("Reply in thread " + d.ThreadID + " to " + d.InReplyTo + "\n")
	}
	if len(d.Attachments) > 0 {
		names := make([]string, len(d.Attachments))
		for i, a := range d.Attachments {
			size := "unknown size"
			if a.Size != nil {
				size = strconv.FormatInt(*a.Size, 10) + " bytes"
			}
			names[i] = strconv.Quote(a.Name) + " (" + size + ", " + a.Type + ")"
		}
		b.WriteString("Attachments: " + strings.Join(names, ", ") + "\n")
	}
	b.WriteString("\n" + normalizeNewlines(d.Body))
	return b.String()
}

// previewMailbox shows a mailbox address first, the display name after it in parentheses.
func previewMailbox(m Mailbox) string {
	name := oneLine(m.Name)
	switch {
	case m.Address == "":
		return name
	case name == "":
		return m.Address
	}
	return m.Address + " (" + name + ")"
}

// DraftUpdate replaces a draft's content with the input's. Like create it is not outward (risk 2); repeating it
// gives the same draft. The preview reads the draft as google.draft.raw.get (a declared read) for the Before view.
//
// It replaces only a draft shaped as kelso composes one: a plain text, no attachments (plainDraft). A draft with
// attachments, or with HTML or other parts (one composed in Gmail or another client), is refused with conflict
// rather than replaced: a replacement would drop its attachments and formatting, a loss a risk-2 change doesn't
// get to make. Run reads the draft (kit.Read of google.draft.raw.get) and checks this before the PUT; such a draft
// is changed in Gmail, or deleted with google.draft.delete (a person decides) and saved anew.
var DraftUpdate = kit.Op[DraftUpdateIn, DraftSaved]{
	ID: "google.draft.update", Version: 1, Title: "Change a mail draft",
	Summary:    `Replace mail draft {id} in {connection} with mail to {to} cc {cc} bcc {bcc}: "{subject|trim:60}"`,
	Targets:    draftWriteTargets,
	RuleFields: func(in DraftUpdateIn) map[string][]string { return in.recipients() },
	Preview: func(ctx kit.Ctx, in DraftUpdateIn) (kit.Preview, error) {
		d, err := toDraft(ctx, in.sendIn())
		if err != nil {
			return kit.Preview{}, err
		}
		before, err := readRawDraft(ctx, in.ID)
		if err != nil {
			return kit.Preview{}, err
		}
		after, lookalikes := renderMail(ctx, d, in.ThreadID)
		notes := []string{draftNote, "Replaces the draft's recipients, subject and text with the ones shown.",
			"A draft with attachments or HTML content (composed in Gmail) is not replaced: the change is refused."}
		if len(before.Attachments) > 0 {
			notes = append(notes, "As the draft reads now, the change is refused: it has "+strconv.Itoa(len(before.Attachments))+" attachment(s).")
		}
		if before.Undisplayed {
			notes = append(notes, undisplayedNote)
		}
		if kit.ByTool(ctx) {
			if before.Quoted {
				notes = append(notes, "The text of the message answered stays below the text shown. This preview doesn't show it.")
			}
			notes = append(notes, linkNotes(ctx, d.Body)...)
			if why := cantReplaceByTool(before, d, in.ThreadID); why != "" {
				notes = append(notes, "As the draft reads now, the change is refused: "+why+".")
			}
		}
		return kit.Preview{Before: renderDraft(ctx, before), After: after, RiskNotes: append(notes, lookalikes...)}, nil
	},
	Run: func(ctx kit.Ctx, in DraftUpdateIn) (DraftSaved, error) {
		if !validID(in.ID) {
			return DraftSaved{}, invalidInput("input.id: not a draft id")
		}
		if kit.ByTool(ctx) {
			return updateDraftByTool(ctx, in)
		}
		msg, err := draftMessage(ctx, in.DraftCreateIn)
		if err != nil {
			return DraftSaved{}, err
		}
		var rd gmailRawDraft
		if err := read(ctx, DraftRawGet.ID, draftRequest(ctx, in.ID, "raw"), &rd); err != nil {
			return DraftSaved{}, err
		}
		cur, _, err := rd.parse()
		if err != nil {
			return DraftSaved{}, err
		}
		if !plainDraft(cur.Message.Payload) {
			return DraftSaved{}, &kit.CallError{Code: problem.Conflict, Reason: "the draft has attachments or content other " +
				"than plain text, which replacing it would drop; change it in Gmail"}
		}
		var d gmailDraft
		req := ctx.Request("PUT", routeDraft, kit.Path(in.ID), kit.JSON(map[string]any{"id": in.ID, "message": msg}))
		if err := do(ctx, req, &d); err != nil {
			return DraftSaved{}, err
		}
		return saved(&d)
	},
}

// hasHTML reports whether a message has an HTML text, attachments aside.
func hasHTML(p *gmailPart, depth int) bool {
	if p == nil || depth > maxPartDepth || p.isAttachment() {
		return false
	}
	if mt, _, _ := mime.ParseMediaType(p.MimeType); mt == "text/html" {
		return true
	}
	return slices.ContainsFunc(p.Parts, func(c gmailPart) bool { return hasHTML(&c, depth+1) })
}

// plainDraft reports whether a draft's message is shaped as kelso composes one: a single text/plain part that is
// not an attachment, or what Google's tools made of a plain text. A quote below it would be lost.
func plainDraft(p *gmailPart) bool {
	if is, quoted := toolForm(p); is {
		return !quoted
	}
	if p == nil || len(p.Parts) > 0 || p.isAttachment() {
		return false
	}
	mt, _, _ := mime.ParseMediaType(p.MimeType)
	return mt == "text/plain"
}

// --- google.draft.delete ---

// DraftDeleteIn names the draft to delete.
type DraftDeleteIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"Draft id." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
}

// DraftDelete deletes a draft. Gmail deletes a draft for good (it doesn't go to the trash), so the op is
// destructive and irreversible: a floor op, decided by a person. The preview reads the draft as google.draft.get
// with fields minimal (Gmail's metadata format: recipients, subject and Gmail's snippet of the text), so a draft too
// large to read whole, as one with large attachments, can still be deleted. A draft Gmail reports gone is already_gone, so a retry after a lost answer doesn't
// record the delete as failed.
var DraftDelete = kit.Op[DraftDeleteIn, Deleted]{
	ID: "google.draft.delete", Version: 1, Title: "Delete a mail draft",
	Summary: "Delete mail draft {id} in {connection}",
	Targets: kit.Targets{"id": draftID},
	Preview: func(ctx kit.Ctx, in DraftDeleteIn) (kit.Preview, error) {
		d, err := previewDraft(ctx, in.ID, kit.FieldsMinimal)
		if err != nil {
			return kit.Preview{}, err
		}
		d.Body = d.Snippet // metadata has no text: the snippet is its start
		text := renderDraft(ctx, d)
		return kit.Preview{Before: text, Text: "Deletes this draft:\n" + text,
			RiskNotes: []string{"Deletes the draft for good: Gmail doesn't keep deleted drafts in the trash. Nothing is sent.",
				"The preview shows the start of the draft's text only (Gmail's snippet), not its attachments."}}, nil
	},
	Run: func(ctx kit.Ctx, in DraftDeleteIn) (Deleted, error) {
		if !validID(in.ID) {
			return Deleted{}, invalidInput("input.id: not a draft id")
		}
		err := do(ctx, ctx.Request("DELETE", routeDraft, kit.Path(in.ID)), nil)
		return deleted(err)
	},
}

// deleted maps a delete's answer: a 404 or 410 is already gone, not a failure.
func deleted(err error) (Deleted, error) {
	var se *kit.Error
	switch {
	case err == nil:
		return Deleted{Deleted: true}, nil
	case errors.As(err, &se) && (se.Status == 404 || se.Status == 410):
		return Deleted{AlreadyGone: true}, nil
	}
	return Deleted{}, err
}

// --- google.draft.send ---

// DraftSendIn sends one version of a draft to the recipients it names. The recipients are given explicitly, as for
// google.message.send, so policy and the approval see every one of them; they must be the draft's, exactly.
type DraftSendIn struct {
	ID      string   `json:"id" kelso:"summary,target" doc:"Draft id." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	Version string   `json:"version" kelso:"summary" doc:"The draft's version (its message id), from google.draft.get, list, create or update. The send is refused if the draft has changed since." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	To      []string `json:"to,omitempty" kelso:"summary,target" doc:"The draft's recipients, all of them and no others: policy decides on them, and the send is refused if the draft's differ." jsonschema:"maxLength=400,pattern=^(((\\x22[^\\x00-\\x1f\\x7f\\x22\\x5c]+\\x22|[^\\x00-\\x1f\\x7f<>\\x22\\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+)$"`
	Cc      []string `json:"cc,omitempty" kelso:"summary,target" doc:"The draft's copy recipients, exactly, as to." jsonschema:"maxLength=400,pattern=^(((\\x22[^\\x00-\\x1f\\x7f\\x22\\x5c]+\\x22|[^\\x00-\\x1f\\x7f<>\\x22\\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+)$"`
	Bcc     []string `json:"bcc,omitempty" kelso:"summary,target" doc:"The draft's blind copy recipients, exactly, as to." jsonschema:"maxLength=400,pattern=^(((\\x22[^\\x00-\\x1f\\x7f\\x22\\x5c]+\\x22|[^\\x00-\\x1f\\x7f<>\\x22\\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+)$"`
}

// recipientLists are the checked recipients of a send, per header, in canonical form; a recipient named twice
// counts once, in the first list that names it (as toDraft composes them).
type recipientLists struct{ To, Cc, Bcc []string }

func (r recipientLists) count() int { return len(r.To) + len(r.Cc) + len(r.Bcc) }

// sendRecipients checks a draft send's input: every recipient a mail address, at least one, at most the
// connection's max_recipients.
func sendRecipients(ctx kit.Ctx, in DraftSendIn) (recipientLists, []address, error) {
	most, err := maxRecipients(ctx)
	if err != nil {
		return recipientLists{}, nil, err
	}
	var out recipientLists
	var all []address
	seen := map[string]bool{}
	for _, l := range []struct {
		name string
		from []string
		into *[]string
	}{{"to", in.To, &out.To}, {"cc", in.Cc, &out.Cc}, {"bcc", in.Bcc, &out.Bcc}} {
		for i, s := range l.from {
			a, err := parseAddress(s)
			if err != nil {
				return recipientLists{}, nil, invalidInput("input." + l.name + "[" + strconv.Itoa(i) + "]: " + err.Error())
			}
			if seen[a.canonical()] {
				continue
			}
			seen[a.canonical()] = true
			*l.into = append(*l.into, a.canonical())
			all = append(all, a)
		}
	}
	switch n := out.count(); {
	case n == 0:
		return recipientLists{}, nil, invalidInput("input: give the draft's recipients in to, cc and bcc")
	case n > most:
		return recipientLists{}, nil, invalidInput("input: at most " + strconv.Itoa(most) + " recipients in to, cc and bcc together (the connection's max_recipients)")
	}
	if !validID(in.ID) {
		return recipientLists{}, nil, invalidInput("input.id: not a draft id")
	}
	if !validID(in.Version) {
		return recipientLists{}, nil, invalidInput("input.version: not a draft version")
	}
	return out, all, nil
}

// draftRecipients reads every recipient of a draft as Gmail will send it, from its To, Cc and Bcc headers as
// written, with no cap. ok is false when a header doesn't parse as a list of mail addresses: the service would
// still send to whatever it reads there, and the input can't name it.
func draftRecipients(p *gmailPart) (recipientLists, bool) {
	var out recipientLists
	seen := map[string]bool{}
	for _, h := range []struct {
		name string
		into *[]string
	}{{"To", &out.To}, {"Cc", &out.Cc}, {"Bcc", &out.Bcc}} {
		if p == nil {
			return recipientLists{}, false
		}
		for _, hd := range p.Headers {
			if !strings.EqualFold(hd.Name, h.name) || strings.TrimSpace(hd.Value) == "" {
				continue
			}
			list, err := addressParser.ParseList(strings.ToValidUTF8(hd.Value, "�"))
			if err != nil {
				return recipientLists{}, false
			}
			for _, a := range list {
				mb, ok := toMailbox(a)
				if !ok {
					return recipientLists{}, false
				}
				if !seen[mb.Address] {
					seen[mb.Address] = true
					*h.into = append(*h.into, mb.Address)
				}
			}
		}
	}
	return out, true
}

// sameRecipients reports whether two recipient lists name the same people in the same headers, order aside.
func sameRecipients(a, b recipientLists) bool {
	eq := func(x, y []string) bool {
		x, y = slices.Clone(x), slices.Clone(y)
		slices.Sort(x)
		slices.Sort(y)
		return slices.Equal(x, y)
	}
	return eq(a.To, b.To) && eq(a.Cc, b.Cc) && eq(a.Bcc, b.Bcc)
}

// checkDraftSend checks a send against the draft as Gmail has it now (a declared read of google.draft.raw.get):
// the version the input names, and exactly the recipients it names. The send is refused as a conflict otherwise.
func checkDraftSend(raw *gmailDraft, version string, want recipientLists) error {
	if raw == nil || raw.Message == nil || !validID(raw.Message.ID) {
		return kit.ErrUpstreamBody
	}
	have, ok := draftRecipients(raw.Message.Payload)
	return checkSend(raw.Message.ID, version, have, ok, want)
}

// checkSend is checkDraftSend on a draft's version and recipients; readable is false when one of them can't be read.
func checkSend(now, version string, have recipientLists, readable bool, want recipientLists) error {
	if now != version {
		return &kit.CallError{Code: problem.Conflict,
			Reason: "the draft has changed since version " + version + "; read it again and send its current version"}
	}
	if !readable {
		return &kit.CallError{Code: problem.Conflict,
			Reason: "the draft has a recipient kelso can't read; change it in Gmail or with google.draft.update"}
	}
	if !sameRecipients(have, want) {
		return &kit.CallError{Code: problem.Conflict, Reason: "to, cc and bcc must name exactly the draft's recipients: " + describeLists(have)}
	}
	return nil
}

func describeLists(r recipientLists) string {
	var parts []string
	for _, l := range []struct {
		name string
		as   []string
	}{{"to", r.To}, {"cc", r.Cc}, {"bcc", r.Bcc}} {
		if len(l.as) > 0 {
			parts = append(parts, l.name+" "+strings.Join(l.as, ", "))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "; ")
}

// DraftSend sends a draft as the connection's account: outward and final, at the risk of google.message.send and
// never retried. Policy decides on the recipients the input names; the preview shows them with the draft's subject
// and text as google.draft.raw.get reads it (screened); Run reads the draft again in raw form (kit.Read of
// google.draft.raw.get, a declared read) and sends only if it is still the version the input names, to exactly those
// recipients, so a draft changed after the approval (by its owner, or by google.draft.update) is refused rather than
// sent unseen. It then sends the bytes it checked, not whatever the draft holds by then (draftSendBody).
var DraftSend = kit.Op[DraftSendIn, Sent]{
	ID: "google.draft.send", Version: 1, Title: "Send a mail draft",
	Summary: `Send mail draft {id} (version {version}) from {connection} to {to} cc {cc} bcc {bcc}`,
	Targets: draftWriteTargets,
	RuleFields: func(in DraftSendIn) map[string][]string {
		all := make([]string, 0, len(in.To)+len(in.Cc)+len(in.Bcc))
		all = append(append(append(all, in.To...), in.Cc...), in.Bcc...)
		return map[string][]string{recipientTarget: all}
	},
	Preview: func(ctx kit.Ctx, in DraftSendIn) (kit.Preview, error) {
		want, addrs, err := sendRecipients(ctx, in)
		if err != nil {
			return kit.Preview{}, err
		}
		dr, err := readRawDraft(ctx, in.ID)
		if err != nil {
			return kit.Preview{}, err
		}
		// The recipients as the input names them (the policy decided on them, Run checks them against the draft),
		// with the draft's subject and text as read.
		d := dr.to(want, addrs)
		if kit.ByTool(ctx) {
			d = d.asTool()
		}
		pv := previewOf(ctx, d, dr.answers())
		if dr.Version != in.Version {
			pv.RiskNotes = append(pv.RiskNotes, "As the draft reads now, the send is refused: it has changed since version "+in.Version+".")
		}
		if read, ok := readableLists(dr); ok && !sameRecipients(read, want) {
			pv.RiskNotes = append(pv.RiskNotes, "As the draft reads now, the send is refused: its recipients are not the ones shown.")
		}
		if kit.ByTool(ctx) {
			pv.RiskNotes = append(pv.RiskNotes, "Google's MCP server sends the text shown as a new mail, without any formatting. The draft stays in the mailbox.")
			if why := cantSendByTool(dr); why != "" {
				pv.RiskNotes = append(pv.RiskNotes, "As the draft reads now, the send is refused: "+why+".")
			}
			return pv, nil
		}
		if n := len(dr.Attachments); n > 0 {
			if total := dr.Truncated["attachments"]; total != nil {
				n = *total
			}
			pv.RiskNotes = append(pv.RiskNotes, "The draft's "+strconv.Itoa(n)+" attachment(s) are sent with it; the preview lists them but doesn't show their content.")
		}
		if dr.Undisplayed {
			pv.RiskNotes = append(pv.RiskNotes, undisplayedNote+" It is sent with the draft.")
		}
		if dr.Quoted {
			pv.RiskNotes = append(pv.RiskNotes, "The text of the message answered is sent below the draft's own, and the preview may not show it.")
		}
		if _, cut := dr.Truncated["body"]; cut {
			pv.RiskNotes = append(pv.RiskNotes, "The text is longer than the preview shows.")
		}
		if note := cutNote(dr.Truncated); note != "" {
			pv.RiskNotes = append(pv.RiskNotes, note)
		}
		return pv, nil
	},
	Run: func(ctx kit.Ctx, in DraftSendIn) (Sent, error) {
		want, addrs, err := sendRecipients(ctx, in)
		if err != nil {
			return Sent{}, err
		}
		if kit.ByTool(ctx) {
			return sendDraftByTool(ctx, in, want, addrs)
		}
		var rd gmailRawDraft
		if err := read(ctx, DraftRawGet.ID, draftRequest(ctx, in.ID, "raw"), &rd); err != nil {
			return Sent{}, err
		}
		d, raw, err := rd.parse()
		if err != nil {
			return Sent{}, err
		}
		if err := checkDraftSend(d, in.Version, want); err != nil {
			return Sent{}, err
		}
		body, err := draftSendBody(in.ID, raw, d.Message.ThreadID)
		if err != nil {
			return Sent{}, err
		}
		var m gmailMessage
		if err := do(ctx, ctx.Request("POST", routeDraftSend, kit.JSON(body)), &m); err != nil {
			return Sent{}, err
		}
		out := Sent{ID: m.ID, ThreadID: m.ThreadID}
		out.Labels = validLabels(m.LabelIDs, &out.Truncated)
		return out, nil
	},
}

// to is the draft as a mail to the recipients that a send names: addrs, sorted into the headers by want.
func (d Draft) to(want recipientLists, addrs []address) draft {
	out := draft{Subject: d.Subject, Body: d.Body, InReplyTo: d.InReplyTo}
	for _, a := range addrs {
		switch {
		case slices.Contains(want.To, a.canonical()):
			out.To = append(out.To, a)
		case slices.Contains(want.Cc, a.canonical()):
			out.Cc = append(out.Cc, a)
		default:
			out.Bcc = append(out.Bcc, a)
		}
	}
	return out
}

// answers is the conversation that the draft is a reply in, "" when it is none: Gmail gives every draft a conversation.
func (d Draft) answers() string {
	if d.InReplyTo == "" {
		return ""
	}
	return d.ThreadID
}

// maxDraftSendBytes bounds the request google.draft.send sends: the manifest's max_request_bytes (kit's default),
// less room for the JSON around the message.
const maxDraftSendBytes = kit.DefaultMaxRequestBytes - 1024

// draftSendBody is the request of users.drafts.send that sends exactly the checked message: the draft's id with
// the raw bytes Run read and checked, and its thread. Gmail saves that message to the draft and sends it in one
// call, so a change saved to the draft after the check (in Gmail, or by google.draft.update) is replaced by the
// checked version, never sent. A draft too large for one request is refused: kelso doesn't send what it can't
// send whole.
func draftSendBody(id string, raw []byte, thread string) (map[string]any, error) {
	enc := encodeRaw(raw)
	if len(enc) > maxDraftSendBytes {
		return nil, &kit.CallError{Code: problem.Conflict, Reason: "the draft is too large to send through kelso (" +
			strconv.Itoa(len(raw)) + " bytes; attachments count); send it in Gmail"}
	}
	msg := map[string]string{"raw": enc}
	if validID(thread) {
		msg["threadId"] = thread
	}
	return map[string]any{"id": id, "message": msg}, nil
}

// readableLists are a screened draft's recipients for the preview's comparison; ok is false when an address is
// hidden (masked or unreadable), and then the preview compares nothing: Run decides on the draft itself.
func readableLists(d Draft) (recipientLists, bool) {
	var out recipientLists
	seen := map[string]bool{}
	for _, l := range []struct {
		ms   []Mailbox
		into *[]string
	}{{d.To, &out.To}, {d.Cc, &out.Cc}, {d.Bcc, &out.Bcc}} {
		for _, m := range l.ms {
			if m.Address == "" || !validAddr(m.Address) {
				return recipientLists{}, false
			}
			if !seen[m.Address] {
				seen[m.Address] = true
				*l.into = append(*l.into, m.Address)
			}
		}
	}
	return out, true
}

// cutNote names what else of a draft the preview shows cut short (truncated, the body and attachments aside, which
// have their own notes): the subject past max_body_chars, recipients past max_recipients. It is sent whole.
func cutNote(t kit.Truncated) string {
	var parts []string
	for _, field := range slices.Sorted(maps.Keys(t)) {
		if field == "body" || field == "attachments" {
			continue
		}
		part := strings.ReplaceAll(field, "_", " ")
		if n := t[field]; n != nil {
			part += " (" + strconv.Itoa(*n) + " in all)"
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return ""
	}
	return "The preview shows these cut short; the draft is sent whole: " + strings.Join(parts, ", ") + "."
}
