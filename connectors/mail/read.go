package mail

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// --- mail.folder.list ---

// FolderListIn lists the folders.
type FolderListIn struct{}

// Folder is one folder.
type Folder struct {
	Name     string `json:"name" doc:"The folder's name; pass it as folder."`
	Role     string `json:"role,omitempty" doc:"Its special use, when the server marks one: drafts, sent, trash, junk, archive, all or flagged."`
	Messages uint32 `json:"messages" doc:"Messages in the folder."`
	Unseen   uint32 `json:"unseen,omitempty" doc:"Messages without \\Seen."`
}

// FolderListOut is the folders inside the connection's folder limit.
type FolderListOut struct {
	Items     []Folder      `json:"items"`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

var roles = map[string]string{`\drafts`: "drafts", `\sent`: "sent", `\trash`: "trash", `\junk`: "junk",
	`\archive`: "archive", `\all`: "all", `\flagged`: "flagged"}

// FolderList lists the folders the connection may read. A folder that can't hold messages (\Noselect) is left out.
var FolderList = kit.Op[FolderListIn, FolderListOut]{
	ID: "mail.folder.list", Version: 1, Title: "List mail folders", Summary: "List the mail folders of {connection}",
	Run: func(ctx kit.Ctx, _ FolderListIn) (FolderListOut, error) {
		res, err := call(ctx, kit.VerbList, kit.MailArgs{}, nil)
		if err != nil {
			return FolderListOut{}, err
		}
		out := FolderListOut{Items: []Folder{}}
		var unnamed int
		for _, f := range res.Folders {
			if slices.ContainsFunc(f.Attrs, func(a string) bool {
				return strings.EqualFold(a, `\Noselect`) || strings.EqualFold(a, `\NonExistent`)
			}) {
				continue // not a folder that holds messages: not a cut
			}
			if kit.CheckMailFolder(f.Name) != nil {
				unnamed++ // a name no op could take
				continue
			}
			fo := Folder{Name: f.Name}
			for _, a := range f.Attrs {
				if r, ok := roles[strings.ToLower(a)]; ok && fo.Role == "" {
					fo.Role = r
				}
			}
			if f.Status != nil {
				fo.Messages, fo.Unseen = f.Status.Messages, f.Status.Unseen
			}
			out.Items = append(out.Items, fo)
		}
		if unnamed > 0 {
			out.Truncated.Cut("items", len(out.Items)+unnamed)
		}
		return out, nil
	},
}

// --- listing ---

// defaultLimit is the page size of list, search and draft list when the input names none; the connection's
// max_items bounds it (settings.go).
const defaultLimit = 25

// listMessages lists a folder's messages matching crit, newest first, a page at a time. The service cursor is
// "<uidvalidity>.<uid>": the next page holds the UIDs below uid. A cursor of another UIDVALIDITY (the folder was
// rebuilt) is cursor_invalid.
func listMessages(ctx kit.Ctx, folder string, crit *kit.MailCriteria, page kit.PageInput) (kit.Page[MessageSummary], error) {
	most, err := maxItems(ctx)
	if err != nil {
		return kit.Page[MessageSummary]{}, err
	}
	limit := kit.Limit(page.Limit, min(defaultLimit, most), most)
	var wantV uint32
	if page.Cursor != "" {
		v, before, ok := kit.ParseMailToken(page.Cursor)
		if !ok {
			return kit.Page[MessageSummary]{}, kit.ErrCursorInvalid
		}
		wantV = v
		below := kit.MailCriteria{Not: &kit.MailCriteria{UIDFrom: before}}
		if crit == nil {
			crit = &below
		} else {
			crit = &kit.MailCriteria{All: []kit.MailCriteria{*crit, below}}
		}
	}
	res, err := call(ctx, kit.VerbSearch, kit.MailArgs{Folder: folder, Criteria: crit, Limit: wireCount(min(limit, math.MaxInt-1) + 1)}, nil)
	if err != nil {
		return kit.Page[MessageSummary]{}, err
	}
	if res.Mailbox == nil || res.Mailbox.UIDValidity == 0 {
		return kit.Page[MessageSummary]{}, kit.ErrUpstreamBody
	}
	v := res.Mailbox.UIDValidity
	if wantV != 0 && wantV != v {
		return kit.Page[MessageSummary]{}, kit.ErrCursorInvalid
	}
	uids := slices.Clone(res.UIDs)
	slices.Sort(uids)
	out := kit.Page[MessageSummary]{Items: []MessageSummary{}, Complete: true}
	if len(uids) > limit {
		uids = uids[len(uids)-limit:]
		out.Next, out.Complete = kit.MailToken(v, uids[0]), false
	}
	if len(uids) == 0 {
		return out, nil
	}
	items, err := fetchSummaries(ctx, folder, v, uids)
	if err != nil {
		return kit.Page[MessageSummary]{}, err
	}
	out.Items = items
	return out, nil
}

// fetchChunk is how many UIDs one fetch_meta names: a large page is read in several, so its arguments stay well
// inside the tunnel's framing (mailwire.MaxArgsBytes) however large max_items is. It is a batch size, not a limit.
const fetchChunk = 1000

// fetchSummaries reads the metadata of uids (ascending) and returns their summaries newest first. A message gone
// meanwhile is left out.
func fetchSummaries(ctx kit.Ctx, folder string, v uint32, uids []uint32) ([]MessageSummary, error) {
	want := make(map[uint32]bool, len(uids))
	for _, u := range uids {
		want[u] = true
	}
	out := make([]MessageSummary, 0, len(uids))
	for chunk := range slices.Chunk(uids, fetchChunk) {
		res, err := kit.Mail(ctx, kit.VerbFetchMeta, kit.MailArgs{Folder: folder, UIDValidity: v, UIDs: chunk}, nil)
		if err != nil {
			return nil, err
		}
		if res.Code != kit.MailCodeNotFound && res.Code != kit.MailCodeHeld { // left out, as a message gone
			if err := resultError(res); err != nil {
				return nil, err
			}
		}
		for _, m := range res.Messages {
			if want[m.UID] {
				delete(want, m.UID) // once, should a server answer a UID twice
				out = append(out, summaryOf(ctx, folder, v, m))
			}
		}
	}
	slices.SortFunc(out, func(a, b MessageSummary) int { return cmp.Compare(uidOf(b.ID), uidOf(a.ID)) })
	return out, nil
}

func uidOf(id string) uint32 {
	_, _, u, _ := kit.ParseMailRef(id)
	return u
}

// --- mail.message.list ---

// MessageListIn lists a folder's messages.
type MessageListIn struct {
	kit.PageInput
	Folder string `json:"folder,omitempty" kelso:"summary,target" doc:"The folder; default INBOX." jsonschema:"maxLength=1024"`
	Unread bool   `json:"unread,omitempty" kelso:"summary" doc:"Only messages without \\Seen."`
}

var folderTargets = kit.Targets{"folder": canonicalFolder}

// MessageList lists a folder's messages, newest first.
var MessageList = kit.Op[MessageListIn, kit.Page[MessageSummary]]{
	ID: "mail.message.list", Version: 1, Title: "List mail", Summary: "List mail in folder {folder} of {connection}",
	Targets: folderTargets,
	Run: func(ctx kit.Ctx, in MessageListIn) (kit.Page[MessageSummary], error) {
		folder, err := folderOrInbox(in.Folder)
		if err != nil {
			return kit.Page[MessageSummary]{}, err
		}
		var crit *kit.MailCriteria
		if in.Unread {
			crit = &kit.MailCriteria{NoFlag: `\Seen`}
		}
		return listMessages(ctx, folder, crit, in.PageInput)
	},
}

func folderOrInbox(f string) (string, error) {
	if f == "" {
		return "INBOX", nil
	}
	return checkFolder("folder", f)
}

// --- mail.message.search ---

// MessageSearchIn searches a folder. Every criterion given must match; text criteria match substrings, without
// case, as the server compares them.
type MessageSearchIn struct {
	kit.PageInput
	Folder  string `json:"folder,omitempty" kelso:"summary,target" doc:"The folder; default INBOX." jsonschema:"maxLength=1024"`
	From    string `json:"from,omitempty" kelso:"summary" doc:"Text in the From header." jsonschema:"maxLength=200"`
	To      string `json:"to,omitempty" kelso:"summary" doc:"Text in the To header." jsonschema:"maxLength=200"`
	Subject string `json:"subject,omitempty" kelso:"summary_trim=60" doc:"Text in the subject." jsonschema:"maxLength=200"`
	Text    string `json:"text,omitempty" kelso:"summary_trim=60" doc:"Text anywhere in the headers or the body." jsonschema:"maxLength=200"`
	Since   string `json:"since,omitempty" kelso:"summary" doc:"Received on or after this day (YYYY-MM-DD)." jsonschema:"pattern=^[0-9]{4}-[0-9]{2}-[0-9]{2}$"`
	Before  string `json:"before,omitempty" kelso:"summary" doc:"Received before this day (YYYY-MM-DD)." jsonschema:"pattern=^[0-9]{4}-[0-9]{2}-[0-9]{2}$"`
	Unread  bool   `json:"unread,omitempty" kelso:"summary" doc:"Only messages without \\Seen."`
	Flagged bool   `json:"flagged,omitempty" kelso:"summary" doc:"Only messages with \\Flagged."`
}

// MessageSearch lists a folder's messages matching the criteria, newest first.
var MessageSearch = kit.Op[MessageSearchIn, kit.Page[MessageSummary]]{
	ID: "mail.message.search", Version: 1, Title: "Search mail",
	Summary: `Search mail in folder {folder} of {connection}`, Targets: folderTargets,
	Run: func(ctx kit.Ctx, in MessageSearchIn) (kit.Page[MessageSummary], error) {
		folder, err := folderOrInbox(in.Folder)
		if err != nil {
			return kit.Page[MessageSummary]{}, err
		}
		var all []kit.MailCriteria
		for _, c := range []kit.MailCriteria{{From: in.From}, {To: in.To}, {Subject: in.Subject}, {Text: in.Text},
			{Since: in.Since}, {Before: in.Before}} {
			if !emptyText(c) {
				all = append(all, c)
			}
		}
		if in.Unread {
			all = append(all, kit.MailCriteria{NoFlag: `\Seen`})
		}
		if in.Flagged {
			all = append(all, kit.MailCriteria{Flag: `\Flagged`})
		}
		if len(all) == 0 {
			return kit.Page[MessageSummary]{}, invalidInput("input: give at least one criterion")
		}
		crit := &kit.MailCriteria{All: all}
		if len(all) == 1 {
			crit = &all[0]
		}
		return listMessages(ctx, folder, crit, in.PageInput)
	},
}

// emptyText reports whether a single-field criterion holds only blank text.
func emptyText(c kit.MailCriteria) bool {
	return strings.TrimSpace(c.From+c.To+c.Subject+c.Text+c.Since+c.Before) == ""
}

// --- mail.message.get ---

// MessageGetIn reads one message.
type MessageGetIn struct {
	ID           string `json:"id" kelso:"summary,target" doc:"The message id (folder/uidvalidity/uid), from mail.message.list or search." jsonschema:"minLength=5,maxLength=1100"`
	MaxBodyChars int    `json:"max_body_chars,omitempty" doc:"Longest body returned, in characters (default 20000, at most the connection's max_body_chars)." jsonschema:"minimum=0"`
}

var idTargets = kit.Targets{"id": canonicalRef}

// defaultBodyChars is the longest body a read returns when the input names none; the connection's max_body_chars
// bounds it (settings.go).
const defaultBodyChars = 20000

// partBytes is the most read of one text part for a read of chars characters: the part as stored (in its transfer
// encoding, HTML with its markup) before it is decoded and cut to those characters. It follows the read, not the
// connection's max_body_chars, so raising the setting never makes a short read of a large message fetch more (and
// fail past the response size where it read before); the floor keeps a short read of a quoted-printable or HTML part
// finding its text: at least partBytesFloor, else partBytesPerChar bytes a character, as wide as the wire allows.
func partBytes(chars int) uint32 {
	if chars > math.MaxInt/partBytesPerChar {
		return wireCount(math.MaxInt)
	}
	return wireCount(max(partBytesPerChar*chars, partBytesFloor))
}

// The byte budget of a text part (partBytes): 4 bytes a character (UTF-8's widest) as the first build read, and never
// less than the budget the first build gave every read.
const (
	partBytesPerChar = 4
	partBytesFloor   = partBytesPerChar * defaultMaxBodyChars
)

// MessageGet reads one message: its metadata and its text (BODY.PEEK: reading never sets \Seen).
var MessageGet = kit.Op[MessageGetIn, Message]{
	ID: "mail.message.get", Version: 1, Title: "Read a mail message", Summary: "Read mail message {id} in {connection}",
	Targets: idTargets,
	Run: func(ctx kit.Ctx, in MessageGetIn) (Message, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return Message{}, err
		}
		return getMessage(ctx, r, in.MaxBodyChars)
	},
}

// getMessage reads one message with its text.
func getMessage(ctx kit.Ctx, r ref, maxChars int) (Message, error) {
	meta, err := call(ctx, kit.VerbFetchMeta, r.args(), nil)
	if err != nil {
		return Message{}, err
	}
	i := slices.IndexFunc(meta.Messages, func(m kit.MailMessage) bool { return m.UID == r.UID })
	if i < 0 {
		return Message{}, errGone
	}
	m := meta.Messages[i]
	out := Message{MessageSummary: summaryOf(ctx, r.Folder, r.UIDValidity, m)}
	parts, more := textParts(m.Structure)
	if len(parts) == 0 {
		out.BodyFrom = string(bodyNone)
		return out, nil
	}
	most, err := maxBodyChars(ctx)
	if err != nil {
		return Message{}, err
	}
	if maxChars <= 0 {
		maxChars = defaultBodyChars
	}
	maxChars = min(maxChars, most)
	a := r.args()
	for _, p := range parts {
		a.Sections = append(a.Sections, kit.MailSection{Part: p.Section, Max: partBytes(maxChars)})
	}
	texts, err := call(ctx, kit.VerbFetchText, a, nil)
	if err != nil {
		return Message{}, err
	}
	b, cut := bodyOf(parts, texts.Texts)
	text, cut2 := truncateRunes(b.Text, maxChars)
	out.Body, out.BodyFrom = text, string(b.From)
	switch {
	case cut || more:
		// The server cut a part at the bytes asked for, or the message has more text parts than are read: how long
		// the whole text is isn't known.
		out.Truncated.CutUnknown("body")
	case cut2:
		out.Truncated.Cut("body", utf8.RuneCountInString(b.Text))
	}
	if b.Hidden != "" {
		out.HasHiddenText = true
		var hiddenCut bool
		if out.HiddenText, hiddenCut = truncateRunes(b.Hidden, maxChars); hiddenCut {
			out.Truncated.Cut("hidden_text", utf8.RuneCountInString(b.Hidden))
		}
	}
	if out.Links = b.Links; b.LinksTotal > len(b.Links) {
		out.Truncated.Cut("links", b.LinksTotal)
	}
	return out, nil
}

// --- mail.thread.get ---

// ThreadGetIn reads the conversation of one message, a page at a time.
type ThreadGetIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"Any message of the conversation (folder/uidvalidity/uid)." jsonschema:"minLength=5,maxLength=1100"`
	kit.PageInput
}

// Thread is a page of one conversation in one folder: oldest first within the page. The first page holds the
// newest messages and next reads back to older ones, so a conversation longer than a page always shows its latest
// message.
type Thread struct {
	kit.Page[MessageSummary]
}

// maxThreadRefs bounds the message ids a thread search names (its own, the root and the nearest ancestors, as a
// summary trims references): two criteria each, which keeps the search well inside the verb gate's criteria bound
// (mailwire.MaxCriteriaNodes). The messages a page returns are bounded by the connection's max_items (settings.go).
const maxThreadRefs = 50

// ThreadGet reads a message's conversation in its folder: the messages whose Message-ID or References name the
// message's own id or one of its references (the root and the nearest ancestors), limit a page (default and at most
// the connection's max_items), newest first across pages and oldest first within one; the cursor is the UID below
// which the next page reads, as mail.message.list's. Messages of the conversation in other folders (a reply in
// Sent) are read per folder.
var ThreadGet = kit.Op[ThreadGetIn, Thread]{
	ID: "mail.thread.get", Version: 1, Title: "Read a mail conversation", Summary: "Read the conversation of mail message {id} in {connection}",
	Targets: idTargets,
	Run: func(ctx kit.Ctx, in ThreadGetIn) (Thread, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return Thread{}, err
		}
		var below uint32 // the next page's UIDs are below it; 0 on the first page
		if in.Cursor != "" {
			v, before, ok := kit.ParseMailToken(in.Cursor)
			if !ok || v != r.UIDValidity {
				return Thread{}, kit.ErrCursorInvalid
			}
			below = before
		}
		meta, err := call(ctx, kit.VerbFetchMeta, r.args(), nil)
		if err != nil {
			return Thread{}, err
		}
		i := slices.IndexFunc(meta.Messages, func(m kit.MailMessage) bool { return m.UID == r.UID })
		if i < 0 {
			return Thread{}, errGone
		}
		most, err := maxItems(ctx)
		if err != nil {
			return Thread{}, err
		}
		limit := kit.Limit(in.Limit, most, most)
		out := Thread{Page: kit.Page[MessageSummary]{Items: []MessageSummary{}, Complete: true}}
		own, refs := referencesOf(parseHeaderSection(meta.Messages[i].Header))
		ids := kit.MailReferences(refs, maxThreadRefs)
		if own != "" {
			ids = append([]string{own}, kit.MailReferences(refs, maxThreadRefs-1)...)
		}
		if len(ids) == 0 {
			if below == 0 || r.UID < below {
				out.Items = append(out.Items, summaryOf(ctx, r.Folder, r.UIDValidity, meta.Messages[i]))
			}
			return out, nil
		}
		var any []kit.MailCriteria
		for _, id := range ids {
			any = append(any, kit.MailCriteria{Header: &kit.MailHeader{Name: "Message-ID", Value: id}},
				kit.MailCriteria{Header: &kit.MailHeader{Name: "References", Value: id}})
		}
		crit := &kit.MailCriteria{Any: any}
		if below != 0 {
			crit = &kit.MailCriteria{All: []kit.MailCriteria{*crit, {Not: &kit.MailCriteria{UIDFrom: below}}}}
		}
		res, err := call(ctx, kit.VerbSearch, kit.MailArgs{Folder: r.Folder, Criteria: crit, Limit: wireCount(min(limit, math.MaxInt-1) + 1)}, nil)
		if err != nil {
			return Thread{}, err
		}
		if res.Mailbox == nil || res.Mailbox.UIDValidity != r.UIDValidity {
			return Thread{}, errGone
		}
		uids := slices.Clone(res.UIDs)
		if !slices.Contains(uids, r.UID) && (below == 0 || r.UID < below) {
			uids = append(uids, r.UID)
		}
		slices.Sort(uids)
		uids = slices.Compact(uids)
		if len(uids) > limit {
			uids = uids[len(uids)-limit:]
			out.Next, out.Complete = kit.MailToken(r.UIDValidity, uids[0]), false
		}
		if len(uids) == 0 {
			return out, nil
		}
		items, err := fetchSummaries(ctx, r.Folder, r.UIDValidity, uids)
		if err != nil {
			return Thread{}, err
		}
		slices.Reverse(items) // oldest first
		out.Items = items
		return out, nil
	},
}

// --- mail.changes.list ---

// ChangesListIn reads a folder's new messages since a token.
type ChangesListIn struct {
	Folder string `json:"folder" kelso:"summary,target" doc:"The folder." jsonschema:"minLength=1,maxLength=1024"`
	Since  string `json:"since,omitempty" doc:"The token of the previous call; without it, the call returns the current token and no messages." jsonschema:"maxLength=24,pattern=^[0-9]+\\.[0-9]+$"`
}

// Changes is a folder's new messages and the token to ask from next.
type Changes struct {
	Token string         `json:"token" doc:"Pass it as since next time."`
	Items []ChangedEntry `json:"items"`
}

// ChangedEntry is one new message, by ref; read it with mail.message.get.
type ChangedEntry struct {
	ID          string `json:"id" doc:"The message ref."`
	Folder      string `json:"folder"`
	UIDValidity uint32 `json:"uidvalidity"`
	UID         uint32 `json:"uid"`
}

// errTokenExpired: the folder was rebuilt since the token (another UIDVALIDITY); its UIDs name other messages.
var errTokenExpired = &kit.CallError{Code: problem.CursorInvalid,
	Reason: "the folder was rebuilt since this token; call without since for a new one (messages in between are not listed)"}

// ChangesList lists a folder's messages that arrived since a token (UIDs from the token's next UID on, under the
// same UIDVALIDITY). It is the watch's read op: the broker's poll runs the same verb.
var ChangesList = kit.Op[ChangesListIn, Changes]{
	ID: "mail.changes.list", Version: 1, Title: "List new mail", Summary: "List new mail in folder {folder} of {connection}",
	Targets: folderTargets,
	Run: func(ctx kit.Ctx, in ChangesListIn) (Changes, error) {
		folder, err := checkFolder("folder", in.Folder)
		if err != nil {
			return Changes{}, err
		}
		a := kit.MailArgs{Folder: folder}
		if in.Since != "" {
			v, next, ok := kit.ParseMailToken(in.Since)
			if !ok {
				return Changes{}, invalidInput("input.since: not a token from mail.changes.list")
			}
			a.UIDValidity, a.SinceUID = v, next
		}
		res, err := kit.Mail(ctx, kit.VerbChanges, a, nil)
		if err != nil {
			return Changes{}, err
		}
		if res.Code == kit.MailCodeUIDValid || (res.Mailbox != nil && a.UIDValidity != 0 && res.Mailbox.UIDValidity != a.UIDValidity) {
			return Changes{}, errTokenExpired
		}
		if err := resultError(res); err != nil {
			return Changes{}, err
		}
		mb := res.Mailbox
		if mb == nil || mb.UIDValidity == 0 {
			return Changes{}, kit.ErrUpstreamBody
		}
		out := Changes{Items: []ChangedEntry{}}
		next := max(mb.UIDNext, 1, a.SinceUID)
		for _, u := range res.UIDs {
			if u < a.SinceUID {
				continue
			}
			out.Items = append(out.Items, ChangedEntry{ID: kit.MailRef(folder, mb.UIDValidity, u), Folder: folder, UIDValidity: mb.UIDValidity, UID: u})
			next = max(next, u+1)
		}
		out.Token = kit.MailToken(mb.UIDValidity, next)
		return out, nil
	},
}

// --- drafts ---

// DraftListIn lists the drafts.
type DraftListIn struct {
	kit.PageInput
}

// DraftList lists the drafts folder, newest first.
var DraftList = kit.Op[DraftListIn, kit.Page[MessageSummary]]{
	ID: "mail.draft.list", Version: 1, Title: "List mail drafts", Summary: "List the mail drafts of {connection}",
	Run: func(ctx kit.Ctx, in DraftListIn) (kit.Page[MessageSummary], error) {
		folder, err := specialFolder(ctx, roleDrafts)
		if err != nil {
			return kit.Page[MessageSummary]{}, err
		}
		return listMessages(ctx, folder, nil, in.PageInput)
	},
}

// DraftGetIn reads one draft.
type DraftGetIn struct {
	ID           string `json:"id" kelso:"summary,target" doc:"The draft's id (folder/uidvalidity/uid), from mail.draft.list or create." jsonschema:"minLength=5,maxLength=1100"`
	MaxBodyChars int    `json:"max_body_chars,omitempty" doc:"Longest body returned, in characters (default 20000, at most the connection's max_body_chars)." jsonschema:"minimum=0"`
}

// DraftGet reads one draft as mail.message.get reads a message.
var DraftGet = kit.Op[DraftGetIn, Message]{
	ID: "mail.draft.get", Version: 1, Title: "Read a mail draft", Summary: "Read mail draft {id} in {connection}",
	Targets: idTargets,
	Run: func(ctx kit.Ctx, in DraftGetIn) (Message, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return Message{}, err
		}
		return getMessage(ctx, r, in.MaxBodyChars)
	},
}

// DraftRawGetIn reads one draft's bytes.
type DraftRawGetIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"The draft's id (folder/uidvalidity/uid)." jsonschema:"minLength=5,maxLength=1100"`
}

// RawDraft is a draft's exact bytes and what they say.
type RawDraft struct {
	ID      string    `json:"id" doc:"The draft's id."`
	From    Mailbox   `json:"from" doc:"The From header."`
	To      []Mailbox `json:"to"`
	Cc      []Mailbox `json:"cc,omitempty"`
	Bcc     []Mailbox `json:"bcc,omitempty"`
	Subject string    `json:"subject"`
	SHA256  string    `json:"sha256" doc:"Names exactly this draft with these bytes to mail.draft.send. It is keyed, not the plain SHA-256 of raw."`
	Size    int       `json:"size" doc:"The draft's size in bytes."`
	Raw     string    `json:"raw" doc:"The draft's RFC 5322 text. Empty with raw_exact false when the bytes are not UTF-8."`
	// RawExact: raw is the draft's bytes exactly; mail.draft.send sends only such a draft.
	RawExact bool `json:"raw_exact" doc:"raw holds the draft's bytes exactly (they are UTF-8); mail.draft.send sends only such drafts."`
	// Truncated: to, cc and bcc past max_recipients (raw holds them all).
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// DraftRawGet reads a draft's exact bytes: what mail.draft.send checks and sends (its declared read).
var DraftRawGet = kit.Op[DraftRawGetIn, RawDraft]{
	ID: "mail.draft.raw.get", Version: 1, Title: "Read a mail draft's raw text", Summary: "Read the raw text of mail draft {id} in {connection}",
	Targets: idTargets,
	Run: func(ctx kit.Ctx, in DraftRawGetIn) (RawDraft, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return RawDraft{}, err
		}
		res, err := call(ctx, kit.VerbFetchRaw, r.args(), nil)
		if err != nil {
			return RawDraft{}, err
		}
		if len(res.Raw) == 0 {
			return RawDraft{}, errGone
		}
		d := rawDraftOf(r, res.Raw, listedAddresses(ctx), listedChars(ctx))
		d.SHA256, err = kit.ContentTag(ctx, draftTag(r), res.Raw)
		return d, err
	},
}

// rawDraftOf projects a draft's bytes, listing at most limit addresses per header and texts of at most chars
// characters.
func rawDraftOf(r ref, raw []byte, limit, chars int) RawDraft {
	d := RawDraft{ID: r.String(), To: []Mailbox{}, Size: len(raw)}
	if utf8Valid(raw) {
		d.Raw, d.RawExact = string(raw), true
	}
	h := parseHeaderSection(headerBytes(raw))
	if l, _ := parseList(h, "From", limit, chars); len(l) > 0 {
		d.From = l[0]
	}
	list := func(name, field string) []Mailbox {
		l, total := parseList(h, name, limit, chars)
		if total > len(l) {
			d.Truncated.Cut(field, total)
		}
		return l
	}
	d.To = list("To", "to")
	if l := list("Cc", "cc"); len(l) > 0 {
		d.Cc = l
	}
	if l := list("Bcc", "bcc"); len(l) > 0 {
		d.Bcc = l
	}
	d.Subject = cutText(headerValue(h, "Subject"), chars, "subject", &d.Truncated)
	return d
}

// parseList reads an address header, at most limit addresses, and how many it has; an unreadable one yields its
// text as one name.
func parseList(h textprotoHeader, name string, limit, chars int) ([]Mailbox, int) {
	out := []Mailbox{}
	total := 0
	for _, v := range h.Values(name) {
		list, err := addressParser.ParseList(strings.ToValidUTF8(v, "�"))
		if err != nil {
			mb := Mailbox{}
			mb.Name = cutText(oneLine(decodeWords(v)), chars, "name", &mb.Truncated)
			out = append(out, mb)
			total++
			continue
		}
		total += len(list)
		for _, a := range list {
			if len(out) >= limit {
				break
			}
			out = append(out, mailboxOf(kit.MailAddress{Name: a.Name, Address: a.Address}, chars))
		}
	}
	return out, total
}
