package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"mime"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Attachments (32 Attachments; 25 Files).
//
// Read side. mail.message.get lists a message's attachment parts (Attachment) with a reference to
// mail.attachment.download, the download op. Its metadata step is mail.message.get, a declared read the gateway
// screens with that op's maps, so a message the content rules withhold (an auth_mail message, a never-pass lock)
// is refused before the file step and no byte of its parts is fetched. The part's name and type are the sender's,
// untrusted: the name is screened free text, the type a declaration the sniff checks. The file step is the verb
// imap.fetch_part of that message and part under a grant with xfer mime_part: the broker decodes the part from its
// transfer encoding as it streams it, and the runtime delivers it as the call's deliver field asks (metadata,
// handle or inline text), with the files policy's caps and screening. Nothing is ever opened. The size the server
// gives is the encoded size, so the metadata has no exact size (the cap bounds the transfer) and the fingerprint
// carries the part and its encoded size instead (an IMAP message never changes under its ref).
//
// Write side. mail.message.attach.send, mail.draft.attach.create and mail.draft.attach.update take the message as
// send and the draft ops do, and staged files (kit.FilesField). The message is multipart/mixed: the text part, then
// one part per staged file, named and typed by kelso's own facts of the stage (the approval card shows each name,
// type, size and SHA-256). The op hands the envelope to kit.MailUpload; the files themselves stream from the stage
// to the broker, which encodes them base64 and verifies every byte against the grant before the end of the APPEND
// literal or the DATA. Each verb runs once (one grant per declared verb, as for every mail write): the
// submission and the copy saved to the sent folder each carry the files.
//
// Forward. mail.message.forward sends an existing message on, whole, as a message/rfc822 part after a text part:
// its own attachments go with it unchanged. It reads the message first as mail.message.get (screened as every
// read, so a withheld message is never forwarded), then its exact bytes (imap.fetch_raw) under its own grant; an
// IMAP message never changes under its ref, so the message approved is the message sent, less its Bcc and
// Resent-Bcc fields (a sent copy or a draft keeps its blind recipients there; found after any line end, a bare CR
// included) and with its line ends made CRLF where it goes inline (rfc822Part).

// AttachmentDownloadID is the download op's id.
const AttachmentDownloadID = "mail.attachment.download"

// partPattern is an IMAP body section number: dot-separated decimal numbers.
var partPattern = regexp.MustCompile(`^[1-9][0-9]{0,3}(\.[1-9][0-9]{0,3}){0,31}$`)

// AttachmentDownloadIn names an attachment part of a message.
type AttachmentDownloadIn struct {
	ID   string `json:"id" kelso:"summary,target" doc:"The message id (folder/uidvalidity/uid), from mail.message.get." jsonschema:"minLength=5,maxLength=1100"`
	Part string `json:"part" kelso:"summary,target" doc:"The attachment's part number, from mail.message.get (attachments[].part)." jsonschema:"minLength=1,maxLength=160,pattern=^[0-9]+([.][0-9]+)*$"`
	kit.DeliverField
}

// AttachmentDownload downloads one attachment part of a message (see the comment at the top of this file).
var AttachmentDownload = kit.Op[AttachmentDownloadIn, kit.FileResult]{
	ID: AttachmentDownloadID, Version: 1, Title: "Download a mail attachment",
	Summary: "Download attachment {part} of mail message {id} in {connection}", Targets: idTargets,
	Run: func(ctx kit.Ctx, in AttachmentDownloadIn) (kit.FileResult, error) {
		if !kit.ValidDeliver(in.Deliver) {
			return kit.FileResult{}, invalidInput("input.deliver: metadata, inline or handle")
		}
		r, err := parseRef("id", in.ID)
		if err != nil {
			return kit.FileResult{}, err
		}
		if !partPattern.MatchString(in.Part) {
			return kit.FileResult{}, invalidInput("input.part: not a part number like 2 or 1.2")
		}
		var m Message
		if err := kit.ReadOp(ctx, MessageGet.ID, MessageGetIn{ID: r.String(), MaxBodyChars: screenChars(ctx)}, &m); err != nil {
			return kit.FileResult{}, err
		}
		if m.ID != r.String() {
			return kit.FileResult{}, kit.ErrUpstreamBody
		}
		i := slices.IndexFunc(m.Attachments, func(a Attachment) bool { return a.Part == in.Part })
		if i < 0 {
			return kit.FileResult{}, &kit.CallError{Code: problem.NotFound,
				Reason: "the message has no attachment with this part number; read it with mail.message.get"}
		}
		att := m.Attachments[i]
		meta := kit.FileMeta{Name: fitName(att.Name), Size: -1, SizeAtMost: decodedAtMost(att.Size, att.Encoding),
			Type: att.Type, Author: fitField(m.From.Address),
			Item:    &kit.FileItem{Type: "mail.message", ID: m.ID},
			Version: "part " + att.Part + " " + strconv.FormatInt(att.Size, 10)}
		args := r.args()
		args.Part = att.Part
		d, err := kit.MailDownload(ctx, args, meta)
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}

// decodedAtMost bounds a part's decoded size by its encoded size (the size the server lists, which counts the
// bytes it sends for the part): base64 decodes 4 characters to 3 bytes, the line ends and spaces it skips only
// shrinking it further, and quoted-printable, 7bit, 8bit, binary and any other encoding (the broker passes one it
// doesn't know as it is) never decode to more bytes than they hold. So a small part's inline download need not fall
// back for an unknown size (25 Output: inline). 0, no bound, for an empty or unlisted size.
func decodedAtMost(encoded int64, encoding string) int64 {
	if encoded <= 0 {
		return 0
	}
	if encoding == "base64" {
		return encoded/4*3 + encoded%4
	}
	return encoded
}

// screenChars is the body a download's or a forward's metadata read asks for: the connection's max_body_chars,
// the most any read returns, so the screening that decides the read (a sign-in code or link in the body under the
// never-pass lock) sees the same text a read of the message would; a body cut to less could pass it unseen.
func screenChars(ctx kit.Ctx) int {
	n, err := maxBodyChars(ctx)
	if err != nil {
		return 0 // the read's own default; the read then refuses the bad setting itself
	}
	return n
}

// fitName makes a sender's file name a valid file name for the metadata: UTF-8 without NUL, at most
// kit.MaxFileNameBytes (the extension kept), "attachment" when there is none.
func fitName(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "�")
	if s == "" {
		return "attachment"
	}
	if len(s) <= kit.MaxFileNameBytes {
		return s
	}
	ext := ""
	if i := strings.LastIndexByte(s, '.'); i > 0 && len(s)-i <= 16 {
		ext = s[i:]
	}
	stem := s[:kit.MaxFileNameBytes-len(ext)]
	for !utf8.ValidString(stem) {
		stem = stem[:len(stem)-1]
	}
	return stem + ext
}

// fitField keeps a metadata field only when it is well formed.
func fitField(s string) string {
	if len(s) > kit.MaxFileFieldBytes || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return ""
	}
	return s
}

// --- the write side ---

// AttachIn is a message with staged files.
type AttachIn struct {
	ComposeIn
	kit.FilesField
}

// boundary is a multipart boundary: no base64 line or text part line can hold it ("-" is not in the base64
// alphabet and the text part is base64 itself).
func boundary() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "kelso-" + hex.EncodeToString(b[:])
}

// mediaType is a stage's type as a part's Content-Type: kelso's safe type when it is a plain type/subtype, else
// application/octet-stream.
var mediaTypePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$`)

func mediaType(t string) string {
	t = kit.NormalizeMediaType(t)
	if !mediaTypePattern.MatchString(t) {
		return "application/octet-stream"
	}
	return t
}

// fileName is a stage's name for a part's filename and name parameters (mime.FormatMediaType quotes it, or writes
// it as RFC 2231 when it is not plain ASCII): the last path element only (a receiving client that saves it never
// sees a directory), control characters dropped, at most 255 characters, "attachment" when nothing is left.
func fileName(s string) string {
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	if n, cut := truncateRunes(s, 255); cut {
		s = n
	}
	if strings.TrimSpace(s) == "" {
		s = "attachment"
	}
	return s
}

// maxNameParam bounds a part's filename parameter as written: a name RFC 2231 encodes takes up to nine characters
// a rune, so 255 runes could make a header line far past RFC 5322's 998; with the longest media type the
// Content-Type line stays below it.
const maxNameParam = 600

// fitParam shortens name, its extension kept, until its parameter as written fits maxNameParam.
func fitParam(name string) string {
	ext := ""
	if i := strings.LastIndexByte(name, '.'); i > 0 && len(name)-i <= 16 {
		ext = name[i:]
	}
	stem := []rune(strings.TrimSuffix(name, ext))
	for len(stem) > 0 && len(mime.FormatMediaType("attachment", map[string]string{"filename": string(stem) + ext})) >
		len("attachment; ")+maxNameParam {
		stem = stem[:len(stem)-1]
	}
	if len(stem) == 0 {
		return "attachment" + ext
	}
	return string(stem) + ext
}

// partHeader is the header of one attachment part for a stage, through the blank line.
func partHeader(st kit.StageInfo) string {
	name := fitParam(fileName(st.Name))
	disp := mime.FormatMediaType("attachment", map[string]string{"filename": name})
	ctype := mime.FormatMediaType(mediaType(st.Type), map[string]string{"name": name})
	if disp == "" || ctype == "" {
		disp, ctype = "attachment", mediaType(st.Type)
	}
	return "Content-Type: " + fold(ctype) + "\r\nContent-Disposition: " + fold(disp) +
		"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
}

// multipart is the upload body of a message with staged files: the header and the text part in the prefix, each
// file after its part's header, and the closing boundary in the suffix. bnd is the boundary, so the submission and
// the sent folder's copy are the same message but for the Bcc field.
func (m outgoing) multipart(withBcc bool, stages []kit.StageInfo, bnd string) (kit.UploadBody, error) {
	head, err := m.header(withBcc)
	if err != nil {
		return kit.UploadBody{}, err
	}
	var p strings.Builder
	p.WriteString(head)
	p.WriteString("MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"" + bnd + "\"\r\n\r\n")
	p.WriteString("--" + bnd + "\r\n" + plainPart(m.Body))
	body := kit.UploadBody{Suffix: []byte("\r\n--" + bnd + "--\r\n")}
	for i, st := range stages {
		sep := "--" + bnd + "\r\n" + partHeader(st)
		if i == 0 {
			p.WriteString(sep)
			body.Files = append(body.Files, kit.UploadFile{Stage: st.ID, Encoding: kit.EncBase64MIME})
			continue
		}
		body.Files = append(body.Files, kit.UploadFile{Stage: st.ID, Gap: []byte("\r\n" + sep), Encoding: kit.EncBase64MIME})
	}
	body.Prefix = []byte(p.String())
	return body, nil
}

// stagesNote is the approval's line about the files (the card lists each with its name, type, size and SHA-256).
func stagesNote(ctx kit.Ctx) []string {
	st, err := kit.StagesOf(ctx)
	if err != nil || len(st) == 0 {
		return nil
	}
	return []string{"Attaches " + strconv.Itoa(len(st)) + " file(s), exactly the staged bytes listed below."}
}

// stages are the call's staged files, at least one.
func stages(ctx kit.Ctx) ([]kit.StageInfo, error) {
	st, err := kit.StagesOf(ctx)
	if err != nil {
		return nil, err
	}
	if len(st) == 0 {
		return nil, invalidInput("input.files: stage at least one file")
	}
	return st, nil
}

// upload runs kit.MailUpload and classifies its result as call does.
func upload(ctx kit.Ctx, verb string, args kit.MailArgs, body kit.UploadBody) (*kit.MailResult, error) {
	res, err := kit.MailUpload(ctx, verb, args, body)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, kit.ErrUpstreamBody
	}
	if err := resultError(res); err != nil {
		return nil, err
	}
	return res, nil
}

// MessageAttachSend sends a message with staged files as one of the connection's sender addresses, as
// mail.message.send does (a reply with in_reply_to); with save_sent on, a copy with the Bcc field and the same
// files is saved to the sent folder.
var MessageAttachSend = kit.Op[AttachIn, Sent]{
	ID: "mail.message.attach.send", Version: 1, Title: "Send mail with attachments",
	Summary:    `Send mail with attachments from {connection} to {to} cc {cc} bcc {bcc}: "{subject|trim:60}"`,
	Targets:    sendTargets,
	RuleFields: func(in AttachIn) map[string][]string { return allRecipients(in.ComposeIn) },
	Preview: func(ctx kit.Ctx, in AttachIn) (kit.Preview, error) {
		m, err := compose(ctx, in.ComposeIn, true, time.Now())
		if err != nil {
			return kit.Preview{}, err
		}
		text, notes := renderMail(m)
		head := []string{"Sends mail as " + m.From.Addr + " to " + strconv.Itoa(len(m.recipients())) + " recipient(s); sent mail can't be recalled."}
		if len(m.Bcc) > 0 {
			head = append(head, "Bcc recipients are hidden from the others.")
		}
		return kit.Preview{After: normalizeNewlines(m.Body), Text: text,
			RiskNotes: append(append(head, stagesNote(ctx)...), notes...)}, nil
	},
	Run: func(ctx kit.Ctx, in AttachIn) (Sent, error) {
		m, err := compose(ctx, in.ComposeIn, true, time.Now())
		if err != nil {
			return Sent{}, err
		}
		st, err := stages(ctx)
		if err != nil {
			return Sent{}, err
		}
		bnd := boundary()
		data, err := m.multipart(false, st, bnd)
		if err != nil {
			return Sent{}, invalidInput("input: the message can't be composed")
		}
		rcpt := m.recipients()
		if _, err := upload(ctx, kit.VerbSubmit, kit.MailArgs{From: m.From.canonical(), Rcpt: rcpt}, data); err != nil {
			return Sent{}, err
		}
		out := Sent{MessageID: m.MessageID, Recipients: len(rcpt)}
		if !saveSent(ctx) {
			return out, nil
		}
		copyBody, err := m.multipart(true, st, bnd)
		if err != nil {
			return out, nil
		}
		folder, err := (&specialFolders{ctx: ctx}).folder(roleSent)
		if err != nil {
			out.Notes = append(out.Notes, "The mail was sent but not saved to the sent folder: "+reasonOf(err))
			return out, nil
		}
		res, err := upload(ctx, kit.VerbAppend, kit.MailArgs{Folder: folder, Flags: []string{`\Seen`}}, copyBody)
		if err != nil {
			out.Notes = append(out.Notes, "The mail was sent but not saved to the sent folder: "+reasonOf(err))
			return out, nil
		}
		out.Saved = true
		if res.Appended != nil {
			out.SavedID = kit.MailRef(folder, res.Appended.UIDValidity, res.Appended.UID)
		}
		return out, nil
	},
}

// saveAttachDraft appends a draft with staged files to folder.
func saveAttachDraft(ctx kit.Ctx, folder string, m outgoing) (SavedDraft, error) {
	st, err := stages(ctx)
	if err != nil {
		return SavedDraft{}, err
	}
	body, err := m.multipart(true, st, boundary())
	if err != nil {
		return SavedDraft{}, invalidInput("input: the message can't be composed")
	}
	res, err := upload(ctx, kit.VerbAppend, kit.MailArgs{Folder: folder, Flags: []string{`\Draft`, `\Seen`}}, body)
	if err != nil {
		return SavedDraft{}, err
	}
	// The draft's SHA-256 is that of the bytes the server stored: the envelope and the files as the broker encoded
	// them. Read it with mail.draft.raw.get before mail.draft.send.
	out := SavedDraft{Folder: folder}
	if res.Appended != nil {
		out.ID = kit.MailRef(folder, res.Appended.UIDValidity, res.Appended.UID)
	}
	return out, nil
}

// DraftAttachCreate saves a draft with staged files in the drafts folder, flagged \Draft and \Seen.
var DraftAttachCreate = kit.Op[AttachIn, SavedDraft]{
	ID: "mail.draft.attach.create", Version: 1, Title: "Save a mail draft with attachments",
	Summary:    `Save a mail draft with attachments in {connection} to {to} cc {cc} bcc {bcc}: "{subject|trim:60}"`,
	Targets:    sendTargets,
	RuleFields: func(in AttachIn) map[string][]string { return allRecipients(in.ComposeIn) },
	Preview: func(ctx kit.Ctx, in AttachIn) (kit.Preview, error) {
		m, err := compose(ctx, in.ComposeIn, false, time.Now())
		if err != nil {
			return kit.Preview{}, err
		}
		text, notes := renderMail(m)
		return kit.Preview{After: text, Text: text,
			RiskNotes: append(append([]string{draftNote}, stagesNote(ctx)...), notes...)}, nil
	},
	Run: func(ctx kit.Ctx, in AttachIn) (SavedDraft, error) {
		m, err := compose(ctx, in.ComposeIn, false, time.Now())
		if err != nil {
			return SavedDraft{}, err
		}
		folder, err := specialFolder(ctx, roleDrafts)
		if err != nil {
			return SavedDraft{}, err
		}
		return saveAttachDraft(ctx, folder, m)
	},
}

// DraftAttachUpdateIn replaces a draft with one that carries staged files.
type DraftAttachUpdateIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"The draft's id (folder/uidvalidity/uid)." jsonschema:"minLength=5,maxLength=1100"`
	AttachIn
}

// DraftAttachUpdate saves a new version of a draft with staged files, then expunges the old one, as
// mail.draft.update does.
var DraftAttachUpdate = kit.Op[DraftAttachUpdateIn, UpdatedDraft]{
	ID: "mail.draft.attach.update", Version: 1, Title: "Change a mail draft, with attachments",
	Summary:    `Change mail draft {id} in {connection}, with attachments, to {to} cc {cc} bcc {bcc}: "{subject|trim:60}"`,
	Targets:    draftTargets,
	RuleFields: func(in DraftAttachUpdateIn) map[string][]string { return allRecipients(in.ComposeIn) },
	Preview: func(ctx kit.Ctx, in DraftAttachUpdateIn) (kit.Preview, error) {
		m, err := compose(ctx, in.ComposeIn, false, time.Now())
		if err != nil {
			return kit.Preview{}, err
		}
		text, notes := renderMail(m)
		return kit.Preview{Before: describe(ctx, DraftGet.ID, in.ID), After: text,
			RiskNotes: append(append([]string{draftNote}, stagesNote(ctx)...), notes...)}, nil
	},
	Run: func(ctx kit.Ctx, in DraftAttachUpdateIn) (UpdatedDraft, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return UpdatedDraft{}, err
		}
		m, err := compose(ctx, in.ComposeIn, false, time.Now())
		if err != nil {
			return UpdatedDraft{}, err
		}
		if err := isDraft(ctx, r); err != nil {
			return UpdatedDraft{}, err
		}
		st, err := call(ctx, kit.VerbStatus, kit.MailArgs{Folder: r.Folder}, nil)
		if err != nil {
			return UpdatedDraft{}, err
		}
		if !slices.Contains(st.Caps, kit.MailCapUIDPlus) {
			return UpdatedDraft{}, unsupported("UIDPLUS")
		}
		if st.Mailbox != nil && st.Mailbox.UIDValidity != r.UIDValidity {
			return UpdatedDraft{}, errGone
		}
		saved, err := saveAttachDraft(ctx, r.Folder, m)
		if err != nil {
			return UpdatedDraft{}, err
		}
		out := UpdatedDraft{SavedDraft: saved}
		out.OldRemoved, _ = expunged(ctx, r)
		return out, nil
	},
}

// --- forward ---

// MessageForwardIn forwards a message whole.
type MessageForwardIn struct {
	ID      string   `json:"id" kelso:"summary,target" doc:"The message to forward (folder/uidvalidity/uid), from a list, search or get." jsonschema:"minLength=5,maxLength=1100"`
	From    string   `json:"from,omitempty" kelso:"summary" doc:"The sender address: one of the connection's from addresses; default the first." jsonschema:"maxLength=320"`
	To      []string `json:"to,omitempty" kelso:"summary,target" doc:"Recipients: ann@example.com or Ann <ann@example.com>. ASCII addresses only." jsonschema:"maxLength=400"`
	Cc      []string `json:"cc,omitempty" kelso:"summary,target" doc:"Copy recipients, as to." jsonschema:"maxLength=400"`
	Bcc     []string `json:"bcc,omitempty" kelso:"summary,target" doc:"Blind copy recipients, as to; other recipients don't see them." jsonschema:"maxLength=400"`
	Subject string   `json:"subject,omitempty" kelso:"summary_trim=60,free_text" doc:"Subject, one line; the forwarded message's with \"Fwd: \" in front when empty." jsonschema:"maxLength=500"`
	Body    string   `json:"body,omitempty" kelso:"free_text" doc:"Text above the forwarded message (plain text), at most the connection's max_body_chars characters."`
}

// compose is the forward's message around the forwarded one, as ComposeIn (never a reply).
func (in MessageForwardIn) compose() ComposeIn {
	return ComposeIn{From: in.From, To: in.To, Cc: in.Cc, Bcc: in.Bcc, Subject: in.Subject, Body: in.Body}
}

// forwardTargets are the forward's targets: the message and every recipient.
var forwardTargets = kit.Targets{"id": canonicalRef, "to": canonicalAddress, "cc": canonicalAddress, "bcc": canonicalAddress, recipientTarget: canonicalAddress}

// rfc822Part is the forwarded message as a message/rfc822 part, its header through the body: 7bit or 8bit when its
// lines are CRLF lines of at most 998 bytes without NUL, as RFC 2046 wants for message/rfc822; base64 otherwise (a
// message with bare CRs, NULs or longer lines, which a submission takes only encoded). The inline form ends bare LFs
// as CRLF and adds a final CRLF, so it is the message as mail carries it rather than its exact stored bytes; the
// base64 form keeps them exactly.
func rfc822Part(raw []byte) string {
	norm := bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
	clean := !bytes.ContainsAny(norm, "\x00") && !bareCR(norm)
	if clean {
		for line := range bytes.SplitSeq(norm, []byte("\r\n")) {
			if len(line) > 998 {
				clean = false
				break
			}
		}
	}
	if clean {
		cte := "7bit"
		if !ascii(norm) {
			cte = "8bit"
		}
		if !bytes.HasSuffix(norm, []byte("\r\n")) {
			norm = append(norm, '\r', '\n')
		}
		return "Content-Type: message/rfc822\r\nContent-Disposition: inline\r\nContent-Transfer-Encoding: " + cte +
			"\r\n\r\n" + string(norm)
	}
	var b strings.Builder
	b.WriteString("Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"forwarded.eml\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n")
	enc := base64.StdEncoding.EncodeToString(raw)
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	if enc != "" {
		b.WriteString(enc + "\r\n")
	}
	return b.String()
}

func ascii(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return false
		}
	}
	return true
}

// forwardMessage is the message that forwards raw: m's header and text, then raw as a message/rfc822 part.
func (m outgoing) forwardMessage(withBcc bool, raw []byte, bnd string) ([]byte, error) {
	head, err := m.header(withBcc)
	if err != nil {
		return nil, err
	}
	return []byte(head + "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"" + bnd + "\"\r\n\r\n" +
		"--" + bnd + "\r\n" + plainPart(m.Body) + "--" + bnd + "\r\n" + rfc822Part(raw) + "\r\n--" + bnd + "--\r\n"), nil // the CRLF before the delimiter is the delimiter's: the part keeps its own last one
}

// MessageForward forwards a message whole, with its attachments, as one of the connection's sender addresses (see
// the comment at the top of this file). The subject defaults to the message's with "Fwd: " in front. With
// save_sent on, a copy is saved to the sent folder.
var MessageForward = kit.Op[MessageForwardIn, Sent]{
	ID: "mail.message.forward", Version: 1, Title: "Forward a mail message",
	Summary: `Forward mail message {id} from {connection} to {to} cc {cc} bcc {bcc}`, Targets: forwardTargets,
	RuleFields: func(in MessageForwardIn) map[string][]string { return allRecipients(in.compose()) },
	Preview: func(ctx kit.Ctx, in MessageForwardIn) (kit.Preview, error) {
		var orig Message
		if err := kit.ReadOp(ctx, MessageGet.ID, MessageGetIn{ID: in.ID, MaxBodyChars: screenChars(ctx)}, &orig); err != nil {
			return kit.Preview{}, err
		}
		m, err := forwardCompose(ctx, in, orig)
		if err != nil {
			return kit.Preview{}, err
		}
		text, notes := renderMail(m)
		text += "\n\nForwarded whole: " + orig.From.Address + ", \"" + orig.Subject + "\", " + orig.Date
		for _, a := range orig.Attachments {
			text += "\n  with " + a.Name + " (" + a.Type + ", " + strconv.FormatInt(a.Size, 10) + " bytes)"
		}
		head := []string{"Forwards the message as it is stored, with its attachments, as " + m.From.Addr + " to " +
			strconv.Itoa(len(m.recipients())) + " recipient(s); sent mail can't be recalled."}
		return kit.Preview{After: normalizeNewlines(m.Body), Text: text, RiskNotes: append(head, notes...)}, nil
	},
	Run: func(ctx kit.Ctx, in MessageForwardIn) (Sent, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return Sent{}, err
		}
		// The screened read first: a message the content rules withhold is never forwarded, and nothing of the
		// op's own is sent before it passed.
		var orig Message
		if err := kit.ReadOp(ctx, MessageGet.ID, MessageGetIn{ID: r.String(), MaxBodyChars: screenChars(ctx)}, &orig); err != nil {
			return Sent{}, err
		}
		m, err := forwardCompose(ctx, in, orig)
		if err != nil {
			return Sent{}, err
		}
		res, err := call(ctx, kit.VerbFetchRaw, r.args(), nil)
		if err != nil {
			return Sent{}, err
		}
		if len(res.Raw) == 0 {
			return Sent{}, errGone
		}
		bnd := boundary()
		// The forwarded message goes on without its Bcc and Resent-Bcc fields: a message from the sent folder or a
		// draft keeps the blind recipients there, and they are never the new recipients' to see. The fields are found
		// after any line end, CRLF, LF or a bare CR (stripField), so a message stored with CR line ends loses them too.
		fwd, _ := stripBcc(res.Raw)
		fwd, _ = stripField(fwd, "Resent-Bcc")
		data, err := m.forwardMessage(false, fwd, bnd)
		if err != nil {
			return Sent{}, invalidInput("input: the message can't be composed")
		}
		rcpt := m.recipients()
		if _, err := call(ctx, kit.VerbSubmit, kit.MailArgs{From: m.From.canonical(), Rcpt: rcpt}, data); err != nil {
			return Sent{}, err
		}
		out := Sent{MessageID: m.MessageID, Recipients: len(rcpt)}
		if copyBytes, err := m.forwardMessage(true, fwd, bnd); err == nil {
			afterSend(ctx, &specialFolders{ctx: ctx}, &out, copyBytes)
		}
		return out, nil
	},
}

// forwardCompose checks a forward's input: the message to send around the forwarded one.
func forwardCompose(ctx kit.Ctx, in MessageForwardIn, orig Message) (outgoing, error) {
	c := in.compose()
	if strings.TrimSpace(c.Subject) == "" {
		c.Subject = "Fwd: " + orig.Subject
		if n, cut := truncateRunes(c.Subject, 500); cut {
			c.Subject = n
		}
	}
	return compose(ctx, c, true, time.Now())
}
