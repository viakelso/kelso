package mail

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// renderMail renders a composed message for an approver: the header block and the text. Each address shows first
// and its display name after it in parentheses, so a name can't pose as another address; a name that contains a
// different address is called out in the returned notes.
func renderMail(m outgoing) (string, []string) {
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
				if nameShowsOtherAddress(a.Name, a.Addr) {
					notes = append(notes, "The display name of "+a.Addr+" shows a different mail address; the mail goes to "+a.Addr+".")
				}
			}
		}
		b.WriteString(name + ": " + strings.Join(parts, ", ") + "\n")
	}
	line("From", []address{m.From})
	line("To", m.To)
	line("Cc", m.Cc)
	line("Bcc", m.Bcc)
	b.WriteString("Subject: " + m.Subject + "\n")
	if m.InReplyTo != "" {
		b.WriteString("In reply to " + m.InReplyTo + "\n")
	}
	if len(m.References) > 1 {
		b.WriteString("References: " + strings.Join(m.References, " ") + "\n")
	}
	b.WriteString("\n" + normalizeNewlines(m.Body))
	return b.String(), notes
}

// Sent is what the send ops return.
type Sent struct {
	MessageID  string   `json:"message_id,omitempty" doc:"The sent message's Message-ID."`
	Recipients int      `json:"recipients" doc:"How many addresses the submission server accepted."`
	SavedID    string   `json:"saved_id,omitempty" doc:"The copy in the sent folder, when saved and the server says its id."`
	Saved      bool     `json:"saved" doc:"A copy was saved to the sent folder (setting save_sent)."`
	Notes      []string `json:"notes,omitempty" doc:"What didn't happen after sending (the mail is sent either way)."`
}

// afterSend saves a sent message to the sent folder when the setting says so, finding it with folders (whose list,
// if any, the op may have made already). A failure there leaves the mail sent and says so in the notes.
func afterSend(ctx kit.Ctx, folders *specialFolders, out *Sent, copyBytes []byte) {
	if !saveSent(ctx) {
		return
	}
	folder, err := folders.folder(roleSent)
	if err != nil {
		out.Notes = append(out.Notes, "The mail was sent but not saved to the sent folder: "+reasonOf(err))
		return
	}
	res, err := call(ctx, kit.VerbAppend, kit.MailArgs{Folder: folder, Flags: []string{`\Seen`}}, copyBytes)
	if err != nil {
		out.Notes = append(out.Notes, "The mail was sent but not saved to the sent folder: "+reasonOf(err))
		return
	}
	out.Saved = true
	if res.Appended != nil {
		out.SavedID = kit.MailRef(folder, res.Appended.UIDValidity, res.Appended.UID)
	}
}

func reasonOf(err error) string {
	if ce, ok := errors.AsType[*kit.CallError](err); ok {
		return ce.Reason
	}
	return "the mail server refused it"
}

// --- mail.message.send ---

// MessageSendIn sends a plain-text message.
type MessageSendIn struct {
	ComposeIn
}

// MessageSend sends a plain-text message as one of the connection's sender addresses: outward and final, never
// retried. Bcc recipients go into the envelope only; the sent bytes have no Bcc field (the broker refuses one).
// With save_sent on, a copy with the Bcc field is appended to the sent folder.
var MessageSend = kit.Op[MessageSendIn, Sent]{
	ID: "mail.message.send", Version: 1, Title: "Send mail",
	Summary: `Send mail from {connection} to {to} cc {cc} bcc {bcc}: "{subject|trim:60}"`, Targets: sendTargets,
	RuleFields: func(in MessageSendIn) map[string][]string { return allRecipients(in.ComposeIn) },
	Preview: func(ctx kit.Ctx, in MessageSendIn) (kit.Preview, error) {
		m, err := compose(ctx, in.ComposeIn, true, time.Now())
		if err != nil {
			return kit.Preview{}, err
		}
		text, notes := renderMail(m)
		head := []string{"Sends mail as " + m.From.Addr + " to " + strconv.Itoa(len(m.recipients())) + " recipient(s); sent mail can't be recalled."}
		if len(m.Bcc) > 0 {
			head = append(head, "Bcc recipients are hidden from the others.")
		}
		return kit.Preview{After: normalizeNewlines(m.Body), Text: text, RiskNotes: append(head, notes...)}, nil
	},
	Run: func(ctx kit.Ctx, in MessageSendIn) (Sent, error) {
		m, err := compose(ctx, in.ComposeIn, true, time.Now())
		if err != nil {
			return Sent{}, err
		}
		data, err := m.rfc5322(false)
		if err != nil {
			return Sent{}, invalidInput("input: the message can't be composed")
		}
		rcpt := m.recipients()
		if _, err := call(ctx, kit.VerbSubmit, kit.MailArgs{From: m.From.canonical(), Rcpt: rcpt}, data); err != nil {
			return Sent{}, err
		}
		out := Sent{MessageID: m.MessageID, Recipients: len(rcpt)}
		if copyBytes, err := m.rfc5322(true); err == nil {
			afterSend(ctx, &specialFolders{ctx: ctx}, &out, copyBytes)
		}
		return out, nil
	},
}

// --- mail.draft.send ---

// DraftSendIn sends a draft exactly as it reads. The recipients are given explicitly, so policy and the approval
// see every one; they must be the draft's, exactly.
type DraftSendIn struct {
	ID     string   `json:"id" kelso:"summary,target" doc:"The draft's id (folder/uidvalidity/uid), in the drafts folder." jsonschema:"minLength=5,maxLength=1100"`
	SHA256 string   `json:"sha256" kelso:"summary" doc:"The draft's sha256 from mail.draft.raw.get, mail.draft.create or mail.draft.update: the send is refused unless the draft's bytes are still those it was given for." jsonschema:"pattern=^[0-9a-f]{64}$"`
	To     []string `json:"to,omitempty" kelso:"summary,target" doc:"The draft's recipients, all of them and no others." jsonschema:"maxLength=400"`
	Cc     []string `json:"cc,omitempty" kelso:"summary,target" doc:"The draft's copy recipients, exactly." jsonschema:"maxLength=400"`
	Bcc    []string `json:"bcc,omitempty" kelso:"summary,target" doc:"The draft's blind copy recipients, exactly; their field is removed before sending." jsonschema:"maxLength=400"`
}

// sendRecipients checks a draft send's recipient input.
func sendRecipients(ctx kit.Ctx, in DraftSendIn) (recipientLists, error) {
	var out recipientLists
	for _, l := range []struct {
		name string
		from []string
		into *[]string
	}{{"to", in.To, &out.To}, {"cc", in.Cc, &out.Cc}, {"bcc", in.Bcc, &out.Bcc}} {
		for i, s := range l.from {
			a, err := parseAddress(s)
			if err != nil {
				return recipientLists{}, invalidInput("input." + l.name + "[" + strconv.Itoa(i) + "]: " + err.Error())
			}
			*l.into = append(*l.into, a.canonical())
		}
	}
	if len(out.all()) == 0 {
		return recipientLists{}, invalidInput("input: give the draft's recipients in to, cc and bcc")
	}
	most, err := maxRecipients(ctx)
	if err != nil {
		return recipientLists{}, err
	}
	if n := len(out.all()); n > most {
		return recipientLists{}, invalidInput("input: at most " + strconv.Itoa(most) + " recipients in to, cc and bcc together (the connection's max_recipients)")
	}
	return out, nil
}

// bareCR reports whether b holds a CR not followed by LF, which the broker refuses in a submission.
func bareCR(b []byte) bool {
	for i, c := range b {
		if c == '\r' && (i+1 == len(b) || b[i+1] != '\n') {
			return true
		}
	}
	return false
}

// checkedDraft is a draft's bytes after the send checks, ready to submit.
type checkedDraft struct {
	data      []byte // the bytes to submit: the draft's with a new Message-ID and without its Bcc field
	saved     []byte // the sent folder's copy: the draft's with the new Message-ID, Bcc kept
	from      string
	rcpt      []string
	messageID string
}

// checkDraft checks the bytes of the draft at r against a send's input: the tag the input gives, exactly the recipients it
// names, one From address. The submitted bytes are the draft's with the Bcc field removed and the Message-ID
// replaced by draftSendID's, nothing else changed.
//
// The new Message-ID keeps the sent message apart from the draft: a server that keeps one message per Message-ID
// (Gmail does, for the copy it files in Sent and for a copy delivered to the sender) would otherwise merge the sent
// message into the draft, which then can't be expunged from the drafts folder (32 Drafts and draft send).
func checkDraft(ctx kit.Ctx, r ref, raw []byte, in DraftSendIn, want recipientLists) (checkedDraft, error) {
	if ok, err := kit.CheckContentTag(ctx, draftTag(r), raw, in.SHA256); err != nil {
		return checkedDraft{}, err
	} else if !ok {
		return checkedDraft{}, conflict("sha256 is not this draft's: it is not the draft that was approved; read it again with mail.draft.raw.get")
	}
	if bareCR(raw) {
		return checkedDraft{}, conflict("the draft has a line break kelso doesn't send (a CR without LF); change the draft with mail.draft.update")
	}
	h, ok := strictHeaderSection(headerBytes(raw))
	if !ok {
		return checkedDraft{}, conflict("the draft's header can't be read whole; change the draft with mail.draft.update")
	}
	have, ok := draftRecipients(h)
	if !ok {
		return checkedDraft{}, conflict("the draft has a recipient field kelso can't read; change the draft with mail.draft.update")
	}
	if !sameRecipients(have, want) {
		return checkedDraft{}, conflict("to, cc and bcc must name exactly the draft's recipients")
	}
	froms := h.Values("From")
	if len(froms) != 1 {
		return checkedDraft{}, conflict("the draft must have one From field")
	}
	list, err := addressParser.ParseList(froms[0])
	if err != nil || len(list) != 1 || kit.CheckMailAddress(list[0].Address) != nil {
		return checkedDraft{}, conflict("the draft's From field must name one address")
	}
	from := strings.ToLower(list[0].Address)
	messageID := draftSendID(in.SHA256, from)
	saved := withMessageID(raw, messageID)
	data, _ := stripBcc(saved)
	return checkedDraft{data: data, saved: saved, from: from, rcpt: have.all(), messageID: messageID}, nil
}

// DraftSend sends a draft as it reads now under its ref, to exactly the recipients the input names: it reads the
// draft's bytes (a declared read of mail.draft.raw.get), checks them against the input's sha256 and the
// recipients against the draft's To, Cc and Bcc, removes the Bcc field, gives the message a new Message-ID and
// submits the rest unchanged. An IMAP
// message never changes under its ref, and a changed draft is a new UID, so what was approved is what is sent. Then
// the message is saved to the sent folder (save_sent) and the draft expunged; a failure there, or a draft the
// server still holds after the expunge, leaves the mail sent and says so in the notes.
var DraftSend = kit.Op[DraftSendIn, Sent]{
	ID: "mail.draft.send", Version: 1, Title: "Send a mail draft",
	Summary: `Send mail draft {id} from {connection} to {to} cc {cc} bcc {bcc}`,
	Targets: kit.Targets{"id": canonicalRef, "to": canonicalAddress, "cc": canonicalAddress, "bcc": canonicalAddress, recipientTarget: canonicalAddress},
	RuleFields: func(in DraftSendIn) map[string][]string {
		all := make([]string, 0, len(in.To)+len(in.Cc)+len(in.Bcc))
		all = append(append(append(all, in.To...), in.Cc...), in.Bcc...)
		return map[string][]string{recipientTarget: all}
	},
	Preview: func(ctx kit.Ctx, in DraftSendIn) (kit.Preview, error) {
		want, err := sendRecipients(ctx, in)
		if err != nil {
			return kit.Preview{}, err
		}
		var d RawDraft
		if err := kit.ReadOp(ctx, DraftRawGet.ID, DraftRawGetIn{ID: in.ID}, &d); err != nil {
			return kit.Preview{}, err
		}
		var b strings.Builder
		b.WriteString("From: " + d.From.Address + nameSuffix(d.From.Name) + "\n")
		for _, l := range []struct {
			name string
			as   []string
		}{{"To", want.To}, {"Cc", want.Cc}, {"Bcc", want.Bcc}} {
			if len(l.as) > 0 {
				b.WriteString(l.name + ": " + strings.Join(l.as, ", ") + "\n")
			}
		}
		b.WriteString("Subject: " + d.Subject + "\n\n" + d.Raw)
		notes := []string{"Sends the draft as it reads now to " + strconv.Itoa(len(want.all())) + " recipient(s); sent mail can't be recalled.",
			"The Bcc field is removed before sending and the message gets a new Message-ID; nothing else in the draft is changed."}
		if d.SHA256 != in.SHA256 {
			notes = append(notes, "The sha256 given is not the one the draft has now: if the draft changed, the send is refused.")
		}
		if !d.RawExact {
			notes = append(notes, "As the draft reads now, the send is refused: its bytes are not UTF-8, so they can't be shown.")
		}
		return kit.Preview{Text: b.String(), RiskNotes: notes}, nil
	},
	Run: func(ctx kit.Ctx, in DraftSendIn) (Sent, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return Sent{}, err
		}
		want, err := sendRecipients(ctx, in)
		if err != nil {
			return Sent{}, err
		}
		// The draft is read and checked first, before any verb of the op's own: a read the broker refuses, or a
		// draft that isn't the approved one, then ends the call with no write sent (and no write grant to account
		// for in reconcile).
		var d RawDraft
		if err := kit.ReadOp(ctx, DraftRawGet.ID, DraftRawGetIn{ID: in.ID}, &d); err != nil {
			return Sent{}, err
		}
		if !d.RawExact {
			return Sent{}, conflict("the draft's bytes are not UTF-8: kelso sends only drafts it can show; save it again")
		}
		cd, err := checkDraft(ctx, r, []byte(d.Raw), in, want)
		if err != nil {
			return Sent{}, err
		}
		folders := &specialFolders{ctx: ctx}
		drafts, err := folders.folder(roleDrafts)
		if err != nil {
			return Sent{}, err
		}
		if !kit.SameMailFolder(drafts, r.Folder) {
			return Sent{}, invalidInput("input.id: the message is not in the drafts folder")
		}
		if _, err := call(ctx, kit.VerbSubmit, kit.MailArgs{From: cd.from, Rcpt: cd.rcpt}, cd.data); err != nil {
			return Sent{}, err
		}
		out := Sent{MessageID: cd.messageID, Recipients: len(cd.rcpt)}
		afterSend(ctx, folders, &out, cd.saved)
		if gone, err := expunged(ctx, r); err != nil {
			out.Notes = append(out.Notes, "The mail was sent but the draft was not removed: "+reasonOf(err))
		} else if !gone {
			out.Notes = append(out.Notes, "The mail was sent but the draft is still in the drafts folder: the server kept it after the expunge; delete it in the mail client.")
		}
		return out, nil
	},
}
