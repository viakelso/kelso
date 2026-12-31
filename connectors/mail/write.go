package mail

import (
	"errors"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// describe renders a message for a write's preview from a declared read of get (screened as that op's output): the
// sender, subject and date. A read that failed shows the ref only; the runtime still fails the preview with the
// read's refusal (withheld_by_filter for a message the filter withholds whole), and Run decides on the message itself.
func describe(ctx kit.Ctx, readOp, id string) string {
	var m Message
	if err := kit.ReadOp(ctx, readOp, MessageGetIn{ID: id, MaxBodyChars: screenChars(ctx)}, &m); err != nil {
		return "Message " + id
	}
	return "From: " + m.From.Address + nameSuffix(m.From.Name) + "\nSubject: " + m.Subject + "\nDate: " + m.Date + "\nFolder: " + m.Folder
}

// screened reads the message a write addresses (a declared read of readOp, mail.message.get or mail.draft.get)
// before any verb of the write's own. The gateway screens a write's declared reads for items the content filter
// withholds whole (an auth_mail message under a never-pass lock): such a message is refused withheld_by_filter, so
// no write moves, flags, trashes, changes or deletes a message an agent may not read. The read asks for the body a
// read returns (screenChars), so the screening sees what a read of the message would.
func screened(ctx kit.Ctx, readOp string, r ref) (Message, error) {
	var m Message
	err := kit.ReadOp(ctx, readOp, MessageGetIn{ID: r.String(), MaxBodyChars: screenChars(ctx)}, &m)
	return m, err
}

func nameSuffix(n string) string {
	if n == "" {
		return ""
	}
	return " (" + n + ")"
}

// --- mail.message.flags.update ---

// FlagsUpdateIn sets and clears flags of one message.
type FlagsUpdateIn struct {
	ID     string   `json:"id" kelso:"summary,target" doc:"The message id (folder/uidvalidity/uid)." jsonschema:"minLength=5,maxLength=1100"`
	Add    []string `json:"add,omitempty" kelso:"summary" doc:"Flags to set: \\Seen, \\Flagged, \\Answered, or keywords ($Label, Work), up to 128 characters." jsonschema:"maxLength=128"`
	Remove []string `json:"remove,omitempty" kelso:"summary" doc:"Flags to clear, as add." jsonschema:"maxLength=128"`
}

// Flagged is a message's labels after a change.
type Flagged struct {
	ID        string        `json:"id"`
	Labels    []string      `json:"labels" doc:"The folder, then the flags after the change."`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// settable are the system flags an agent may change. \Deleted is not one: a message flagged \Deleted is gone at
// the next expunge of any client, so setting it would be a delete under a flag op's risk; \Draft and \Recent belong
// to the server and the drafts ops.
var settable = []string{`\Seen`, `\Flagged`, `\Answered`}

func checkFlags(field string, fs []string) ([]string, error) {
	out := []string{}
	for _, f := range fs {
		if strings.HasPrefix(f, `\`) {
			i := slices.IndexFunc(settable, func(s string) bool { return strings.EqualFold(s, f) })
			if i < 0 {
				return nil, invalidInput("input." + field + `: only \Seen, \Flagged, \Answered and keywords can be changed`)
			}
			f = settable[i]
		}
		if kit.CheckMailFlag(f) != nil {
			return nil, invalidInput("input." + field + ": not a flag or keyword")
		}
		out = append(out, f)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// FlagsUpdate sets and clears flags of one message. Repeating it leaves the same flags.
var FlagsUpdate = kit.Op[FlagsUpdateIn, Flagged]{
	ID: "mail.message.flags.update", Version: 1, Title: "Change mail flags",
	Summary: "Change the flags of mail message {id} in {connection}: add {add}, remove {remove}", Targets: idTargets,
	Preview: func(ctx kit.Ctx, in FlagsUpdateIn) (kit.Preview, error) {
		add, rm, err := flagLists(in)
		if err != nil {
			return kit.Preview{}, err
		}
		return kit.Preview{Before: describe(ctx, MessageGet.ID, in.ID),
			Text: "Set: " + strings.Join(add, " ") + "\nClear: " + strings.Join(rm, " ")}, nil
	},
	Run: func(ctx kit.Ctx, in FlagsUpdateIn) (Flagged, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return Flagged{}, err
		}
		add, rm, err := flagLists(in)
		if err != nil {
			return Flagged{}, err
		}
		if _, err := screened(ctx, MessageGet.ID, r); err != nil {
			return Flagged{}, err
		}
		a := r.args()
		a.Add, a.Remove = add, rm
		res, err := call(ctx, kit.VerbStoreFlags, a, nil)
		if err != nil {
			return Flagged{}, err
		}
		out := Flagged{ID: r.String(), Labels: []string{r.Folder}}
		for _, fc := range res.Flags {
			if fc.UID == r.UID {
				out.Labels = labelsOf(r.Folder, fc.Flags, &out.Truncated)
			}
		}
		return out, nil
	},
}

func flagLists(in FlagsUpdateIn) (add, rm []string, err error) {
	if add, err = checkFlags("add", in.Add); err != nil {
		return nil, nil, err
	}
	if rm, err = checkFlags("remove", in.Remove); err != nil {
		return nil, nil, err
	}
	if len(add)+len(rm) == 0 {
		return nil, nil, invalidInput("input: give flags to add or remove")
	}
	for _, f := range add {
		if slices.ContainsFunc(rm, func(r string) bool { return strings.EqualFold(r, f) }) {
			return nil, nil, invalidInput("input: add and remove name the same flag")
		}
	}
	return add, rm, nil
}

// --- mail.message.move, trash, untrash ---

// MoveIn moves one message.
type MoveIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"The message id (folder/uidvalidity/uid)." jsonschema:"minLength=5,maxLength=1100"`
	To string `json:"to" kelso:"summary,target" doc:"The folder to move it to." jsonschema:"minLength=1,maxLength=1024"`
}

// Moved is where a message went.
type Moved struct {
	ID     string `json:"id,omitempty" doc:"The message's new id, when the server says it (UIDPLUS)."`
	Folder string `json:"folder" doc:"The folder it is in now."`
}

var moveTargets = kit.Targets{"id": canonicalRef, "to": canonicalFolder}

// MessageMove moves one message to another folder (MOVE, or COPY and an expunge of that UID only with UIDPLUS).
var MessageMove = kit.Op[MoveIn, Moved]{
	ID: "mail.message.move", Version: 1, Title: "Move a mail message",
	Summary: "Move mail message {id} in {connection} to folder {to}", Targets: moveTargets,
	Preview: func(ctx kit.Ctx, in MoveIn) (kit.Preview, error) {
		return kit.Preview{Before: describe(ctx, MessageGet.ID, in.ID), Text: "Moves the message to " + in.To + "."}, nil
	},
	Run: func(ctx kit.Ctx, in MoveIn) (Moved, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return Moved{}, err
		}
		to, err := checkFolder("to", in.To)
		if err != nil {
			return Moved{}, err
		}
		if _, err := screened(ctx, MessageGet.ID, r); err != nil {
			return Moved{}, err
		}
		return moveTo(ctx, r, to)
	},
}

func moveTo(ctx kit.Ctx, r ref, to string) (Moved, error) {
	if kit.SameMailFolder(r.Folder, to) {
		return Moved{ID: r.String(), Folder: r.Folder}, nil
	}
	a := r.args()
	a.To = to
	res, err := call(ctx, kit.VerbMove, a, nil)
	if err != nil {
		return Moved{}, err
	}
	out := Moved{Folder: to}
	for _, p := range res.Moved {
		if p.From == r.UID && p.To != 0 && res.Appended != nil && res.Appended.UIDValidity != 0 {
			out.ID = kit.MailRef(to, res.Appended.UIDValidity, p.To)
		}
	}
	return out, nil
}

// TrashIn trashes one message.
type TrashIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"The message id (folder/uidvalidity/uid)." jsonschema:"minLength=5,maxLength=1100"`
}

// MessageTrash moves one message to the trash folder (the server's \Trash, or the trash_folder setting). There is
// no permanent delete op.
var MessageTrash = kit.Op[TrashIn, Moved]{
	ID: "mail.message.trash", Version: 1, Title: "Trash a mail message", Summary: "Trash mail message {id} in {connection}",
	Targets: idTargets,
	Preview: func(ctx kit.Ctx, in TrashIn) (kit.Preview, error) {
		return kit.Preview{Before: describe(ctx, MessageGet.ID, in.ID), Text: "Moves the message to the trash folder."}, nil
	},
	Run: func(ctx kit.Ctx, in TrashIn) (Moved, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return Moved{}, err
		}
		if _, err := screened(ctx, MessageGet.ID, r); err != nil {
			return Moved{}, err
		}
		trash, err := specialFolder(ctx, roleTrash)
		if err != nil {
			return Moved{}, err
		}
		return moveTo(ctx, r, trash)
	},
}

// UntrashIn moves one message out of the trash folder.
type UntrashIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"The message id in the trash folder." jsonschema:"minLength=5,maxLength=1100"`
	To string `json:"to,omitempty" kelso:"summary,target" doc:"The folder to restore it to; default INBOX (IMAP doesn't remember where it was)." jsonschema:"maxLength=1024"`
}

// MessageUntrash moves one message from the trash folder to another folder.
var MessageUntrash = kit.Op[UntrashIn, Moved]{
	ID: "mail.message.untrash", Version: 1, Title: "Restore a trashed mail message",
	Summary: "Restore mail message {id} in {connection} to folder {to}", Targets: moveTargets,
	Preview: func(ctx kit.Ctx, in UntrashIn) (kit.Preview, error) {
		to := in.To
		if to == "" {
			to = "INBOX"
		}
		return kit.Preview{Before: describe(ctx, MessageGet.ID, in.ID), Text: "Moves the message from the trash folder to " + to + "."}, nil
	},
	Run: func(ctx kit.Ctx, in UntrashIn) (Moved, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return Moved{}, err
		}
		to, err := folderOrInbox(in.To)
		if err != nil {
			return Moved{}, err
		}
		if _, err := screened(ctx, MessageGet.ID, r); err != nil {
			return Moved{}, err
		}
		trash, err := specialFolder(ctx, roleTrash)
		if err != nil {
			return Moved{}, err
		}
		if !kit.SameMailFolder(r.Folder, trash) {
			return Moved{}, invalidInput("input.id: the message is not in the trash folder")
		}
		return moveTo(ctx, r, to)
	},
}

// --- drafts ---

// DraftCreateIn saves a new draft.
type DraftCreateIn struct {
	ComposeIn
}

// SavedDraft is a draft as saved.
type SavedDraft struct {
	ID     string `json:"id,omitempty" doc:"The draft's id, when the server says it (UIDPLUS); else list the drafts."`
	Folder string `json:"folder"`
	SHA256 string `json:"sha256" doc:"Names exactly this draft with the saved bytes to mail.draft.send. It is keyed, not their plain SHA-256. Empty without an id: mail.draft.raw.get gives it."`
}

// draftNote says what a saved draft is.
const draftNote = "Saves a draft in the drafts folder; nothing is sent."

// DraftCreate saves a plain-text draft in the drafts folder, flagged \Draft and \Seen.
var DraftCreate = kit.Op[DraftCreateIn, SavedDraft]{
	ID: "mail.draft.create", Version: 1, Title: "Save a mail draft",
	Summary: `Save a mail draft in {connection} to {to} cc {cc} bcc {bcc}: "{subject|trim:60}"`, Targets: sendTargets,
	RuleFields: func(in DraftCreateIn) map[string][]string { return allRecipients(in.ComposeIn) },
	Preview: func(ctx kit.Ctx, in DraftCreateIn) (kit.Preview, error) {
		m, err := compose(ctx, in.ComposeIn, false, time.Now())
		if err != nil {
			return kit.Preview{}, err
		}
		text, notes := renderMail(m)
		return kit.Preview{After: text, Text: text, RiskNotes: append([]string{draftNote}, notes...)}, nil
	},
	Run: func(ctx kit.Ctx, in DraftCreateIn) (SavedDraft, error) {
		m, err := compose(ctx, in.ComposeIn, false, time.Now())
		if err != nil {
			return SavedDraft{}, err
		}
		folder, err := specialFolder(ctx, roleDrafts)
		if err != nil {
			return SavedDraft{}, err
		}
		return saveDraft(ctx, folder, m)
	},
}

func saveDraft(ctx kit.Ctx, folder string, m outgoing) (SavedDraft, error) {
	raw, err := m.rfc5322(true)
	if err != nil {
		return SavedDraft{}, invalidInput("input: the message can't be composed")
	}
	res, err := call(ctx, kit.VerbAppend, kit.MailArgs{Folder: folder, Flags: []string{`\Draft`, `\Seen`}}, raw)
	if err != nil {
		return SavedDraft{}, err
	}
	out := SavedDraft{Folder: folder}
	if res.Appended != nil {
		r := ref{Folder: folder, UIDValidity: res.Appended.UIDValidity, UID: res.Appended.UID}
		out.ID = r.String()
		// The draft is saved: a tag that can't be made leaves sha256 empty, not a failed call.
		out.SHA256, _ = kit.ContentTag(ctx, draftTag(r), raw)
	}
	return out, nil
}

// DraftUpdateIn replaces a draft.
type DraftUpdateIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"The draft's id (folder/uidvalidity/uid)." jsonschema:"minLength=5,maxLength=1100"`
	ComposeIn
}

// UpdatedDraft is the new draft and whether the old one is gone.
type UpdatedDraft struct {
	SavedDraft
	OldRemoved bool `json:"old_removed" doc:"The old draft was expunged; false means both are in the drafts folder now."`
}

var draftTargets = kit.Targets{"id": canonicalRef, "to": canonicalAddress, "cc": canonicalAddress, "bcc": canonicalAddress, recipientTarget: canonicalAddress}

// isDraft reads a draft (a declared read of mail.draft.get, screened: screened) and checks it is one: flagged
// \Draft.
func isDraft(ctx kit.Ctx, r ref) error {
	d, err := screened(ctx, DraftGet.ID, r)
	if err != nil {
		return err
	}
	if !slices.Contains(d.Labels, `\Draft`) {
		return invalidInput("input.id: the message is not a draft (it has no \\Draft flag)")
	}
	return nil
}

// DraftUpdate saves a new version of a draft, then expunges the old one (by UID, so nothing else goes). A server
// without UIDPLUS is refused before anything is saved: it can't expunge one message only.
var DraftUpdate = kit.Op[DraftUpdateIn, UpdatedDraft]{
	ID: "mail.draft.update", Version: 1, Title: "Change a mail draft",
	Summary: `Change mail draft {id} in {connection} to {to} cc {cc} bcc {bcc}: "{subject|trim:60}"`, Targets: draftTargets,
	RuleFields: func(in DraftUpdateIn) map[string][]string { return allRecipients(in.ComposeIn) },
	Preview: func(ctx kit.Ctx, in DraftUpdateIn) (kit.Preview, error) {
		m, err := compose(ctx, in.ComposeIn, false, time.Now())
		if err != nil {
			return kit.Preview{}, err
		}
		text, notes := renderMail(m)
		return kit.Preview{Before: describe(ctx, DraftGet.ID, in.ID), After: text, RiskNotes: append([]string{draftNote}, notes...)}, nil
	},
	Run: func(ctx kit.Ctx, in DraftUpdateIn) (UpdatedDraft, error) {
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
		saved, err := saveDraft(ctx, r.Folder, m)
		if err != nil {
			return UpdatedDraft{}, err
		}
		out := UpdatedDraft{SavedDraft: saved}
		out.OldRemoved, _ = expunged(ctx, r)
		return out, nil
	},
}

// DraftDeleteIn deletes a draft.
type DraftDeleteIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"The draft's id (folder/uidvalidity/uid)." jsonschema:"minLength=5,maxLength=1100"`
}

// Deleted says what happened.
type Deleted struct {
	Deleted     bool     `json:"deleted" doc:"The draft is gone: the server no longer has it after the expunge."`
	AlreadyGone bool     `json:"already_gone,omitempty" doc:"The draft was gone before the call."`
	Notes       []string `json:"notes,omitempty" doc:"Why the draft is not gone, when deleted is false."`
}

// DraftDelete expunges one draft by UID (UID EXPUNGE: no other message flagged \Deleted goes with it). A server
// without UIDPLUS is refused.
var DraftDelete = kit.Op[DraftDeleteIn, Deleted]{
	ID: "mail.draft.delete", Version: 1, Title: "Delete a mail draft", Summary: "Delete mail draft {id} in {connection}",
	Targets: idTargets,
	Preview: func(ctx kit.Ctx, in DraftDeleteIn) (kit.Preview, error) {
		text := describe(ctx, DraftGet.ID, in.ID)
		return kit.Preview{Before: text, Text: "Deletes this draft for good:\n" + text}, nil
	},
	Run: func(ctx kit.Ctx, in DraftDeleteIn) (Deleted, error) {
		r, err := parseRef("id", in.ID)
		if err != nil {
			return Deleted{}, err
		}
		if err := isDraft(ctx, r); err != nil {
			if isNotFound(err) {
				return Deleted{AlreadyGone: true}, nil
			}
			return Deleted{}, err
		}
		gone, err := expunged(ctx, r)
		if err != nil {
			return Deleted{}, err
		}
		if !gone {
			return Deleted{Notes: []string{"The server kept the draft after the expunge: it is still in the drafts folder."}}, nil
		}
		return Deleted{Deleted: true}, nil
	},
}

// expunged expunges the message r names and reports whether it is gone: the broker checks the folder again after
// UID EXPUNGE and lists only the UIDs no longer there, so a server that answers OK and keeps the message (Gmail
// keeps a draft that became one message with a sent copy) reads as not gone.
func expunged(ctx kit.Ctx, r ref) (bool, error) {
	res, err := call(ctx, kit.VerbExpunge, r.args(), nil)
	if err != nil {
		return false, err
	}
	return slices.Contains(res.Expunged, r.UID), nil
}

// isNotFound reports whether err is a not_found refusal (a message that is gone).
func isNotFound(err error) bool {
	var ce *kit.CallError
	return errors.As(err, &ce) && ce.Code == problem.NotFound
}
