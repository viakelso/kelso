// Package mail is the generic mail connector's Go side (32 Mail beyond Google; ADR-0060): typed ops on
// connectors/kit over any IMAP server, with an optional submission server for sending, and its watch kind. Its
// manifest is api/manifests/mail/v1.yaml. Every request is a verb of the broker's mail transport (kit.Mail): the
// broker builds the IMAP and SMTP commands from the verb's validated arguments and enforces the routes, the folder
// limit, the sender addresses and the Bcc rule without trusting this code.
//
// Ops:
//
//	mail.folder.list            the folders, with their roles and counts
//	mail.message.list           a folder's newest messages
//	mail.message.search         a folder's messages matching criteria
//	mail.message.get            one message: headers, text, attachments listed
//	mail.thread.get             the messages of one conversation in a folder
//	mail.changes.list           a folder's new messages since a token (the watch's read op)
//	mail.draft.list, get        the drafts folder
//	mail.draft.raw.get          a draft's exact bytes and their SHA-256 (what draft.send checks and sends)
//	mail.message.flags.update   set or clear \Seen, \Flagged, \Answered and keywords
//	mail.message.move           move to another folder
//	mail.message.trash, untrash move to and from the trash folder
//	mail.draft.create, update   save a plain-text draft (update: a new draft, then the old one expunged)
//	mail.draft.delete           expunge a draft
//	mail.message.send           send a plain-text message (outward, at most once)
//	mail.draft.send             send a draft exactly as it reads (outward, at most once)
//	mail.attachment.download    one attachment part, through the file protocol (attach.go)
//	mail.message.attach.send    send a message with staged files (outward, at most once)
//	mail.draft.attach.create, update   save a draft with staged files
//	mail.message.forward        forward a message whole, with its attachments (outward, at most once)
//
// # Ids
//
// A message's id is its ref, "<folder>/<uidvalidity>/<uid>" (kit.MailRef). An IMAP message never changes under its
// UID, and a UID is never reused under one UIDVALIDITY, so a ref names one message for good: when the folder was
// rebuilt (another UIDVALIDITY) or the message is gone, the ref is not_found, never another message.
//
// # Labels
//
// Outputs carry labels: the folder, then the message's flags and keywords (\Seen, \Flagged, $Forwarded, …), so
// label-scoped data rules and the default never-pass lock apply as for Google's labels.
//
// # Intake connections
//
// With trusted_authserv_id set, the connection is an intake connection (32 Forwarding-only intake): the broker
// withholds every message that didn't come through one of the forwarders (mailwire.CheckIntake) unless unverified is
// mark. Outputs then carry forwarded (verified or unverified) and sender_auth, the original sender's
// authentication as the forwarder saw it.
//
// # Settings
//
// Besides the servers, the folders and the sender addresses, a connection sizes what the ops return and send
// (settings.go; 32 Settings): max_items (messages a list, search, draft list or conversation returns, default 100),
// max_body_chars (the longest body a read returns or a message written has, default 200000) and max_recipients (the
// recipients of a message and the addresses a read lists per header, default 100). Each is a count from 1 up with no
// upper bound. The request rate is the connection's ceiling rate: the manifest's imap group has
// ceiling_rate.
//
// Like every connector, the package imports only connectors/kit, api and the standard library. It never sees a
// credential.
package mail

import (
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// ID is the connector id; Major its manifest major version.
const (
	ID    = "mail"
	Major = 1
)

// Connector returns the mail connector's Go side.
func Connector() kit.Connector {
	return kit.Connector{ID: ID, Major: Major, Ops: Ops(), Watches: Watches()}
}

// Ops returns every op of the connector, in catalog order.
func Ops() []kit.AnyOp {
	return []kit.AnyOp{
		FolderList, MessageList, MessageSearch, MessageGet, ThreadGet, ChangesList,
		DraftList, DraftGet, DraftRawGet,
		FlagsUpdate, MessageMove, MessageTrash, MessageUntrash,
		DraftCreate, DraftUpdate, DraftDelete,
		MessageSend, DraftSend,
		AttachmentDownload, MessageAttachSend, DraftAttachCreate, DraftAttachUpdate, MessageForward,
	}
}

// Connection settings the connector reads (the manifest's config).
const (
	cfgDrafts   = "drafts_folder"
	cfgSent     = "sent_folder"
	cfgTrash    = "trash_folder"
	cfgSaveSent = "save_sent"
)

func invalidInput(reason string) error {
	return &kit.CallError{Code: problem.InvalidInput, Reason: reason}
}

func conflict(reason string) error { return &kit.CallError{Code: problem.Conflict, Reason: reason} }

// Fixed errors.
var (
	errGone = &kit.CallError{Code: problem.NotFound,
		Reason: "the message is not there: it was moved or deleted, or its folder was rebuilt; list the folder again"}
	// errHeld is a message an intake connection's check holds (32 Held mail): it is there, but agents and apps
	// never read or change it, as a message the content filter withholds; the owner reads it in the held mail view.
	errHeld = &kit.CallError{Code: problem.WithheldByFilter,
		Reason: "the message is held: the connection's intake check did not verify it; the owner can read and release it in the admin's held mail"}
	errNoFolder = &kit.CallError{Code: problem.NotFound, Reason: "the folder doesn't exist on the mail server"}
	errRefused  = &kit.CallError{Code: problem.UpstreamError, Reason: "the mail server refused the command"}
	errQuota    = &kit.CallError{Code: problem.UpstreamError, Reason: "the mailbox is over its quota"}
	errTooLarge = &kit.CallError{Code: problem.InvalidInput, Reason: "the message is larger than the mail server takes"}
	errRejected = &kit.CallError{Code: problem.UpstreamError, Reason: "the submission server refused the message"}
	errDeferred = &kit.CallError{Code: problem.Transient, Reason: "the submission server deferred the message; nothing was sent"}
)

// call runs one verb and turns a result that isn't a success into an error with a fixed reason; the server's text
// never reaches the caller (the broker passes only response codes).
func call(ctx kit.Ctx, verb string, args kit.MailArgs, body []byte) (*kit.MailResult, error) {
	res, err := kit.Mail(ctx, verb, args, body)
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

// resultError classifies a verb's result.
func resultError(res *kit.MailResult) error {
	switch res.Code {
	case kit.MailCodeUIDValid, kit.MailCodeNotFound:
		return errGone
	case kit.MailCodeHeld:
		return errHeld
	case kit.MailCodeUnsupport:
		return unsupported(res.Missing)
	case kit.MailCodeTooLarge:
		return errTooLarge
	case kit.MailCodeRejected:
		return errRejected
	case kit.MailCodeDeferred:
		return errDeferred
	}
	if res.Status == kit.MailOK {
		return nil
	}
	switch strings.ToUpper(res.Code) {
	case kit.MailCodeNonExist, kit.MailCodeTryCreate:
		return errNoFolder
	case kit.MailCodeOverQuota:
		return errQuota
	}
	return errRefused
}

// unsupported is a capability the server lacks; nothing was changed.
func unsupported(capability string) error {
	if capability == "" || len(capability) > 32 || strings.ContainsFunc(capability, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '=' }) {
		return conflict("the mail server lacks a capability this op needs; nothing was changed")
	}
	return conflict("the mail server lacks " + capability + ", which this op needs; nothing was changed")
}

// ref is a parsed message id.
type ref struct {
	Folder      string
	UIDValidity uint32
	UID         uint32
}

func (r ref) String() string { return kit.MailRef(r.Folder, r.UIDValidity, r.UID) }

func (r ref) args() kit.MailArgs {
	return kit.MailArgs{Folder: r.Folder, UIDValidity: r.UIDValidity, UIDs: []uint32{r.UID}}
}

// parseRef reads a message id; field names the input field for the error.
func parseRef(field, s string) (ref, error) {
	f, v, u, ok := kit.ParseMailRef(s)
	if !ok {
		return ref{}, invalidInput("input." + field + ": not a message id (folder/uidvalidity/uid) from a list, search or get")
	}
	if strings.EqualFold(f, "INBOX") {
		f = "INBOX"
	}
	return ref{Folder: f, UIDValidity: v, UID: u}, nil
}

// canonicalRef canonicalises a message id for policy: the ref as kit.MailRef writes it (INBOX in upper case, the
// only folder name IMAP compares without case).
func canonicalRef(_ kit.Ctx, v string) (string, error) {
	r, err := parseRef("id", strings.TrimSpace(v))
	if err != nil {
		return "", err
	}
	return r.String(), nil
}

// canonicalFolder canonicalises a folder name for policy.
func canonicalFolder(_ kit.Ctx, v string) (string, error) {
	if kit.CheckMailFolder(v) != nil {
		return "", invalidInput("input.folder: not a folder name")
	}
	if strings.EqualFold(v, "INBOX") {
		return "INBOX", nil
	}
	return v, nil
}

// checkFolder checks a folder input.
func checkFolder(field, v string) (string, error) {
	if kit.CheckMailFolder(v) != nil {
		return "", invalidInput("input." + field + ": not a folder name")
	}
	if strings.EqualFold(v, "INBOX") {
		return "INBOX", nil
	}
	return v, nil
}

// Special-use roles (RFC 6154) and the settings that name them where the server marks none.
const (
	roleDrafts = `\Drafts`
	roleSent   = `\Sent`
	roleTrash  = `\Trash`
)

var roleSetting = map[string]string{roleDrafts: cfgDrafts, roleSent: cfgSent, roleTrash: cfgTrash}

// specialFolder finds the folder of a role: the connection's setting when it has one, else the folder the server
// marks with the role (imap.list, filtered by the folder limit). Without either the op can't run.
func specialFolder(ctx kit.Ctx, role string) (string, error) {
	return (&specialFolders{ctx: ctx}).folder(role)
}

// specialFolders finds the folders of several roles in one run with at most one imap.list: an approved write's
// statement allows one grant for each verb route its op declares, so an op that needs two roles (mail.draft.send:
// drafts, then sent) must not list twice.
type specialFolders struct {
	ctx    kit.Ctx
	listed []kit.MailFolder // the server's folders, once listed
	done   bool
}

// folder finds the folder of a role, as specialFolder does.
func (s *specialFolders) folder(role string) (string, error) {
	if v := strings.TrimSpace(s.ctx.Connection().Config[roleSetting[role]]); v != "" {
		if kit.CheckMailFolder(v) != nil {
			return "", conflict("the connection's " + roleSetting[role] + " setting is not a folder name")
		}
		return v, nil
	}
	if !s.done {
		res, err := call(s.ctx, kit.VerbList, kit.MailArgs{}, nil)
		if err != nil {
			return "", err
		}
		s.listed, s.done = res.Folders, true
	}
	for _, f := range s.listed {
		for _, a := range f.Attrs {
			if strings.EqualFold(a, role) && kit.CheckMailFolder(f.Name) == nil {
				return f.Name, nil
			}
		}
	}
	return "", conflict("the mail server marks no " + strings.TrimPrefix(role, `\`) + " folder within the connection's folders; set " + roleSetting[role])
}

// saveSent reports whether a sent message is appended to the sent folder (setting save_sent, default on).
func saveSent(ctx kit.Ctx) bool {
	switch strings.ToLower(strings.TrimSpace(ctx.Connection().Config[cfgSaveSent])) {
	case "off", "false", "no", "0":
		return false
	}
	return true
}
