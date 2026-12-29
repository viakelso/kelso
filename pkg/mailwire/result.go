package mailwire

import (
	"bufio"
	"bytes"
	"net/mail"
	"net/textproto"
	"strings"
)

// Result is a verb's answer as the broker returns it to the gateway (ExecResult.mail's body): built from what the
// IMAP and SMTP libraries parsed, never the server's response text. Status is the tagged status of the verb's last
// IMAP command ("ok", "no", "bad") or, for smtp.submit, "ok" or "no" by the reply's class; Code is the server's
// response code (an atom such as NONEXISTENT or TRYCREATE) or one of the Code* values below. Only the fields of the
// verb are set.
type Result struct {
	Status string `json:"status"`
	Code   string `json:"code,omitempty"`
	// Missing names the capability a verb needs and the server lacks (Code CodeUnsupported): "UIDPLUS".
	Missing string `json:"missing,omitempty"`

	Folders  []Folder     `json:"folders,omitempty"`  // list
	Mailbox  *Mailbox     `json:"mailbox,omitempty"`  // status, search, changes, fetch_*: the folder's state
	UIDs     []uint32     `json:"uids,omitempty"`     // search, changes: ascending
	Messages []Message    `json:"messages,omitempty"` // fetch_meta
	Texts    []Text       `json:"texts,omitempty"`    // fetch_text
	Raw      []byte       `json:"raw,omitempty"`      // fetch_raw: the message, base64 in JSON
	Data     []byte       `json:"data,omitempty"`     // fetch_part: the part, decoded from its transfer encoding
	Moved    []UIDPair    `json:"moved,omitempty"`    // move: old UID to new UID, when the server says (COPYUID)
	Appended *Appended    `json:"appended,omitempty"` // append: the new message's UID (APPENDUID); move: the target UIDVALIDITY (COPYUID), UID 0
	Expunged []uint32     `json:"expunged,omitempty"` // expunge, move: the UIDs gone from the folder
	Flags    []FlagChange `json:"flags,omitempty"`    // store_flags: each message's flags after the change
	SMTP     uint32       `json:"smtp,omitempty"`     // submit: the reply code to the end of DATA
	// Caps (status) lists the capabilities among CapUIDPlus and CapMove the server has, so an op that needs one
	// refuses before it changes anything.
	Caps []string `json:"caps,omitempty"`
	// Held (intake.held) lists the folder's newest messages, oldest first, with the intake check's reason for each it
	// holds ("" for one that passes) and the owner's decision; for one message, it alone, with Raw holding its bytes.
	Held []Held `json:"held,omitempty"`
	// Decided (intake.release, intake.drop) lists the UIDs whose decision the broker recorded.
	Decided []uint32 `json:"decided,omitempty"`
}

// Held is one message the intake check withholds, as the owner's view lists it: what the server says of it and why
// it was held, never its text (intake.held with one UID returns that in Result.Raw).
type Held struct {
	UID          uint32    `json:"uid"`
	InternalDate string    `json:"internal_date,omitempty"` // RFC 3339
	Size         int64     `json:"size"`
	Envelope     *Envelope `json:"envelope,omitempty"`
	// Reason is why the check held it (HeldNoTrusted, HeldNotForwarded).
	Reason string `json:"reason"`
	// Decision is the owner's decision recorded for it: "" (none), DecisionReleased or DecisionDropped.
	Decision string `json:"decision,omitempty"`
}

// The owner's decisions on held mail (Held.Decision).
const (
	DecisionReleased = "released"
	DecisionDropped  = "dropped"
)

// Capabilities status reports.
const (
	CapUIDPlus = "UIDPLUS"
	CapMove    = "MOVE"
)

// Result status values.
const (
	StatusOK  = "ok"
	StatusNo  = "no"
	StatusBad = "bad"
)

// Codes the broker sets itself.
const (
	// CodeUIDValidity: the folder's UIDVALIDITY differs from the one the request named; its UIDs name other
	// messages now, so nothing was read or changed (the caller's refs are not_found).
	CodeUIDValidity = "uidvalidity"
	// CodeUnsupported: the server lacks a capability the verb needs (Missing names it); nothing was sent.
	CodeUnsupported = "unsupported"
	// CodeTooLarge: the server's advertised limit (SMTP SIZE, IMAP APPENDLIMIT) is below the body; nothing was sent.
	CodeTooLarge = "too_large"
	// CodeNotFound: a UID the request named is not in the folder.
	CodeNotFound = "not_found"
	// CodeHeld: a UID the request named is a message an intake connection's check holds (32 Held mail); nothing was
	// read or changed. Its status is no, so a reader that doesn't know the code still sees a refusal.
	CodeHeld = "held"
	// CodeRejected: the server refused the submission (an SMTP 5xx), or a recipient.
	CodeRejected = "rejected"
	// CodeDeferred: the server deferred the submission (an SMTP 4xx).
	CodeDeferred = "deferred"
)

// Folder is one folder of a listing.
type Folder struct {
	Name  string   `json:"name"`
	Delim string   `json:"delim,omitempty"`
	Attrs []string `json:"attrs,omitempty"` // \Noselect, \HasChildren, and the special-use roles (\Sent, \Drafts, …)
	// Status is the folder's state when the server answered LIST-STATUS or a STATUS for it.
	Status *Mailbox `json:"status,omitempty"`
}

// Mailbox is a folder's state.
type Mailbox struct {
	Name        string `json:"name"`
	UIDValidity uint32 `json:"uidvalidity"`
	UIDNext     uint32 `json:"uidnext,omitempty"`
	Messages    uint32 `json:"messages"`
	Unseen      uint32 `json:"unseen,omitempty"`
}

// Message is one message of fetch_meta.
type Message struct {
	UID          uint32    `json:"uid"`
	Flags        []string  `json:"flags"`
	InternalDate string    `json:"internal_date,omitempty"` // RFC 3339
	Size         int64     `json:"size"`
	Envelope     *Envelope `json:"envelope,omitempty"`
	Structure    *Part     `json:"structure,omitempty"`
	// Header is the message's header section, as the server stores it.
	Header []byte `json:"header,omitempty"`
}

// Envelope is the IMAP envelope (RFC 9051 7.5.2), with encoded words decoded where the library could.
type Envelope struct {
	Date      string    `json:"date,omitempty"` // RFC 3339, when the Date header parsed
	Subject   string    `json:"subject,omitempty"`
	From      []Address `json:"from,omitempty"`
	Sender    []Address `json:"sender,omitempty"`
	ReplyTo   []Address `json:"reply_to,omitempty"`
	To        []Address `json:"to,omitempty"`
	Cc        []Address `json:"cc,omitempty"`
	Bcc       []Address `json:"bcc,omitempty"`
	InReplyTo []string  `json:"in_reply_to,omitempty"`
	MessageID string    `json:"message_id,omitempty"`
}

// Address is one address of an envelope.
type Address struct {
	Name    string `json:"name,omitempty"`
	Address string `json:"address"`
}

// Part is a node of a message's body structure.
type Part struct {
	Section     string            `json:"section"` // "1", "1.2"; "" for the message itself when it is not multipart
	Type        string            `json:"type"`    // lower case: "text/plain", "multipart/mixed"
	Params      map[string]string `json:"params,omitempty"`
	ID          string            `json:"id,omitempty"`
	Description string            `json:"description,omitempty"`
	Encoding    string            `json:"encoding,omitempty"` // lower case: "base64", "quoted-printable", …
	Size        uint32            `json:"size,omitempty"`
	Disposition string            `json:"disposition,omitempty"` // lower case: "attachment", "inline"
	Filename    string            `json:"filename,omitempty"`
	Parts       []Part            `json:"parts,omitempty"`
}

// Text is one part fetch_text read: its bytes as stored (still in their transfer encoding) and whether Max cut it.
type Text struct {
	Part      string `json:"part"`
	Data      []byte `json:"data"`
	Truncated bool   `json:"truncated,omitempty"`
}

// UIDPair maps a message's UID in the source folder to its UID in the target folder.
type UIDPair struct {
	From uint32 `json:"from"`
	To   uint32 `json:"to"`
}

// Appended is the UID an appended message got.
type Appended struct {
	UIDValidity uint32 `json:"uidvalidity"`
	UID         uint32 `json:"uid"`
}

// FlagChange is a message's flags after store_flags.
type FlagChange struct {
	UID   uint32   `json:"uid"`
	Flags []string `json:"flags"`
}

// CheckSubmitBody checks the DATA bytes of smtp.submit against the envelope and the connection's sender addresses:
// no bare CR anywhere (RFC 5322 2.3 allows CR only before LF; the dot-stuffing writer passes a bare CR through, so
// "<CR>.<CR><LF>" would reach a lenient server as an end of DATA, and a header line split by one hides a field from
// the checks below), the header parses with no whitespace in a field name, every From, Sender, Resent-From and Resent-Sender address
// is one of senders, the envelope sender too, and the message has
// no Bcc or Resent-Bcc field (Bcc recipients go only into RCPT TO; a Bcc field in the sent bytes would show them to
// every recipient). It returns a short rule name on failure, never header content.
func CheckSubmitBody(body []byte, envelopeFrom string, senders []string) (rule string, ok bool) {
	if !SenderAllowed(senders, envelopeFrom) {
		return "sender_not_allowed", false
	}
	for i, c := range body {
		if c == '\r' && (i+1 == len(body) || body[i+1] != '\n') {
			return "bare_cr", false
		}
	}
	tp := textproto.NewReader(bufio.NewReader(bytes.NewReader(body)))
	h, err := tp.ReadMIMEHeader()
	if err != nil {
		return "header", false
	}
	for name := range h {
		if strings.ContainsAny(name, " \t") {
			// "From :" is a From field to a lenient reader (RFC 5322 4.5's obsolete syntax) but a separate key
			// here, so it would escape the checks below.
			return "header", false
		}
		switch strings.ToLower(name) {
		case "bcc", "resent-bcc":
			return "bcc_header", false
		}
	}
	froms := h.Values("From")
	if len(froms) != 1 {
		return "from_header", false
	}
	for _, field := range []string{"From", "Sender", "Resent-From", "Resent-Sender"} {
		for _, v := range h.Values(field) {
			list, err := mail.ParseAddressList(v)
			if err != nil || len(list) == 0 {
				return "from_header", false
			}
			for _, a := range list {
				if !SenderAllowed(senders, a.Address) {
					return "sender_not_allowed", false
				}
			}
		}
	}
	return "", true
}
