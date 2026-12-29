// Package mailwire is the verb gate of the mail transport (ADR-0060; 32 Verbs): the fixed set of IMAP and SMTP verbs
// the broker implements once, each verb's class, its argument object and how it is validated, the result shapes, and
// the request hash a mail grant binds. The gateway builds and the broker checks every mail request with this package,
// so both sides agree on what a verb may do; the broker runs a verb only through broker/internal/mail, which builds
// every command from the validated arguments with the IMAP and SMTP libraries. No verb takes command text.
//
// The package has no I/O and no dependency beyond pkg/grant, so the gateway links it without an IMAP library.
package mailwire

import (
	"slices"

	"viakelso.com/kelso/pkg/grant"
)

// Verb names (32 Verbs).
const (
	VerbList       = "imap.list"
	VerbStatus     = "imap.status"
	VerbSearch     = "imap.search"
	VerbFetchMeta  = "imap.fetch_meta"
	VerbFetchText  = "imap.fetch_text"
	VerbFetchRaw   = "imap.fetch_raw"
	VerbFetchPart  = "imap.fetch_part"
	VerbChanges    = "imap.changes"
	VerbStoreFlags = "imap.store_flags"
	VerbMove       = "imap.move"
	VerbAppend     = "imap.append"
	VerbExpunge    = "imap.expunge"
	VerbSubmit     = "smtp.submit"

	// The owner verbs: the held mail view of an intake connection (32 Held mail). No manifest op may declare one
	// (manifest lint), so the op runtime never signs one; the gateway signs them only for the workspace owner's
	// admin view, after a passkey step-up, under the reserved op OwnerOp. The broker runs them only on an intake
	// connection that withholds mail.
	VerbHeld    = "intake.held"    // the messages the intake check withholds, or one of them whole
	VerbRelease = "intake.release" // the owner lets held messages through: reads and searches pass them from now on
	VerbDrop    = "intake.drop"    // the owner dismisses held messages: they stay withheld and leave the held list
)

// OwnerOp is the op a grant of an owner verb names: no manifest declares it, so no agent or app call can reach it.
const OwnerOp = "kelso.mail.held@1"

// IsOwnerVerb reports whether verb is one of the owner verbs.
func IsOwnerVerb(verb string) bool {
	return verb == VerbHeld || verb == VerbRelease || verb == VerbDrop
}

// Class is a verb's fixed classification: the kind ("read" or "write") and its effects (grant.Effect values).
type Class struct {
	Kind    string
	Effects []string
}

// Critical reports whether the class carries a critical effect (destructive).
func (c Class) Critical() bool { return slices.Contains(c.Effects, string(grant.EffectDestructive)) }

var classes = map[string]Class{
	VerbList:       {Kind: "read"},
	VerbStatus:     {Kind: "read"},
	VerbSearch:     {Kind: "read"},
	VerbFetchMeta:  {Kind: "read"},
	VerbFetchText:  {Kind: "read"},
	VerbFetchRaw:   {Kind: "read"},
	VerbFetchPart:  {Kind: "read"},
	VerbChanges:    {Kind: "read"},
	VerbStoreFlags: {Kind: "write"},
	VerbMove:       {Kind: "write"},
	VerbAppend:     {Kind: "write"},
	VerbExpunge:    {Kind: "write", Effects: []string{string(grant.EffectDestructive)}},
	VerbSubmit:     {Kind: "write", Effects: []string{string(grant.EffectOutward)}},
	VerbHeld:       {Kind: "read"},
	VerbRelease:    {Kind: "write"},
	VerbDrop:       {Kind: "write"},
}

// Verbs returns every verb name, sorted.
func Verbs() []string {
	out := make([]string, 0, len(classes))
	for v := range classes {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// ClassOf returns a verb's class; false for a name that is no verb.
func ClassOf(verb string) (Class, bool) {
	c, ok := classes[verb]
	return Class{Kind: c.Kind, Effects: slices.Clone(c.Effects)}, ok
}

// Known reports whether verb is one of the verbs.
func Known(verb string) bool {
	_, ok := classes[verb]
	return ok
}

// IsRead reports whether verb is a read verb.
func IsRead(verb string) bool { return classes[verb].Kind == "read" }

// IsSMTP reports whether verb is sent to the submission server (smtp.submit) rather than the IMAP server.
func IsSMTP(verb string) bool { return verb == VerbSubmit }

// IsFilePart reports whether verb may run as a mail download's file step (grant.XferMimePart).
func IsFilePart(verb string) bool { return verb == VerbFetchPart }

// HasBody reports whether verb carries a body: the APPEND literal or the SMTP DATA bytes. Every other verb's body
// is empty.
func HasBody(verb string) bool { return verb == VerbAppend || verb == VerbSubmit }

// RequestHash is the rh of a mail grant (grant.MailRequestHash) over the verb, its argument object exactly as sent
// and the body.
func RequestHash(verb string, args, body []byte) ([]byte, error) {
	return grant.MailRequestHash(verb, args, body)
}
