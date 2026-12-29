package mail

import "net/textproto"

// StripBcc and HeaderOf export the draft send's header handling to the fuzz tests.
func StripBcc(raw []byte) ([]byte, bool) { return stripBcc(raw) }

func HeaderOf(raw []byte) textproto.MIMEHeader { return parseHeaderSection(headerBytes(raw)) }

// HeaderBytes is headerBytes.
func HeaderBytes(raw []byte) []byte { return headerBytes(raw) }

// FieldSection is fieldSection.
func FieldSection(raw []byte) []byte { return fieldSection(raw) }

// StripField is stripField.
func StripField(raw []byte, name string) []byte { out, _ := stripField(raw, name); return out }

// StrictHeader is strictHeaderSection over a raw message's header.
func StrictHeader(raw []byte) bool { _, ok := strictHeaderSection(headerBytes(raw)); return ok }

// Sizing defaults, for the test that the manifest states the same.
const (
	DefaultMaxItems      = defaultMaxItems
	DefaultMaxBodyChars  = defaultMaxBodyChars
	DefaultMaxRecipients = defaultMaxRecipients
)

// WithMessageID is withMessageID.
func WithMessageID(raw []byte, id string) []byte { return withMessageID(raw, id) }

// DraftSendID is draftSendID.
func DraftSendID(bcc []byte, from string) string { return draftSendID(bcc, from) }

// ReferencesOf is referencesOf.
func ReferencesOf(h textproto.MIMEHeader) (string, []string) { return referencesOf(h) }
