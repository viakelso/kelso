package mail

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"iter"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

type textprotoHeader = textproto.MIMEHeader

func utf8Valid(b []byte) bool { return utf8.Valid(b) }

// draftTag is the label of the content tag of the draft at r, the sha256 field of the draft ops: the tag is of its bytes
// under this ref, so messages with the same bytes have different tags.
func draftTag(r ref) string { return "mail.draft " + r.String() }

// headerBytes is a message's header section, through the blank line that ends it (all of it when there is none).
// A line is blank when it holds nothing but its line end (LF or CRLF), as net/textproto reads it, so this section
// is the one the broker's header check reads.
func headerBytes(raw []byte) []byte {
	for i := 0; i < len(raw); {
		j := bytes.IndexByte(raw[i:], '\n')
		if j < 0 {
			break
		}
		line := raw[i : i+j]
		if len(line) == 0 || (len(line) == 1 && line[0] == '\r') {
			return raw[:i+j+1]
		}
		i += j + 1
	}
	return raw
}

// ComposeIn is a plain-text message as send and the draft ops take it.
type ComposeIn struct {
	From      string   `json:"from,omitempty" kelso:"summary" doc:"The sender address: one of the connection's from addresses; default the first." jsonschema:"maxLength=320"`
	To        []string `json:"to,omitempty" kelso:"summary,target" doc:"Recipients: ann@example.com or Ann <ann@example.com>. ASCII addresses only." jsonschema:"maxLength=400"`
	Cc        []string `json:"cc,omitempty" kelso:"summary,target" doc:"Copy recipients, as to." jsonschema:"maxLength=400"`
	Bcc       []string `json:"bcc,omitempty" kelso:"summary,target" doc:"Blind copy recipients, as to; other recipients don't see them." jsonschema:"maxLength=400"`
	Subject   string   `json:"subject" kelso:"summary_trim=60,free_text" doc:"Subject, one line." jsonschema:"maxLength=500"`
	Body      string   `json:"body" kelso:"free_text" doc:"Message text (plain text), at most the connection's max_body_chars characters."`
	InReplyTo string   `json:"in_reply_to,omitempty" doc:"Reply: the message_id of the message answered, like <id@host>, from mail.message.get." jsonschema:"maxLength=900"`
	// References (1.6.0) makes a reply's References header the full chain (RFC 5322 3.6.4).
	References []string `json:"references,omitempty" doc:"Reply, with in_reply_to: the references of the message answered, from mail.message.get, root first. The reply's References header is these ids, then in_reply_to; without them it is in_reply_to alone. Each a Message-ID like <id@host>; at most the connection's max_items." jsonschema:"maxLength=900"`
}

// recipientTarget is the rule field with every recipient of a send.
const recipientTarget = "recipient"

// canonicalAddress canonicalises a recipient for policy: the bare address in lower case.
func canonicalAddress(_ kit.Ctx, v string) (string, error) {
	a, err := parseAddress(v)
	if err != nil {
		return "", invalidInput("not a mail address like ann@example.com")
	}
	return a.canonical(), nil
}

var sendTargets = kit.Targets{"to": canonicalAddress, "cc": canonicalAddress, "bcc": canonicalAddress, recipientTarget: canonicalAddress}

func allRecipients(in ComposeIn) map[string][]string {
	all := make([]string, 0, len(in.To)+len(in.Cc)+len(in.Bcc))
	all = append(append(append(all, in.To...), in.Cc...), in.Bcc...)
	return map[string][]string{recipientTarget: all}
}

// outgoing is a checked message to save or send.
type outgoing struct {
	From        address
	To, Cc, Bcc []address
	Subject     string
	Body        string
	InReplyTo   string
	References  []string // the References header's ids, root first, ending in InReplyTo; empty when not a reply
	Date        time.Time
	MessageID   string
}

// compose checks an input and turns it into a message from one of the connection's senders. needRcpt refuses a
// message without recipients (a send; a draft may have none yet).
func compose(ctx kit.Ctx, in ComposeIn, needRcpt bool, now time.Time) (outgoing, error) {
	m := outgoing{Subject: in.Subject, Body: in.Body, InReplyTo: in.InReplyTo, Date: now}
	from, err := sender(ctx, in.From)
	if err != nil {
		return outgoing{}, err
	}
	m.From = from
	seen := map[string]bool{}
	for _, l := range []struct {
		name string
		from []string
		into *[]address
	}{{"to", in.To, &m.To}, {"cc", in.Cc, &m.Cc}, {"bcc", in.Bcc, &m.Bcc}} {
		for i, s := range l.from {
			a, err := parseAddress(s)
			if err != nil {
				return outgoing{}, invalidInput("input." + l.name + "[" + strconv.Itoa(i) + "]: " + err.Error())
			}
			if seen[a.canonical()] {
				continue
			}
			seen[a.canonical()] = true
			*l.into = append(*l.into, a)
		}
	}
	if len(m.To)+len(m.Cc)+len(m.Bcc) == 0 && needRcpt {
		return outgoing{}, invalidInput("input: name at least one recipient in to, cc or bcc")
	}
	most, err := maxRecipients(ctx)
	if err != nil {
		return outgoing{}, err
	}
	if n := len(m.To) + len(m.Cc) + len(m.Bcc); n > most {
		return outgoing{}, invalidInput("input: at most " + strconv.Itoa(most) + " recipients in to, cc and bcc together (the connection's max_recipients)")
	}
	if err := checkSubject(m.Subject); err != nil {
		return outgoing{}, invalidInput("input.subject: " + err.Error())
	}
	if m.InReplyTo != "" && !validMessageID(m.InReplyTo) {
		return outgoing{}, invalidInput("input.in_reply_to: not a Message-ID like <id@host>")
	}
	if m.References, err = referenceChain(ctx, in.InReplyTo, in.References); err != nil {
		return outgoing{}, err
	}
	if !utf8.ValidString(m.Body) {
		return outgoing{}, invalidInput("input.body: not UTF-8")
	}
	longest, err := maxBodyChars(ctx)
	if err != nil {
		return outgoing{}, err
	}
	if utf8.RuneCountInString(m.Body) > longest {
		return outgoing{}, invalidInput("input.body: longer than " + strconv.Itoa(longest) + " characters (the connection's max_body_chars)")
	}
	m.MessageID = newMessageID(m.From.Addr)
	return m, nil
}

// sender picks the From address: the input's when it is one of the connection's senders, else the first sender.
func sender(ctx kit.Ctx, want string) (address, error) {
	senders := kit.MailSenders(ctx.Connection().Config)
	if len(senders) == 0 {
		return address{}, conflict("the connection has no sender address: set from, or use a login that is an address")
	}
	if want == "" {
		return address{Addr: senders[0]}, nil
	}
	a, err := parseAddress(want)
	if err != nil {
		return address{}, invalidInput("input.from: " + err.Error())
	}
	if !slices.Contains(senders, a.canonical()) {
		return address{}, invalidInput("input.from: not one of this connection's sender addresses")
	}
	return a, nil
}

// newMessageID makes a Message-ID at the sender's domain with 128 random bits.
func newMessageID(from string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	domain := from[strings.LastIndexByte(from, '@')+1:]
	return "<" + hex.EncodeToString(b[:]) + "@" + domain + ">"
}

// draftSendID is the Message-ID mail.draft.send gives the message it sends from a draft, at the sender's domain:
// derived from the draft's content tag (the checked sha256 of the input), so the sent message is a fixed function of
// the approved draft, and never the draft's own id. Two sends with the same sha256 have the same id. After a rotation
// of the workspace's MAC key a new reading of the draft gives another sha256, and a send approved with that another id. It isn't derived from the draft's bytes: a recipient holds nearly all of them, and
// whoever ran the send may have been shown fewer.
func draftSendID(tag, from string) string {
	h := sha256.New()
	h.Write([]byte("kelso mail.draft.send\x00"))
	h.Write([]byte(tag))
	return "<" + hex.EncodeToString(h.Sum(nil)[:16]) + "@" + from[strings.LastIndexByte(from, '@')+1:] + ">"
}

// recipients are the envelope recipients: every address of To, Cc and Bcc, lower case, sorted, without repeats.
func (m outgoing) recipients() []string {
	var out []string
	for _, l := range [][]address{m.To, m.Cc, m.Bcc} {
		for _, a := range l {
			out = append(out, a.canonical())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// rfc5322 renders the message with CRLF line ends and a base64 UTF-8 text/plain body. withBcc writes the Bcc field
// (a saved draft keeps it); a message to submit never has one (its Bcc recipients are in the envelope only).
func (m outgoing) rfc5322(withBcc bool) ([]byte, error) {
	head, err := m.header(withBcc)
	if err != nil {
		return nil, err
	}
	return []byte(head + "MIME-Version: 1.0\r\n" + plainPart(m.Body)), nil
}

// plainPart is a base64 UTF-8 text/plain part: its header fields, the blank line and the encoded text, each line
// ending in CRLF.
func plainPart(text string) string {
	var b strings.Builder
	b.WriteString("Content-Type: text/plain; charset=\"UTF-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	body := strings.ReplaceAll(normalizeNewlines(text), "\n", "\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	if enc != "" {
		b.WriteString(enc + "\r\n")
	}
	return b.String()
}

// header renders the message's header fields before MIME-Version, each line ending in CRLF.
func (m outgoing) header(withBcc bool) (string, error) {
	var b strings.Builder
	list := func(name string, as []address) {
		if len(as) == 0 {
			return
		}
		b.WriteString(name + ": ")
		for i, a := range as {
			if i > 0 {
				b.WriteString(",\r\n ")
			}
			b.WriteString(fold(a.String()))
		}
		b.WriteString("\r\n")
	}
	if !validAddr(m.From.Addr) || !validMessageID(m.MessageID) {
		return "", errors.New("mail: bad sender or message id")
	}
	b.WriteString("Date: " + m.Date.UTC().Format(time.RFC1123Z) + "\r\n")
	list("From", []address{m.From})
	list("To", m.To)
	list("Cc", m.Cc)
	if withBcc {
		list("Bcc", m.Bcc)
	}
	b.WriteString("Subject: " + fold(encodeText(m.Subject)) + "\r\n")
	b.WriteString("Message-ID: " + m.MessageID + "\r\n")
	if m.InReplyTo != "" {
		b.WriteString("In-Reply-To: " + m.InReplyTo + "\r\n")
	}
	if len(m.References) > 0 {
		// One id a line: an id is at most maxMessageID (900) octets, so every line stays inside RFC 5322's 998.
		b.WriteString("References: " + strings.Join(m.References, "\r\n ") + "\r\n")
	}
	return b.String(), nil
}

// referenceChain is a reply's References header (RFC 5322 3.6.4): the answered message's references, as the input
// gives them from mail.message.get, then its Message-ID (inReplyTo); each id once, in order. A reply without
// references gets inReplyTo alone; a message that is no reply gets none, and references without inReplyTo are
// refused. The ids are the caller's input: nothing of the messages they name is read (a reply reads nothing of the
// message it answers), so they reach no content the screening withholds.
func referenceChain(ctx kit.Ctx, inReplyTo string, refs []string) ([]string, error) {
	if inReplyTo == "" {
		if len(refs) > 0 {
			return nil, invalidInput("input.references: give in_reply_to too; references name the thread of the message answered")
		}
		return nil, nil
	}
	most, err := maxItems(ctx)
	if err != nil {
		return nil, err
	}
	if len(refs) > most {
		return nil, invalidInput("input.references: at most " + strconv.Itoa(most) + " ids (the connection's max_items)")
	}
	for i, id := range refs {
		if !validMessageID(id) {
			return nil, invalidInput("input.references[" + strconv.Itoa(i) + "]: not a Message-ID like <id@host>")
		}
	}
	return kit.MailReplyReferences(inReplyTo, refs), nil
}

// stripBcc removes every Bcc field (with its continuation lines) from a message's header section and leaves every
// other byte as it is. removed reports whether there was one.
func stripBcc(raw []byte) (out []byte, removed bool) {
	out, at := stripField(raw, "Bcc")
	return out, at >= 0
}

// lineLen is the length of b's first line with its line end: CRLF, LF, or a CR without LF (a message with old Mac
// line ends, which a server may store as it got it); all of b when it has none.
func lineLen(b []byte) int {
	i := bytes.IndexAny(b, "\r\n")
	switch {
	case i < 0:
		return len(b)
	case b[i] == '\r' && i+1 < len(b) && b[i+1] == '\n':
		return i + 2
	}
	return i + 1
}

// lineEnd is line's line end: "\r\n", "\n", "\r", or "" for none.
func lineEnd(line []byte) string {
	switch {
	case bytes.HasSuffix(line, []byte("\r\n")):
		return "\r\n"
	case bytes.HasSuffix(line, []byte("\n")):
		return "\n"
	case bytes.HasSuffix(line, []byte("\r")):
		return "\r"
	}
	return ""
}

// lines yields b's lines, each with its line end (lineLen).
func lines(b []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		for len(b) > 0 {
			n := lineLen(b)
			if !yield(b[:n]) {
				return
			}
			b = b[n:]
		}
	}
}

// fieldSection is a message's header section as a reader that takes every line end as one sees it (lines): through
// the first blank line, whatever line ends it has, all of it when there is none.
func fieldSection(raw []byte) []byte {
	n := 0
	for line := range lines(raw) {
		n += len(line)
		if len(line) == len(lineEnd(line)) {
			return raw[:n]
		}
	}
	return raw
}

// stripField removes every field called name (with its continuation lines) from a message's header section and
// leaves every other byte as it is. A message with bare CRs reads two ways: net/textproto and many clients end a
// line only at LF (headerBytes), others at any line end, CRLF, LF or a bare CR (fieldSection). A field either reading
// finds in its header goes: one starting any line inside fieldSection, or one starting an LF line inside
// headerBytes ("Subject: x\r\r\nBcc: …" is a blank line, then a body line, to the first reading, and a Bcc field to
// the second), with what either reads as its continuation. at is the offset in out where the first one was, -1 when
// there was none.
func stripField(raw []byte, name string) (out []byte, at int) {
	crEnd, lfEnd := len(fieldSection(raw)), len(headerBytes(raw))
	head := raw[:max(crEnd, lfEnd)]
	rest := raw[len(head):]
	out = make([]byte, 0, len(raw))
	at = -1
	skipping, skipLF := false, false // skipLF: the skipped field starts an LF line, so the rest of that line is its own
	off := 0
	// drop removes a line of the skipped field. One that a reader of LF lines takes for the middle of a line it keeps
	// (the field found after a bare CR) keeps its final LF, so that line still ends where it did.
	drop := func(line []byte, lfStart bool) {
		if !skipLF && !lfStart && line[len(line)-1] == '\n' {
			out = append(out, '\n')
		}
	}
	for line := range lines(head) {
		lfStart := off == 0 || raw[off-1] == '\n'
		inCR, inLF := off < crEnd, off < lfEnd && lfStart
		cont := len(line) > 0 && (line[0] == ' ' || line[0] == '\t')
		off += len(line)
		switch {
		case skipping && (cont || skipLF && !lfStart):
			drop(line, lfStart) // the skipped field's continuation, or the rest of its LF line
			continue
		case !inCR && !inLF:
			skipping = false
			out = append(out, line...) // body to both readings
			continue
		case cont:
			out = append(out, line...)
			continue
		}
		field, _, ok := bytes.Cut(line, []byte(":"))
		skipping = ok && strings.EqualFold(strings.TrimSpace(string(field)), name)
		skipLF = skipping && lfStart && inLF
		if skipping {
			if at < 0 {
				at = len(out)
			}
			drop(line, lfStart)
			continue
		}
		out = append(out, line...)
	}
	return append(out, rest...), at
}

// withMessageID gives a message the Message-ID id: its Message-ID fields are replaced by one field with id, where
// the first was (or at the end of the header section when it had none), with the header's own line end. Every other
// byte stays as it is.
func withMessageID(raw []byte, id string) []byte {
	out, at := stripField(raw, "Message-ID")
	eol := lineEnd(raw[:lineLen(raw)])
	if eol == "" {
		eol = "\r\n"
	}
	if at < 0 {
		// The blank line that ends the header section, whatever its line end: the field goes before it.
		head := fieldSection(out)
		at = len(head)
		var last []byte
		for line := range lines(head) {
			last = line
		}
		if len(last) > 0 && len(last) == len(lineEnd(last)) {
			at -= len(last)
		}
	}
	field := []byte("Message-ID: " + id + eol)
	if at > 0 && lineEnd(out[:at]) == "" {
		// A header section that ends without a line end (a message of header fields only): the field starts a line.
		field = append([]byte(eol), field...)
	}
	return append(append(append(make([]byte, 0, len(out)+len(field)), out[:at]...), field...), out[at:]...)
}

// draftRecipients reads every recipient of a message from its To, Cc and Bcc fields, strictly. ok is false when a
// field doesn't parse as a list of mail addresses: the server would still deliver to whatever it reads there.
func draftRecipients(h textproto.MIMEHeader) (recipientLists, bool) {
	var out recipientLists
	seen := map[string]bool{}
	for _, f := range []struct {
		name string
		into *[]string
	}{{"To", &out.To}, {"Cc", &out.Cc}, {"Bcc", &out.Bcc}} {
		for _, v := range h.Values(f.name) {
			if strings.TrimSpace(v) == "" {
				continue
			}
			list, err := addressParser.ParseList(v)
			if err != nil {
				return recipientLists{}, false
			}
			for _, a := range list {
				if kit.CheckMailAddress(a.Address) != nil {
					return recipientLists{}, false
				}
				c := strings.ToLower(a.Address)
				if !seen[c] {
					seen[c] = true
					*f.into = append(*f.into, c)
				}
			}
		}
	}
	return out, true
}

// recipientLists are the checked recipients of a send, per header, in canonical form.
type recipientLists struct{ To, Cc, Bcc []string }

func (r recipientLists) all() []string {
	out := append(append(append([]string{}, r.To...), r.Cc...), r.Bcc...)
	slices.Sort(out)
	return slices.Compact(out)
}

// sameRecipients reports whether two recipient lists name the same people in the same headers, order aside.
func sameRecipients(a, b recipientLists) bool {
	eq := func(x, y []string) bool {
		x, y = slices.Clone(x), slices.Clone(y)
		slices.Sort(x)
		slices.Sort(y)
		return slices.Equal(slices.Compact(x), slices.Compact(y))
	}
	return eq(a.To, b.To) && eq(a.Cc, b.Cc) && eq(a.Bcc, b.Bcc)
}
