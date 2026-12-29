package mailwire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/pkg/grant/jcs"
)

// MaxArgsBytes bounds an argument object before it is parsed: a framing limit of the tunnel, not a limit on mail.
const MaxArgsBytes = 1 << 20

// Structural bounds of a search criteria tree, so a hostile tree can't make the broker recurse without end.
const (
	MaxCriteriaDepth = 16
	MaxCriteriaNodes = 256
)

// ErrArgs is wrapped by every argument error. Errors name the field and the rule, never the value.
var ErrArgs = errors.New("mailwire: invalid arguments")

func bad(field, rule string) error { return fmt.Errorf("%w: %s %s", ErrArgs, field, rule) }

// Args is the argument object of every verb. Each verb takes some of the fields (fieldsOf); Parse refuses the others.
// Lists that are sets (UIDs, flags, recipients) must be sorted and without repeats, so one request has one spelling.
type Args struct {
	Folder      string    `json:"folder,omitempty"`      // the folder the verb opens (every verb but list and submit)
	UIDValidity uint32    `json:"uidvalidity,omitempty"` // the folder's UIDVALIDITY the UIDs belong to
	UIDs        []uint32  `json:"uids,omitempty"`        // ascending, without repeats
	Criteria    *Criteria `json:"criteria,omitempty"`    // search: absent matches every message
	Limit       uint32    `json:"limit,omitempty"`       // search: only the newest Limit UIDs; 0 means all
	SinceUID    uint32    `json:"since_uid,omitempty"`   // changes: the UIDs from SinceUID on; 0 asks for the status only
	Sections    []Section `json:"sections,omitempty"`    // fetch_text: the parts to read
	Part        string    `json:"part,omitempty"`        // fetch_part: the part's section number
	Add         []string  `json:"add,omitempty"`         // store_flags: flags to set
	Remove      []string  `json:"remove,omitempty"`      // store_flags: flags to clear
	Flags       []string  `json:"flags,omitempty"`       // append: the new message's flags
	To          string    `json:"to,omitempty"`          // move: the target folder
	From        string    `json:"from,omitempty"`        // submit: the envelope sender
	Rcpt        []string  `json:"rcpt,omitempty"`        // submit: the envelope recipients, sorted, without repeats
}

// Section is one text part fetch_text reads: its section number ("1", "1.2"; "" for the whole body of a message that
// is not multipart, as TEXT) and the most bytes to read from it (0: all of it).
type Section struct {
	Part string `json:"part"`
	Max  uint32 `json:"max,omitempty"`
}

// Criteria is one node of a search criteria tree: exactly one field is set. All, Any and Not combine nodes; every
// other field is a leaf the broker turns into an IMAP SEARCH key.
type Criteria struct {
	All      []Criteria   `json:"all,omitempty"`
	Any      []Criteria   `json:"any,omitempty"`
	Not      *Criteria    `json:"not,omitempty"`
	From     string       `json:"from,omitempty"`
	To       string       `json:"to,omitempty"`
	Cc       string       `json:"cc,omitempty"`
	Subject  string       `json:"subject,omitempty"`
	Body     string       `json:"body,omitempty"`
	Text     string       `json:"text,omitempty"`
	Header   *HeaderMatch `json:"header,omitempty"`
	Since    string       `json:"since,omitempty"`  // YYYY-MM-DD, internal date on or after
	Before   string       `json:"before,omitempty"` // YYYY-MM-DD, internal date before
	Flag     string       `json:"flag,omitempty"`   // has the flag or keyword
	NoFlag   string       `json:"no_flag,omitempty"`
	UIDFrom  uint32       `json:"uid_from,omitempty"` // UID UIDFrom:4294967295 (not UIDFrom:*, which past the largest UID matches it)
	MinSize  uint32       `json:"min_size,omitempty"` // LARGER MinSize-1
	MaxSize  uint32       `json:"max_size,omitempty"` // SMALLER MaxSize+1
	Messages []uint32     `json:"uids,omitempty"`     // one of these UIDs (ascending, without repeats)
}

// HeaderMatch is a HEADER search key: the field name and a substring of its value ("" matches any message that has
// the field).
type HeaderMatch struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Fields a verb takes, by JSON name. Required fields are checked by the verb's own rule in validate.
var fieldsOf = map[string][]string{
	VerbList:       {},
	VerbStatus:     {"folder"},
	VerbSearch:     {"folder", "criteria", "limit"},
	VerbFetchMeta:  {"folder", "uidvalidity", "uids"},
	VerbFetchText:  {"folder", "uidvalidity", "uids", "sections"},
	VerbFetchRaw:   {"folder", "uidvalidity", "uids"},
	VerbFetchPart:  {"folder", "uidvalidity", "uids", "part"},
	VerbChanges:    {"folder", "uidvalidity", "since_uid"},
	VerbStoreFlags: {"folder", "uidvalidity", "uids", "add", "remove"},
	VerbMove:       {"folder", "uidvalidity", "uids", "to"},
	VerbAppend:     {"folder", "flags"},
	VerbExpunge:    {"folder", "uidvalidity", "uids"},
	VerbSubmit:     {"from", "rcpt"},
	VerbHeld:       {"folder", "uidvalidity", "uids", "limit"},
	VerbRelease:    {"folder", "uidvalidity", "uids"},
	VerbDrop:       {"folder", "uidvalidity", "uids"},
}

// Encode returns the argument object of a verb as compact JSON, after validating it. The gateway sends these bytes;
// the request hash covers their JCS form.
func Encode(verb string, a Args) ([]byte, error) {
	if err := Validate(verb, a); err != nil {
		return nil, err
	}
	b, err := json.Marshal(a)
	if err != nil {
		return nil, bad("arguments", "don't encode")
	}
	return b, nil
}

// Parse decodes and validates the argument object of a verb as the broker received it. The object must be the
// canonical spelling of what it decodes to: no unknown, misspelled or differently cased member, no member the verb
// doesn't take, and set lists in order, so the bytes the grant hashed have one meaning.
func Parse(verb string, raw []byte) (Args, error) {
	if !Known(verb) {
		return Args{}, bad("verb", "is unknown")
	}
	if len(raw) > MaxArgsBytes {
		return Args{}, bad("arguments", "are too large")
	}
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return Args{}, bad("arguments", "are not canonical JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var a Args
	if err := dec.Decode(&a); err != nil || dec.More() {
		return Args{}, bad("arguments", "don't decode")
	}
	again, err := json.Marshal(a)
	if err != nil {
		return Args{}, bad("arguments", "don't encode")
	}
	if c2, err := jcs.Canonicalize(again); err != nil || !bytes.Equal(c2, canon) {
		return Args{}, bad("arguments", "are not in their canonical spelling")
	}
	if err := Validate(verb, a); err != nil {
		return Args{}, err
	}
	return a, nil
}

// present returns the JSON names of the fields a sets.
func present(a Args) []string {
	var out []string
	add := func(set bool, name string) {
		if set {
			out = append(out, name)
		}
	}
	add(a.Folder != "", "folder")
	add(a.UIDValidity != 0, "uidvalidity")
	add(len(a.UIDs) > 0, "uids")
	add(a.Criteria != nil, "criteria")
	add(a.Limit != 0, "limit")
	add(a.SinceUID != 0, "since_uid")
	add(len(a.Sections) > 0, "sections")
	add(a.Part != "", "part")
	add(len(a.Add) > 0, "add")
	add(len(a.Remove) > 0, "remove")
	add(len(a.Flags) > 0, "flags")
	add(a.To != "", "to")
	add(a.From != "", "from")
	add(len(a.Rcpt) > 0, "rcpt")
	return out
}

// Validate checks the arguments of a verb: only the fields the verb takes, the required ones present, every value
// of its shape.
func Validate(verb string, a Args) error {
	allowed, ok := fieldsOf[verb]
	if !ok {
		return bad("verb", "is unknown")
	}
	for _, f := range present(a) {
		if !slices.Contains(allowed, f) {
			return bad(f, "is not an argument of "+verb)
		}
	}
	if slices.Contains(allowed, "folder") {
		if err := CheckFolder(a.Folder); err != nil {
			return err
		}
	}
	// intake.held lists without uids, or reads one message with them.
	needUIDs := slices.Contains(allowed, "uids") && (verb != VerbHeld || len(a.UIDs) > 0 || a.UIDValidity != 0)
	if needUIDs {
		if a.UIDValidity == 0 {
			return bad("uidvalidity", "is required")
		}
		if err := checkUIDs("uids", a.UIDs); err != nil {
			return err
		}
	}
	switch verb {
	case VerbSearch:
		if a.Criteria != nil {
			n := 0
			if err := checkCriteria(*a.Criteria, 1, &n); err != nil {
				return err
			}
		}
	case VerbFetchText:
		if len(a.UIDs) != 1 {
			return bad("uids", "must name one message")
		}
		if len(a.Sections) == 0 {
			return bad("sections", "is required")
		}
		for i, s := range a.Sections {
			if s.Part != "" {
				if err := CheckPart(s.Part); err != nil {
					return err
				}
			}
			if slices.ContainsFunc(a.Sections[:i], func(p Section) bool { return p.Part == s.Part }) {
				return bad("sections", "repeats a part")
			}
		}
	case VerbHeld:
		if len(a.UIDs) > 1 {
			return bad("uids", "must name one message or none")
		}
		if len(a.UIDs) == 1 && a.Limit != 0 {
			return bad("limit", "is for the list, not one message")
		}
	case VerbFetchRaw:
		if len(a.UIDs) != 1 {
			return bad("uids", "must name one message")
		}
	case VerbFetchPart:
		if len(a.UIDs) != 1 {
			return bad("uids", "must name one message")
		}
		if err := CheckPart(a.Part); err != nil {
			return err
		}
	case VerbStoreFlags:
		if len(a.Add) == 0 && len(a.Remove) == 0 {
			return bad("add", "or remove is required")
		}
		if err := checkFlags("add", a.Add); err != nil {
			return err
		}
		if slices.Contains(a.Add, `\Draft`) {
			// \Draft marks what a non-destructive expunge may remove (a draft update or send), so only imap.append
			// sets it.
			return bad("add", "may not set \\Draft")
		}
		if err := checkFlags("remove", a.Remove); err != nil {
			return err
		}
		for _, f := range a.Add {
			if slices.ContainsFunc(a.Remove, func(r string) bool { return strings.EqualFold(r, f) }) {
				return bad("add", "and remove name the same flag")
			}
		}
	case VerbMove:
		if err := CheckFolder(a.To); err != nil {
			return bad("to", "is not a folder name")
		}
		if SameFolder(a.To, a.Folder) {
			return bad("to", "is the source folder")
		}
	case VerbAppend:
		if err := checkFlags("flags", a.Flags); err != nil {
			return err
		}
	case VerbSubmit:
		if err := CheckAddress(a.From); err != nil {
			return bad("from", "is not an address")
		}
		if len(a.Rcpt) == 0 {
			return bad("rcpt", "is required")
		}
		for i, r := range a.Rcpt {
			if err := CheckAddress(r); err != nil {
				return bad("rcpt", "holds a value that is not an address")
			}
			if i > 0 && a.Rcpt[i-1] >= r {
				return bad("rcpt", "must be sorted without repeats")
			}
		}
	}
	return nil
}

// CheckFolder checks a folder name: valid UTF-8, 1 to 1024 bytes, no control character and no LIST wildcard (* %).
// The broker sends it as a quoted string or a literal, in modified UTF-7 where the server needs it; it never becomes
// command text.
func CheckFolder(name string) error {
	if name == "" || len(name) > 1024 || !utf8.ValidString(name) {
		return bad("folder", "is not a folder name")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '*' || r == '%' || (r >= 0x80 && r < 0xa0) {
			return bad("folder", "is not a folder name")
		}
	}
	return nil
}

// SameFolder reports whether a and b name the same folder: INBOX in any case is one folder (RFC 9051 5.1).
func SameFolder(a, b string) bool {
	if strings.EqualFold(a, "INBOX") && strings.EqualFold(b, "INBOX") {
		return true
	}
	return a == b
}

var partRE = regexp.MustCompile(`^[1-9][0-9]{0,4}(\.[1-9][0-9]{0,4}){0,31}$`)

// CheckPart checks a section number of a body part: "1", "2.1.3".
func CheckPart(p string) error {
	if !partRE.MatchString(p) {
		return bad("part", "is not a section number")
	}
	return nil
}

func checkUIDs(field string, uids []uint32) error {
	if len(uids) == 0 {
		return bad(field, "is required")
	}
	for i, u := range uids {
		if u == 0 || (i > 0 && uids[i-1] >= u) {
			return bad(field, "must be ascending UIDs without repeats")
		}
	}
	return nil
}

// System flags a verb may name, in their canonical spelling. \Recent can't be stored (RFC 3501 2.3.2), and \Deleted
// is set only by imap.expunge, which removes exactly the UIDs it names: a \Deleted flag set by imap.store_flags or
// imap.append would let any client's plain EXPUNGE remove the message later.
var systemFlags = []string{`\Answered`, `\Draft`, `\Flagged`, `\Seen`}

var keywordRE = regexp.MustCompile(`^[A-Za-z0-9$_.\-]{1,128}$`)

// CheckFlag checks one flag: a system flag a verb may set (canonical spelling) or a keyword.
func CheckFlag(f string) error {
	if strings.HasPrefix(f, `\`) {
		if !slices.Contains(systemFlags, f) {
			return bad("flag", "is not a system flag a verb may set")
		}
		return nil
	}
	if !keywordRE.MatchString(f) {
		return bad("flag", "is not a keyword")
	}
	return nil
}

func checkFlags(field string, flags []string) error {
	for i, f := range flags {
		if err := CheckFlag(f); err != nil {
			return bad(field, "holds a value that is not a flag")
		}
		if i > 0 && flags[i-1] >= f {
			return bad(field, "must be sorted without repeats")
		}
	}
	return nil
}

// checkText checks a search string: valid UTF-8, 1 to 1024 bytes, no line break and no NUL.
func checkText(field, s string) error {
	if s == "" || len(s) > 1024 || !utf8.ValidString(s) || strings.ContainsAny(s, "\r\n\x00") {
		return bad(field, "is not a search text")
	}
	return nil
}

var headerNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

func checkDate(field, s string) error {
	if t, err := time.Parse(time.DateOnly, s); err != nil || t.Format(time.DateOnly) != s {
		return bad(field, "is not a date (YYYY-MM-DD)")
	}
	return nil
}

func checkCriteria(c Criteria, depth int, n *int) error {
	*n++
	if depth > MaxCriteriaDepth || *n > MaxCriteriaNodes {
		return bad("criteria", "is too deep or too large")
	}
	set := 0
	count := func(b bool) {
		if b {
			set++
		}
	}
	count(c.All != nil)
	count(c.Any != nil)
	count(c.Not != nil)
	count(c.From != "")
	count(c.To != "")
	count(c.Cc != "")
	count(c.Subject != "")
	count(c.Body != "")
	count(c.Text != "")
	count(c.Header != nil)
	count(c.Since != "")
	count(c.Before != "")
	count(c.Flag != "")
	count(c.NoFlag != "")
	count(c.UIDFrom != 0)
	count(c.MinSize != 0)
	count(c.MaxSize != 0)
	count(c.Messages != nil)
	if set != 1 {
		return bad("criteria", "node must have exactly one key")
	}
	switch {
	case c.All != nil, c.Any != nil:
		kids := c.All
		if c.Any != nil {
			kids = c.Any
			if len(kids) < 2 {
				return bad("criteria", "any needs two or more nodes")
			}
		}
		if len(kids) == 0 {
			return bad("criteria", "all needs one or more nodes")
		}
		for _, k := range kids {
			if err := checkCriteria(k, depth+1, n); err != nil {
				return err
			}
		}
	case c.Not != nil:
		return checkCriteria(*c.Not, depth+1, n)
	case c.From != "":
		return checkText("criteria.from", c.From)
	case c.To != "":
		return checkText("criteria.to", c.To)
	case c.Cc != "":
		return checkText("criteria.cc", c.Cc)
	case c.Subject != "":
		return checkText("criteria.subject", c.Subject)
	case c.Body != "":
		return checkText("criteria.body", c.Body)
	case c.Text != "":
		return checkText("criteria.text", c.Text)
	case c.Header != nil:
		if !headerNameRE.MatchString(c.Header.Name) {
			return bad("criteria.header", "name is not a header field name")
		}
		if c.Header.Value != "" {
			return checkText("criteria.header", c.Header.Value)
		}
	case c.Since != "":
		return checkDate("criteria.since", c.Since)
	case c.Before != "":
		return checkDate("criteria.before", c.Before)
	case c.Flag != "":
		if CheckFlag(c.Flag) != nil && !slices.Contains([]string{`\Deleted`, `\Recent`}, c.Flag) {
			return bad("criteria.flag", "is not a flag")
		}
	case c.NoFlag != "":
		if CheckFlag(c.NoFlag) != nil && !slices.Contains([]string{`\Deleted`, `\Recent`}, c.NoFlag) {
			return bad("criteria.no_flag", "is not a flag")
		}
	case c.Messages != nil:
		return checkUIDs("criteria.uids", c.Messages)
	}
	return nil
}

var domainRE = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// CheckAddress checks a bare address (addr-spec): printable ASCII, at most 254 bytes, a local part net/mail accepts
// and a DNS domain. No display name, no angle brackets, no route, no IP literal: it goes into MAIL FROM and RCPT TO.
func CheckAddress(s string) error {
	if s == "" || len(s) > 254 {
		return bad("address", "is not an address")
	}
	for i := range len(s) {
		if c := s[i]; c <= ' ' || c >= 0x7f || c == '<' || c == '>' {
			return bad("address", "is not an address")
		}
	}
	at := strings.LastIndexByte(s, '@')
	if at <= 0 || !domainRE.MatchString(s[at+1:]) || len(s[:at]) > 64 {
		return bad("address", "is not an address")
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return bad("address", "is not an address")
	}
	return nil
}
