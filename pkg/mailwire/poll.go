package mailwire

import (
	"strconv"
	"strings"
)

// Mail polls (ADR-0060; 32 Events: new mail). A watch kind of a mail manifest polls with a read verb
// (manifest.PollRequest.Verb) instead of an HTTP request: the broker runs imap.changes with the poll's query and
// answers with a PollPage, which the poll executor reads like any JSON page. The cursor is a token cursor whose token
// is the folder's UIDVALIDITY and the next UID to report ("uidvalidity.uid"): a poll reports the UIDs from it on, a
// new source starts from the folder's UIDNEXT (the start request, without since), and a changed UIDVALIDITY answers
// PollExpired, which restarts the source from UIDNEXT with a gap.

// Mail poll query keys.
const (
	PollFolder = "folder" // the folder watched
	PollSince  = "since"  // the token; absent or empty asks for the folder's state only (the start request)
)

// PollExpired is the status of a poll whose token names another UIDVALIDITY: the folder was rebuilt, its UIDs name
// other messages, and the source starts again (the watch spec's cursor.expired).
const PollExpired = 410

// PollArg reports whether k is a mail poll query key.
func PollArg(k string) bool { return k == PollFolder || k == PollSince }

// PollPage is a mail poll's answer: the next token and the new messages.
type PollPage struct {
	Token string     `json:"token"`
	Items []PollItem `json:"items"`
}

// PollItem is one new message of a poll.
type PollItem struct {
	ID          string `json:"id"` // the message ref (Ref)
	Folder      string `json:"folder"`
	UIDValidity uint32 `json:"uidvalidity"`
	UID         uint32 `json:"uid"`
}

// Token is a poll token: the folder's UIDVALIDITY and the next UID to report.
func Token(uidValidity, next uint32) string {
	return strconv.FormatUint(uint64(uidValidity), 10) + "." + strconv.FormatUint(uint64(next), 10)
}

// ParseToken parses a poll token.
func ParseToken(s string) (uidValidity, next uint32, ok bool) {
	a, b, found := strings.Cut(s, ".")
	if !found {
		return 0, 0, false
	}
	v, err1 := strconv.ParseUint(a, 10, 32)
	n, err2 := strconv.ParseUint(b, 10, 32)
	if err1 != nil || err2 != nil || v == 0 || n == 0 || strconv.FormatUint(v, 10) != a || strconv.FormatUint(n, 10) != b {
		return 0, 0, false
	}
	return uint32(v), uint32(n), true
}

// Ref is a message's ref, the mail connector's message id: "<folder>/<uidvalidity>/<uid>". A message never changes
// under its ref; a ref whose UIDVALIDITY no longer matches names nothing (32 Ops).
func Ref(folder string, uidValidity, uid uint32) string {
	return folder + "/" + strconv.FormatUint(uint64(uidValidity), 10) + "/" + strconv.FormatUint(uint64(uid), 10)
}

// ParseRef parses a message ref; the folder is everything before the last two segments, so it may hold "/".
func ParseRef(ref string) (folder string, uidValidity, uid uint32, ok bool) {
	i := strings.LastIndexByte(ref, '/')
	if i <= 0 {
		return "", 0, 0, false
	}
	j := strings.LastIndexByte(ref[:i], '/')
	if j <= 0 {
		return "", 0, 0, false
	}
	folder = ref[:j]
	v, n, ok := ParseToken(ref[j+1:i] + "." + ref[i+1:])
	if !ok || CheckFolder(folder) != nil {
		return "", 0, 0, false
	}
	return folder, v, n, true
}
