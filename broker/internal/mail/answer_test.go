package mail

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"

	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
)

func tooLarge(err error) bool {
	var oe *verify.OutboundError
	return errors.As(err, &oe) && oe.Code == grant.RefusalResponseTooLarge
}

// folderOf answers EXAMINE and SELECT for a folder, and every other command with rest.
func folderOf(rest func(cmd string) string) func(string) string {
	return func(cmd string) string {
		if cmd == "EXAMINE" || cmd == "SELECT" {
			return "* 3 EXISTS\r\n* OK [UIDVALIDITY 7] v\r\n* OK [UIDNEXT 9] n\r\n"
		}
		return rest(cmd)
	}
}

// TestSearchAnswerRange: a range of a few bytes that names more UIDs than the response size holds is refused before
// it is expanded; with a limit only the newest UIDs are taken, up to the largest UID there can be.
func TestSearchAnswerRange(t *testing.T) {
	c := scripted(t, folderOf(func(string) string { return "* ESEARCH (TAG \"$TAG\") UID ALL 1:4294967295\r\n" }))
	run := func(verb string, a mailwire.Args) (mailwire.Result, error) {
		a.Folder = "INBOX"
		res, _, err := runVerb(c, verb, a, nil, scriptedLimit, mailwire.Limit{}, nil, false)
		return res, err
	}
	if _, err := run(mailwire.VerbSearch, mailwire.Args{}); !tooLarge(err) {
		t.Errorf("search: %v", err)
	}
	if _, err := run(mailwire.VerbChanges, mailwire.Args{SinceUID: 2}); !tooLarge(err) {
		t.Errorf("changes: %v", err)
	}
	res, err := run(mailwire.VerbSearch, mailwire.Args{Limit: 2})
	if err != nil || !slices.Equal(res.UIDs, []uint32{4294967294, 4294967295}) {
		t.Errorf("search with a limit: %v %v", res.UIDs, err)
	}
}

// TestCopyAnswerRange: a COPYUID answer that names more messages than the verb asked about gives no pairs, and a
// search after an expunge that names every UID leaves the expunged ones as not gone.
func TestCopyAnswerRange(t *testing.T) {
	all := imap.UIDSet{{Start: 1, Stop: 4294967295}}
	if got := pairs(all, all, 2); got != nil {
		t.Errorf("%d pairs", len(got))
	}
	got := pairs(imap.UIDSet{{Start: 4, Stop: 5}}, imap.UIDSet{{Start: 8, Stop: 8}, {Start: 11, Stop: 11}}, 2)
	if !slices.Equal(got, []mailwire.UIDPair{{From: 4, To: 8}, {From: 5, To: 11}}) {
		t.Errorf("pairs: %v", got)
	}
	c := scripted(t, func(string) string { return "* ESEARCH (TAG \"$TAG\") UID ALL 1:4294967295\r\n" })
	if gone, err := stillGone(c, []uint32{4, 5}); err != nil || len(gone) != 0 {
		t.Errorf("gone: %v %v", gone, err)
	}
}

// TestAnswerLimit: what the library would keep of an answer is bounded by the response size: a long literal as a
// folder name, a flood of folders, and an envelope field.
func TestAnswerLimit(t *testing.T) {
	long := strings.Repeat("a", 2*scriptedLimit)
	for name, tc := range map[string]struct {
		verb   string
		answer string
	}{
		"folder name": {mailwire.VerbList, fmt.Sprintf("* LIST () \"/\" {%d}\r\n%s\r\n", len(long), long)},
		"folders":     {mailwire.VerbList, strings.Repeat("* LIST () \"/\" folder\r\n", 2*scriptedLimit/22)},
		"envelope": {mailwire.VerbFetchMeta, fmt.Sprintf(
			"* 1 FETCH (UID 4 ENVELOPE (NIL {%d}\r\n%s NIL NIL NIL NIL NIL NIL NIL NIL))\r\n", len(long), long)},
	} {
		c := scripted(t, folderOf(func(string) string { return tc.answer }))
		_, _, err := runVerb(c, tc.verb, mailwire.Args{Folder: "INBOX", UIDs: []uint32{4}}, nil, scriptedLimit,
			mailwire.Limit{}, nil, false)
		if err = c.answer.refusal(err, false); !tooLarge(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestAnswerLimitLeavesBodies: a body section doesn't count, as the transport reads it against its own budget or
// streams it.
func TestAnswerLimitLeavesBodies(t *testing.T) {
	body := strings.Repeat("b", 4*scriptedLimit)
	c := scripted(t, folderOf(func(string) string {
		return fmt.Sprintf("* 1 FETCH (UID 4 BODY[] {%d}\r\n%s)\r\n", len(body), body)
	}))
	res, _, err := runVerb(c, mailwire.VerbFetchRaw, mailwire.Args{Folder: "INBOX", UIDs: []uint32{4}}, nil,
		8*scriptedLimit, mailwire.Limit{}, nil, false)
	if err != nil || len(res.Raw) != len(body) {
		t.Fatalf("raw: %d bytes, %v", len(res.Raw), err)
	}
}
