package google

import (
	"encoding/json"
	"slices"
	"testing"
)

// replyMetadata is a users.messages.get answer (format=metadata) for a reply as Gmail returns it: header names as
// the sender wrote them (Message-Id), the References header unfolded by Gmail into one line, an In-Reply-To with a
// trailing comment, and a display name that shows another address than the sender's.
const replyMetadata = `{"id":"18c4d2e9f0a1b2c3","threadId":"18c4d2a7b6e5f401","labelIds":["INBOX","UNREAD"],
"snippet":"See below.","internalDate":"1765377067000","payload":{"mimeType":"text/plain","headers":[
{"name":"From","value":"\"ceo@corp.example\" <billing@lookalike.example>"},
{"name":"To","value":"Me <me@example.com>"},
{"name":"Subject","value":"Re: Q4 invoice"},
{"name":"Date","value":"Thu, 10 Dec 2026 15:31:07 +0100"},
{"name":"Message-Id","value":"<CAJ5x+Nn3qV0=Kp8wQ_7d@mail.gmail.com>"},
{"name":"In-Reply-To","value":"<20261210143012.4F2A1C0042@mx.example.org> (Ann's message of \"Thu, 10 Dec 2026\")"},
{"name":"References","value":"<0f3b2c1a-root@mail.example.org> <CAH9mid1=xx@mail.gmail.com>\t<20261210143012.4F2A1C0042@mx.example.org>"}
]}}`

// TestSummaryThreadIdentity: a summary (list, search, thread; get copies it) carries message_id, in_reply_to and
// references as msg-ids, references bounded by max_items (the root and the nearest kept), and flags the spoofing
// display name, as the mail connector's does.
func TestSummaryThreadIdentity(t *testing.T) {
	var m gmailMessage
	if err := json.Unmarshal([]byte(replyMetadata), &m); err != nil {
		t.Fatal(err)
	}
	refs := []string{"<0f3b2c1a-root@mail.example.org>", "<CAH9mid1=xx@mail.gmail.com>", "<20261210143012.4F2A1C0042@mx.example.org>"}
	s := summarize(&m, defaultSummarySizes)
	if s.MessageID != "<CAJ5x+Nn3qV0=Kp8wQ_7d@mail.gmail.com>" || s.InReplyTo != "<20261210143012.4F2A1C0042@mx.example.org>" ||
		!slices.Equal(s.References, refs) {
		t.Errorf("message_id %q in_reply_to %q references %q", s.MessageID, s.InReplyTo, s.References)
	}
	if !s.From.NameShowsOtherAddress || s.From.Address != "billing@lookalike.example" {
		t.Errorf("from %+v", s.From)
	}
	if s := summarize(&m, summarySizes{recipients: defaultMaxRecipients, refs: 2, chars: defaultMaxBodyChars}); !slices.Equal(s.References, []string{refs[0], refs[2]}) {
		t.Errorf("bounded references %q", s.References)
	}
	// A first message names no parent; a header that holds no msg-id gives none.
	m.Payload.Headers = m.Payload.Headers[:4]
	m.Payload.Headers = append(m.Payload.Headers, gmailHeader{Name: "Message-ID", Value: "not an id"})
	if s := summarize(&m, defaultSummarySizes); s.MessageID != "" || s.InReplyTo != "" || s.References != nil {
		t.Errorf("first message %+v", s)
	}
}

// TestShowsOtherAddressEncoded: the spoof flag reads the decoded name, so an encoded word hides neither a "."
// look-alike nor a bidirectional control.
func TestShowsOtherAddressEncoded(t *testing.T) {
	for _, c := range []struct {
		from string
		want bool
	}{
		{"=?utf-8?b?" + "Y2VvQGNvcnDvvI5leGFtcGxl" + "?= <x@evil.example>", true}, // ceo@corp．example
		{"=?utf-8?q?=E2=80=AEelpmaxe.proc=40oec?= <x@evil.example>", true},
		{"=?utf-8?q?M=C3=BCller=2C_Ann?= <ann@example.org>", false},
	} {
		if mb := mailboxOf(c.from, defaultMaxBodyChars); mb.NameShowsOtherAddress != c.want || mb.Address == "" {
			t.Errorf("%s: %+v, want flag %v", c.from, mb, c.want)
		}
	}
}
