package mail_test

import (
	"fmt"
	"mime"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
)

// replyMsg is a reply as a common mailer writes it: a folded References header, an In-Reply-To with a trailing
// comment, and a display name that shows another address than the sender's.
const replyMsg = "From: \"ceo@corp.example\" <billing@lookalike.example>\n" +
	"To: Me <me@example.com>\n" +
	"Subject: Re: Q4 invoice\n" +
	"Date: Thu, 10 Dec 2026 15:31:07 +0100\n" +
	"Message-ID: <CAJ5x+Nn3qV0=Kp8wQ_7d@mail.gmail.com>\n" +
	"In-Reply-To: <20261210143012.4F2A1C0042@mx.example.org> (Ann's message of \"Thu, 10 Dec 2026\")\n" +
	"References: <0f3b2c1a-root@mail.example.org>\n" +
	" <CAH9mid1=xx@mail.gmail.com>\n" +
	"\t<20261210143012.4F2A1C0042@mx.example.org>\n" +
	"Content-Type: text/plain; charset=utf-8\n" +
	"\n" +
	"See below.\n"

// TestThreadIdentity: list, search, get and thread summaries carry message_id, in_reply_to and references, read
// from the headers as msg-ids; references are bounded by max_items (the root and the nearest kept).
func TestThreadIdentity(t *testing.T) {
	e := newEnv(t)
	e.box.deliver("INBOX", plainMsg)
	e.box.deliver("INBOX", replyMsg)

	wantRefs := []string{"<0f3b2c1a-root@mail.example.org>", "<CAH9mid1=xx@mail.gmail.com>", "<20261210143012.4F2A1C0042@mx.example.org>"}
	check := func(what string, s mailc.MessageSummary) {
		t.Helper()
		if s.MessageID != "<CAJ5x+Nn3qV0=Kp8wQ_7d@mail.gmail.com>" || s.InReplyTo != "<20261210143012.4F2A1C0042@mx.example.org>" ||
			!slices.Equal(s.References, wantRefs) {
			t.Errorf("%s: message_id %q in_reply_to %q references %q", what, s.MessageID, s.InReplyTo, s.References)
		}
		if !s.From.NameShowsOtherAddress {
			t.Errorf("%s: the spoofed display name is not flagged: %+v", what, s.From)
		}
	}
	var list kit.Page[mailc.MessageSummary]
	e.must("mail.message.list", map[string]any{}, &list)
	if len(list.Items) != 2 {
		t.Fatalf("list %+v", list.Items)
	}
	check("list", list.Items[0])
	if o := list.Items[1]; o.MessageID != "<m1@example.org>" || o.InReplyTo != "" || o.References != nil || o.From.NameShowsOtherAddress {
		t.Errorf("a first message: %+v", o)
	}
	var found kit.Page[mailc.MessageSummary]
	e.must("mail.message.search", map[string]any{"subject": "Q4"}, &found)
	if len(found.Items) != 1 {
		t.Fatalf("search %+v", found.Items)
	}
	check("search", found.Items[0])
	var m mailc.Message
	e.must("mail.message.get", map[string]any{"id": "INBOX/1000/2"}, &m)
	check("get", m.MessageSummary)
	var th mailc.Thread
	e.must("mail.thread.get", map[string]any{"id": "INBOX/1000/2"}, &th)
	if len(th.Items) != 1 {
		t.Fatalf("thread %+v", th.Items)
	}
	check("thread", th.Items[0])

	// max_items 2: the root and the nearest ancestor.
	e.conn.Config["max_items"] = "2"
	e.must("mail.message.get", map[string]any{"id": "INBOX/1000/2"}, &m)
	if !slices.Equal(m.References, []string{wantRefs[0], wantRefs[2]}) {
		t.Errorf("bounded references %q", m.References)
	}
}

// TestNameShowsOtherAddress: the mail connector flags a spoofing display name as the Google connector does: an
// "@" look-alike, an address in brackets, and an address past the display-name cut.
func TestNameShowsOtherAddress(t *testing.T) {
	cases := []struct {
		from string
		want bool
	}{
		{`"Ann" <ann@example.org>`, false},
		{`"ann@example.org" <ann@example.org>`, false},
		{mime.BEncoding.Encode("utf-8", "ceo＠corp.example") + " <x@evil.example>", true},
		{`"[ceo@corp.example]" <x@evil.example>`, true},
		{mime.BEncoding.Encode("utf-8", "ceo@corp．example") + " <x@evil.example>", true},
		{mime.BEncoding.Encode("utf-8", "\u202eelpmaxe.proc@oec") + " <x@evil.example>", true},
		{mime.QEncoding.Encode("utf-8", "Müller, Ann") + " <ann@example.org>", false},
		{`"` + strings.Repeat("a", 210) + ` ceo@corp.example" <x@evil.example>`, true},
	}
	for _, c := range cases {
		e := newEnv(t)
		e.box.deliver("INBOX", "From: "+c.from+"\nTo: me@example.com\nSubject: s\n\nx\n")
		var list kit.Page[mailc.MessageSummary]
		e.must("mail.message.list", map[string]any{}, &list)
		if len(list.Items) != 1 || list.Items[0].From.NameShowsOtherAddress != c.want {
			t.Errorf("From %s: %+v, want flag %v", c.from, list.Items, c.want)
		}
	}
}

// TestThreadJoinsNearest: a conversation read joins its own id, the root and the nearest ancestors when References
// names more than a thread search takes, and never an id inside a comment.
func TestThreadJoinsNearest(t *testing.T) {
	e := newEnv(t)
	e.box.deliver("INBOX", "From: a@example.org\nSubject: root\nMessage-ID: <root@example.org>\n\nx\n")
	e.box.deliver("INBOX", "From: b@example.org\nSubject: parent\nMessage-ID: <parent@example.org>\n\nx\n")
	e.box.deliver("INBOX", "From: c@example.org\nSubject: other\nMessage-ID: <other@example.org>\n\nx\n")
	var refs strings.Builder
	refs.WriteString("<root@example.org>")
	for i := range 80 {
		fmt.Fprintf(&refs, "\n <gone%d@example.org>", i)
	}
	refs.WriteString("\n (see <other@example.org>) <parent@example.org>")
	e.box.deliver("INBOX", "From: d@example.org\nSubject: reply\nMessage-ID: <reply@example.org>\nReferences: "+refs.String()+"\n\nx\n")
	var th mailc.Thread
	e.must("mail.thread.get", map[string]any{"id": "INBOX/1000/4"}, &th)
	var got []string
	for _, m := range th.Items {
		got = append(got, m.Subject)
	}
	if !slices.Equal(got, []string{"root", "parent", "reply"}) {
		t.Errorf("thread %q, want root, parent, reply", got)
	}
}

// TestReferencesOfLinear: a hostile References header of many ids is read in linear time by the conversation read
// as by the summaries, with ids in comments skipped.
func TestReferencesOfLinear(t *testing.T) {
	var b strings.Builder
	b.WriteString("Message-ID: <own@x.example>\r\nIn-Reply-To: <p@x.example> (<c@x.example>)\r\nReferences:")
	for i := range 200000 {
		fmt.Fprintf(&b, " <%d@x.example>", i)
	}
	b.WriteString(" <own@x.example> <p@x.example>\r\n\r\n")
	h := mailc.HeaderOf([]byte(b.String()))
	start := time.Now()
	own, refs := mailc.ReferencesOf(h)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("200000 ids took %v", d)
	}
	if own != "<own@x.example>" || len(refs) != 200001 || refs[0] != "<0@x.example>" || refs[len(refs)-1] != "<p@x.example>" {
		t.Errorf("own %q, %d refs", own, len(refs))
	}
}

// TestReplyReferences (mail 1.6.0): a reply's References header is the answered message's references, then its
// Message-ID (RFC 5322 3.6.4), each id on its own line, for a send and a draft alike; without references it is the
// Message-ID alone, and references are checked as Message-IDs, bounded by max_items and refused without in_reply_to.
func TestReplyReferences(t *testing.T) {
	e := newEnv(t)
	e.box.deliver("INBOX", replyMsg)
	var parent mailc.Message
	e.must("mail.message.get", map[string]any{"id": "INBOX/1000/1"}, &parent)
	in := map[string]any{"to": []string{"ann@example.org"}, "subject": "Re: Q4 invoice", "body": "Thanks.",
		"in_reply_to": parent.MessageID, "references": parent.References}
	const want = "In-Reply-To: <CAJ5x+Nn3qV0=Kp8wQ_7d@mail.gmail.com>\r\n" +
		"References: <0f3b2c1a-root@mail.example.org>\r\n <CAH9mid1=xx@mail.gmail.com>\r\n" +
		" <20261210143012.4F2A1C0042@mx.example.org>\r\n <CAJ5x+Nn3qV0=Kp8wQ_7d@mail.gmail.com>\r\n"
	e.must("mail.message.send", in, nil)
	if sent := string(e.box.submitted[0].data); !strings.Contains(sent, want) {
		t.Errorf("sent reply:\n%s", sent)
	}
	if pv := e.preview("mail.message.send", in); !strings.Contains(pv.Text, "References: <0f3b2c1a-root@mail.example.org> ") {
		t.Errorf("preview %q", pv.Text)
	}
	var d mailc.SavedDraft
	e.must("mail.draft.create", in, &d)
	var dr mailc.Message
	e.must("mail.draft.get", map[string]any{"id": d.ID}, &dr)
	if dr.InReplyTo != parent.MessageID || !slices.Equal(dr.References, append(slices.Clone(parent.References), parent.MessageID)) {
		t.Errorf("draft in_reply_to %q references %q", dr.InReplyTo, dr.References)
	}

	// Without references, the answered Message-ID alone; an id given twice, or the answered one among them, once.
	delete(in, "references")
	e.must("mail.message.send", in, nil)
	if sent := string(e.box.submitted[1].data); !strings.Contains(sent, "References: <CAJ5x+Nn3qV0=Kp8wQ_7d@mail.gmail.com>\r\n") {
		t.Errorf("reply without references:\n%s", sent)
	}
	in["references"] = []string{"<r@x.example>", "<r@x.example>", parent.MessageID}
	e.must("mail.message.send", in, nil)
	if sent := string(e.box.submitted[2].data); !strings.Contains(sent, "References: <r@x.example>\r\n <CAJ5x+Nn3qV0=Kp8wQ_7d@mail.gmail.com>\r\n") {
		t.Errorf("repeated ids:\n%s", sent)
	}

	e.conn.Config["max_items"] = "2"
	for name, bad := range map[string]map[string]any{
		"no in_reply_to": {"references": []string{"<r@x.example>"}},
		"not an id":      {"in_reply_to": "<a@x.example>", "references": []string{"r@x.example"}},
		"injection":      {"in_reply_to": "<a@x.example>", "references": []string{"<r@x.example>\r\nBcc: evil@example.net"}},
		"space":          {"in_reply_to": "<a@x.example>", "references": []string{"<r @x.example>"}},
		"too long":       {"in_reply_to": "<a@x.example>", "references": []string{"<" + strings.Repeat("r", 900) + "@x.example>"}},
		"over max_items": {"in_reply_to": "<a@x.example>", "references": []string{"<1@x.example>", "<2@x.example>", "<3@x.example>"}},
	} {
		bad["to"], bad["subject"], bad["body"] = []string{"ann@example.org"}, "x", "y"
		if err := e.run("mail.message.send", bad, nil); errCode(err) != problem.InvalidInput {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(e.box.submitted) != 3 {
		t.Errorf("a refused reply was sent: %d", len(e.box.submitted))
	}
}
