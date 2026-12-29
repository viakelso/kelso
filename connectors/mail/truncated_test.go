package mail_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
)

// total is a truncated count, -1 when the field isn't named and -2 when it is named without a count.
func total(t kit.Truncated, field string) int {
	n, ok := t[field]
	switch {
	case !ok:
		return -1
	case n == nil:
		return -2
	}
	return *n
}

// A conversation longer than a page shows its newest messages first, oldest first within the page, and the cursor
// reads back to the older ones until it is whole.
func TestThreadPagesFromTheNewest(t *testing.T) {
	e := newEnv(t)
	e.box.deliver("INBOX", "From: x@example.org\nSubject: root\nMessage-ID: <root@example.org>\n\nroot\n")
	for i := range 10 {
		e.box.deliver("INBOX", filler(i))
	}
	e.conn.Config["max_items"] = "4"
	uids := func(th mailc.Thread) []int {
		var out []int
		for _, m := range th.Items {
			out = append(out, int(uidOf(m.ID)))
		}
		return out
	}
	var first mailc.Thread
	e.must("mail.thread.get", map[string]any{"id": "INBOX/1000/1"}, &first)
	if got := uids(first); !slices.Equal(got, []int{8, 9, 10, 11}) || first.Complete || first.Next == "" {
		t.Fatalf("first page %v complete %v next %q: want the newest four, oldest first", got, first.Complete, first.Next)
	}
	var all []int
	in := map[string]any{"id": "INBOX/1000/1"}
	for range 11 {
		var th mailc.Thread
		e.must("mail.thread.get", in, &th)
		all = append(uids(th), all...)
		if th.Next == "" {
			if !th.Complete {
				t.Error("last page not complete")
			}
			break
		}
		in = map[string]any{"id": "INBOX/1000/1", "cursor": th.Next}
	}
	if want := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}; !slices.Equal(all, want) {
		t.Errorf("pages %v, want %v", all, want)
	}
	// Read from a newer message, the conversation pages the same; a limit below max_items pages by it.
	var th mailc.Thread
	e.must("mail.thread.get", map[string]any{"id": "INBOX/1000/11", "limit": 2}, &th)
	if got := uids(th); !slices.Equal(got, []int{10, 11}) || th.Next == "" {
		t.Errorf("limit 2: %v", got)
	}
	// A cursor of another UIDVALIDITY is refused.
	if err := e.run("mail.thread.get", map[string]any{"id": "INBOX/1000/1", "cursor": kit.MailToken(999, 5)}, nil); err == nil {
		t.Error("a cursor of another folder generation accepted")
	}
}

// A summary names what a bound cut, with the count: addresses past max_recipients, references past max_items,
// attachments past 100. mail.message.get adds links past 100 and a body cut at max_body_chars, with its length; a
// body with more text parts than are read is named without one (null).
func TestMessageTruncated(t *testing.T) {
	e := newEnv(t)
	var refs []string
	for i := range 6 {
		refs = append(refs, "<r"+strconv.Itoa(i)+"@example.org>")
	}
	var b strings.Builder
	b.WriteString("From: x@example.org\nTo: a@example.org, b@example.org, c@example.org\nSubject: many\n" +
		"Message-ID: <m@example.org>\nReferences: " + strings.Join(refs, " ") + "\n" +
		"Content-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/html\n\n")
	for i := range 120 {
		b.WriteString(`<a href="https://example.org/` + strconv.Itoa(i) + `">x</a> `)
	}
	b.WriteString(strings.Repeat("y", 3000) + "\n")
	for i := range 103 {
		b.WriteString("--B\nContent-Type: application/pdf\nContent-Disposition: attachment; filename=f" + strconv.Itoa(i) + ".pdf\n\nx\n")
	}
	b.WriteString("--B--\n")
	e.box.deliver("INBOX", b.String())
	e.conn.Config["max_recipients"] = "2"
	e.conn.Config["max_items"] = "3"
	var m mailc.Message
	e.must("mail.message.get", map[string]any{"id": "INBOX/1000/1", "max_body_chars": 20}, &m)
	if len(m.To) != 2 || total(m.Truncated, "to") != 3 || len(m.References) != 3 || total(m.Truncated, "references") != 6 ||
		len(m.Attachments) != 100 || total(m.Truncated, "attachments") != 103 || len(m.Links) != 100 ||
		total(m.Truncated, "links") != 120 || total(m.Truncated, "body") <= 20 || len([]rune(m.Body)) != 20 {
		t.Errorf("to %d, references %d, attachments %d, links %d, body %d: truncated %v",
			len(m.To), len(m.References), len(m.Attachments), len(m.Links), len([]rune(m.Body)), m.Truncated)
	}
	var p kit.Page[mailc.MessageSummary]
	e.must("mail.message.list", map[string]any{}, &p)
	if s := p.Items[0]; total(s.Truncated, "to") != 3 || total(s.Truncated, "attachments") != 103 || total(s.Truncated, "links") != -1 {
		t.Errorf("summary truncated %v", s.Truncated)
	}
	// Nothing cut, no truncated.
	e.box.deliver("INBOX", "From: x@example.org\nTo: a@example.org\nSubject: short\n\nshort\n")
	var whole mailc.Message
	e.must("mail.message.get", map[string]any{"id": "INBOX/1000/2"}, &whole)
	if whole.Truncated != nil {
		t.Errorf("whole message truncated %v", whole.Truncated)
	}
	// Nine text parts: eight are read, and how long the whole text is isn't known.
	b.Reset()
	b.WriteString("From: x@example.org\nTo: a@example.org\nSubject: parts\nContent-Type: multipart/mixed; boundary=B\n\n")
	for i := range 9 {
		b.WriteString("--B\nContent-Type: text/plain\n\npart " + strconv.Itoa(i) + "\n")
	}
	b.WriteString("--B--\n")
	e.box.deliver("INBOX", b.String())
	var parts mailc.Message
	e.must("mail.message.get", map[string]any{"id": "INBOX/1000/3"}, &parts)
	if total(parts.Truncated, "body") != -2 || !strings.Contains(parts.Body, "part 7") || strings.Contains(parts.Body, "part 8") {
		t.Errorf("nine parts: body %q, truncated %v", parts.Body, parts.Truncated)
	}
}

// A subject, a display name and a signal header's value are cut at the connection's max_body_chars (the longest text
// a read returns), each cut named with the text's length on the object that holds it; within it they are whole.
func TestMessageTextsFollowMaxBodyChars(t *testing.T) {
	e := newEnv(t)
	name, subject, list := strings.Repeat("n", 40), strings.Repeat("s", 50), strings.Repeat("l", 60)
	e.box.deliver("INBOX", "From: \""+name+"\" <x@example.org>\nTo: \""+name+"\" <a@example.org>\nSubject: "+subject+
		"\nList-Id: "+list+"\n\nbody\n")
	var whole kit.Page[mailc.MessageSummary]
	e.must("mail.message.list", map[string]any{}, &whole)
	if s := whole.Items[0]; s.Subject != subject || s.From.Name != name || s.Headers[0].Value != list || s.Truncated != nil ||
		s.From.Truncated != nil || s.Headers[0].Truncated != nil {
		t.Fatalf("whole: %+v", s)
	}
	e.conn.Config["max_body_chars"] = "30"
	var p kit.Page[mailc.MessageSummary]
	e.must("mail.message.list", map[string]any{}, &p)
	s := p.Items[0]
	if len(s.Subject) != 30 || total(s.Truncated, "subject") != 50 || len(s.From.Name) != 30 || total(s.From.Truncated, "name") != 40 ||
		total(s.To[0].Truncated, "name") != 40 || len(s.Headers[0].Value) != 30 || total(s.Headers[0].Truncated, "value") != 60 {
		t.Errorf("cut: %+v", s)
	}
}
