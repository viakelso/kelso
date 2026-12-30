package mail_test

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
)

func TestWatch(t *testing.T) {
	e := newEnv(t)
	w := mailc.Watches()[0]
	if s := w.Spec(); s.Kind != "mail.message.received" || s.Op != "mail.changes.list@1" || s.Item != "mail.message" {
		t.Errorf("spec %+v", s)
	}
	args, err := w.Canonicalize(nil, map[string]any{"folder": "inbox"})
	if err != nil || args["folder"] != "INBOX" {
		t.Errorf("canonical %v %v", args, err)
	}
	for _, bad := range []map[string]any{{}, {"folder": "a*"}, {"folder": "INBOX", "x": 1}, {"folder": 3}} {
		if _, err := w.Canonicalize(nil, bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	page := kit.MailPollPage{Token: "7.12", Items: []kit.MailPollItem{
		{ID: "INBOX/7/10", Folder: "INBOX", UIDValidity: 7, UID: 10},
		{ID: "INBOX/7/99", Folder: "INBOX", UIDValidity: 7, UID: 11}, // the ref doesn't match its parts
		{ID: "Other/7/11", Folder: "Other", UIDValidity: 7, UID: 11}, // another folder than the source's
		{ID: "INBOX/7/11", Folder: "INBOX", UIDValidity: 7, UID: 11},
	}}
	body, _ := json.Marshal(page)
	evs, err := w.Normalize(e.ctx("mail.changes.list"), kit.RawPage{Status: 200, Body: body, Args: map[string]any{"folder": "INBOX"}})
	evs, lost := conformance.Usable(t, evs)
	if err != nil || lost != 1 || len(evs) != 2 || evs[0].Type != "mail.received" || evs[0].Subject.ID != "INBOX/7/10" || evs[0].Version != "INBOX/7/10" ||
		evs[1].Subject.Type != "mail.message" {
		t.Fatalf("events %+v %v", evs, err)
	}
	// The folder the sent_folder setting names reports mail.sent.
	e.conn.Config["sent_folder"] = "Other"
	evs, _ = w.Normalize(e.ctx("mail.changes.list"), kit.RawPage{Status: 200, Body: body, Args: map[string]any{"folder": "Other"}})
	if len(evs) != 1 || evs[0].Type != "mail.sent" {
		t.Errorf("sent %+v", evs)
	}
	for _, p := range []kit.RawPage{{Status: 410, Body: body, Args: map[string]any{"folder": "INBOX"}}, {Status: 200, Body: []byte("{}"), Args: map[string]any{"folder": "INBOX"}},
		{Status: 200, Body: body}} {
		if _, err := w.Normalize(nil, p); err == nil {
			t.Errorf("page %+v accepted", p)
		}
	}
}

const intakeHeader = "Authentication-Results: mx.intake.example; arc=pass\n" +
	"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=google.com; s=arc; b=x\n" +
	"ARC-Authentication-Results: i=1; mx.google.com; dkim=pass header.d=shop.example; spf=pass smtp.mailfrom=b@shop.example; dmarc=fail header.from=shop.example\n"

// TestIntakeMark: on an intake connection with unverified mark (the broker withholds nothing), outputs say which
// messages came through a forwarder and how the forwarder saw the original sender.
func TestIntakeMark(t *testing.T) {
	e := newEnv(t)
	e.conn.Config["trusted_authserv_id"] = "mx.intake.example"
	e.conn.Config["forwarders"] = "google.com"
	e.conn.Config["unverified"] = "mark"
	e.box.deliver("INBOX", intakeHeader+plainMsg)
	e.box.deliver("INBOX", plainMsg)
	var p kit.Page[mailc.MessageSummary]
	e.must("mail.message.list", map[string]any{}, &p)
	if len(p.Items) != 2 {
		t.Fatalf("items %+v", p.Items)
	}
	direct, fwd := p.Items[0], p.Items[1]
	if direct.Forwarded != "unverified" || direct.SenderAuth == nil || direct.SenderAuth.Source != "unknown" {
		t.Errorf("direct %+v", direct)
	}
	if fwd.Forwarded != "verified" || fwd.SenderAuth.Source != "arc" || fwd.SenderAuth.DMARC.Result != "fail" || fwd.SenderAuth.DKIM.Domain != "shop.example" {
		t.Errorf("forwarded %+v %+v", fwd, fwd.SenderAuth)
	}
}

// FuzzProjection: the projection of any message the server could return never panics and keeps its invariants.
func FuzzProjection(f *testing.F) {
	f.Add([]byte(plainMsg))
	f.Add([]byte(htmlQPMsg))
	f.Add([]byte("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/html; charset=utf-16\r\nContent-Transfer-Encoding: base64\r\n\r\n//48AHAAPgA=\r\n--x--"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		e := newEnv(t)
		e.conn.Config["trusted_authserv_id"] = "mx"
		e.conn.Config["unverified"] = "mark"
		f := e.box.folders["INBOX"]
		f.msgs = append(f.msgs, &fakeMsg{uid: 1, raw: raw, flags: []string{`\Seen`}})
		f.next = 2
		var m mailc.Message
		if err := e.run("mail.message.get", map[string]any{"id": "INBOX/1000/1", "max_body_chars": 50}, &m); err != nil {
			return
		}
		if m.ID != "INBOX/1000/1" || len([]rune(m.Body)) > 50 || m.Labels[0] != "INBOX" || m.Forwarded == "" {
			t.Fatalf("message %+v", m)
		}
	})
}

// FuzzStripBcc: a draft send or a forward removes every Bcc field and nothing else, whatever the line ends.
func FuzzStripBcc(f *testing.F) {
	f.Add("From: me@example.com\r\nBcc: a@example.org,\r\n b@example.org\r\nTo: c@example.org\r\n\r\nbody")
	f.Add("bcc:x@example.org\nTo: c@example.org\n\nBcc: stays")
	f.Add("From: me@example.com\rBcc: a@example.org\rTo: c@example.org\r\rBcc: stays")
	f.Add("From: me@example.com\r\nSubject: s\rBcc: a@example.org\nTo: c@example.org\r\n\r\nbody")
	f.Add("Subject: x\r\r\nBcc: s@example.org\r\n\r\nbody")
	f.Add("0\rBCC:\n\n0")
	f.Fuzz(func(t *testing.T, raw string) {
		out, removed := mailc.StripBcc([]byte(raw))
		h := mailc.HeaderOf(out)
		if len(h.Values("Bcc")) > 0 {
			t.Fatalf("a Bcc field survived: %q", out)
		}
		// Read with every line end (CRLF, LF, CR) as one, the header has no Bcc field either.
		head := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(mailc.FieldSection(out)))
		for line := range strings.SplitSeq(head, "\n") {
			if name, _, ok := strings.Cut(line, ":"); ok && line != "" && line[0] != ' ' && line[0] != '\t' &&
				strings.EqualFold(strings.TrimSpace(name), "Bcc") {
				t.Fatalf("a Bcc field survived (any line end): %q", out)
			}
		}
		if !removed && string(out) != raw {
			t.Fatalf("changed without a Bcc field: %q", out)
		}
		if len(out) > len(raw) {
			t.Fatal("grew")
		}
		in := []byte(raw)
		if string(out[len(mailc.HeaderBytes(out)):]) != string(in[len(mailc.HeaderBytes(in)):]) {
			t.Fatalf("the body changed: %q", out)
		}
	})
}
