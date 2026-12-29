package grant

import (
	"bytes"
	"testing"
)

func mailGrant(verb string) Grant {
	g := sampleGrant()
	rh, _ := MailRequestHash(verb, []byte(`{"folder":"INBOX"}`), nil)
	g.Act = Action{K: ActionMail, Op: "mail.x@1", Slot: "default", Verb: verb, RH: rh}
	return g
}

func TestMailFileMarkers(t *testing.T) {
	maxb := uint64(1 << 20)
	part := mailGrant("imap.fetch_part")
	part.Act.Xfer, part.Cls.Kind, part.Lim = XferMimePart, "read", &Limits{MaxB: &maxb}
	if err := Validate(part); err != nil {
		t.Fatalf("valid part download: %v", err)
	}
	for name, mut := range map[string]func(*Grant){
		"a write":       func(g *Grant) { g.Cls.Kind = "write" },
		"redirects":     func(g *Grant) { g.Lim = &Limits{MaxB: &maxb, Redir: u64(1)} },
		"over the cap":  func(g *Grant) { g.Lim = &Limits{MaxB: u64(MaxFileBytes + 1)} },
		"with up":       func(g *Grant) { u := sampleUpload(); g.Act.Up = &u },
		"on http":       func(g *Grant) { g.Act.K, g.Act.Verb = ActionHTTP, "" },
		"http download": func(g *Grant) { g.Act.Xfer = XferBody },
	} {
		g := part
		mut(&g)
		if Validate(g) == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	up := sampleUpload()
	send := mailGrant("smtp.submit")
	send.Act.Xfer, send.Act.Up = XferUpload, &up
	if err := Validate(send); err != nil {
		t.Fatalf("valid mail upload: %v", err)
	}
	// A mail envelope may be larger than an http upload's frame, up to MaxMailEnvelope.
	big := up
	big.PSz = MaxMailEnvelope
	send.Act.Up = &big
	if err := Validate(send); err != nil {
		t.Errorf("a mail envelope of MaxMailEnvelope: %v", err)
	}
	big.PSz = MaxMailEnvelope + 1
	if Validate(send) == nil {
		t.Error("a mail envelope over MaxMailEnvelope accepted")
	}
	if !IsMailFileStep(part) || IsMailFileStep(mailGrant("imap.list")) {
		t.Error("IsMailFileStep")
	}
}

func TestMailUploadRequestHash(t *testing.T) {
	up := sampleUpload()
	a, err := MailUploadRequestHash("smtp.submit", []byte(`{"from":"a@x","rcpt":["b@y"]}`), up)
	if err != nil || len(a) != 32 {
		t.Fatal(err)
	}
	b, _ := MailUploadRequestHash("smtp.submit", []byte(`{ "rcpt":["b@y"], "from":"a@x" }`), up)
	if !bytes.Equal(a, b) {
		t.Error("not over the canonical arguments")
	}
	other := up
	other.FSz++
	for name, h := range map[string]func() ([]byte, error){
		"another verb": func() ([]byte, error) {
			return MailUploadRequestHash("imap.append", []byte(`{"from":"a@x","rcpt":["b@y"]}`), up)
		},
		"another file": func() ([]byte, error) {
			return MailUploadRequestHash("smtp.submit", []byte(`{"from":"a@x","rcpt":["b@y"]}`), other)
		},
		"another body": func() ([]byte, error) {
			return MailRequestHash("smtp.submit", []byte(`{"from":"a@x","rcpt":["b@y"]}`), nil)
		},
	} {
		if c, _ := h(); bytes.Equal(a, c) {
			t.Errorf("%s: same hash", name)
		}
	}
	if _, err := MailUploadRequestHash("", nil, up); err == nil {
		t.Error("no verb hashed")
	}
}
