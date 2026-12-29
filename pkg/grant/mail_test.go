package grant

import (
	"bytes"
	"testing"
)

func TestMailAction(t *testing.T) {
	rh, err := MailRequestHash("imap.fetch_meta", []byte(`{"folder":"INBOX"}`), nil)
	if err != nil || len(rh) != 32 {
		t.Fatal(err)
	}
	ok := Action{K: ActionMail, Op: "mail.message.get@1", Slot: "default", Verb: "imap.fetch_meta", RH: rh}
	g := sampleGrant()
	g.Act = ok
	if err := Validate(g); err != nil {
		t.Fatalf("valid mail action refused: %v", err)
	}
	for name, mod := range map[string]func(*Action){
		"no verb":  func(a *Action) { a.Verb = "" },
		"no slot":  func(a *Action) { a.Slot = "" },
		"short rh": func(a *Action) { a.RH = rh[:16] },
		"mcp tool": func(a *Action) { a.Tool = "x" },
		"xfer":     func(a *Action) { a.Xfer = XferBody },
		"kind":     func(a *Action) { a.Kind = "x" },
	} {
		a := ok
		mod(&a)
		g.Act = a
		if Validate(g) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A verb on any other action kind is refused.
	g.Act = Action{K: ActionHTTP, Op: "x@1", Slot: "default", RH: rh, Verb: "imap.list"}
	if Validate(g) == nil {
		t.Error("verb on an http action accepted")
	}
	h2, _ := MailRequestHash("imap.fetch_meta", []byte(`{ "folder" : "INBOX" }`), nil)
	if !bytes.Equal(rh, h2) {
		t.Error("hash is not over the canonical arguments")
	}
	if _, err := MailRequestHash("imap.list", []byte(`{"a":1,"a":2}`), nil); err == nil {
		t.Error("ambiguous JSON hashed")
	}
}
