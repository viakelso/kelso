package mail

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"

	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
)

const forwardedMsg = "Authentication-Results: mx.intake.example; arc=pass\r\n" +
	"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=google.com; s=arc; b=x\r\n" +
	"ARC-Authentication-Results: i=1; mx.google.com; dkim=pass header.d=shop.example\r\n" +
	"From: orders@shop.example\r\nTo: intake@example.test\r\nSubject: Order\r\n\r\nYour order.\r\n"

// A message sent straight to the intake address, with a forged copy of the receiver's results below a real one
// that says it failed.
const directMsg = "Authentication-Results: mx.intake.example; arc=none; dkim=none\r\n" +
	"Authentication-Results: mx.intake.example; arc=pass\r\n" +
	"ARC-Seal: i=1; d=google.com; s=arc; b=x\r\n" +
	"From: spoof@shop.example\r\nTo: intake@example.test\r\nSubject: Pay now\r\n\r\nPay.\r\n"

// TestIntakeWithheld: on an intake connection (32 Forwarder check) the transport leaves
// unverified mail out of searches and polls and refuses a verb that names it as held (withheld_by_filter to the
// caller), so it never reaches the gateway; a UID that isn't there stays not found; with unverified mark it
// passes through.
func TestIntakeWithheld(t *testing.T) {
	cfg := map[string]string{"trusted_authserv_id": "mx.intake.example", "forwarders": "google.com", "folders": "INBOX"}
	e := newEnv(t, fakes.MailOptions{}, cfg)
	good, bad := e.deliver("INBOX", forwardedMsg), e.deliver("INBOX", directMsg)
	uv := e.uidValidity("INBOX")

	s := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX"}, nil)
	if !slices.Equal(s.UIDs, []uint32{good}) {
		t.Errorf("search: %v", s.UIDs)
	}
	c := e.ok(mailwire.VerbChanges, mailwire.Args{Folder: "INBOX", UIDValidity: uv, SinceUID: 1}, nil)
	if !slices.Equal(c.UIDs, []uint32{good}) || c.Mailbox.UIDNext <= bad {
		t.Errorf("changes: %v next %d", c.UIDs, c.Mailbox.UIDNext)
	}
	held := mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{bad}}
	flag, move := held, held
	flag.Add, move.To = []string{string(imap.FlagSeen)}, "Trash"
	for verb, a := range map[string]mailwire.Args{mailwire.VerbFetchMeta: held, mailwire.VerbFetchRaw: held,
		mailwire.VerbStoreFlags: flag, mailwire.VerbMove: move} {
		r, err := e.run(verb, a, nil)
		if err != nil || r.Result.Status != mailwire.StatusNo || r.Result.Code != mailwire.CodeHeld ||
			len(r.Result.Messages) != 0 || len(r.Result.Raw) != 0 {
			t.Errorf("%s of withheld mail: %+v %v", verb, r, err)
		}
	}
	// A batch read naming both, and a UID that isn't there, reads only the message that passes: a list skips the
	// withheld and the gone, and nothing of the withheld message leaks with the other.
	r, err := e.run(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{good, bad, bad + 9}}, nil)
	if err != nil || r.Result.Status != mailwire.StatusOK || r.Result.Code != "" || len(r.Result.Messages) != 1 ||
		r.Result.Messages[0].UID != good {
		t.Errorf("mixed fetch: %+v %v", r, err)
	}
	// Any other verb naming both is refused whole.
	r, err = e.run(mailwire.VerbStoreFlags, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{good, bad},
		Add: []string{string(imap.FlagFlagged)}}, nil)
	if err != nil || r.Result.Code != mailwire.CodeHeld {
		t.Errorf("mixed flags: %+v %v", r, err)
	}
	// A batch read naming only withheld or gone messages is refused held, as one naming the withheld alone.
	r, err = e.run(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{bad, bad + 9}}, nil)
	if err != nil || r.Result.Code != mailwire.CodeHeld || len(r.Result.Messages) != 0 {
		t.Errorf("withheld and gone: %+v %v", r, err)
	}
	// A UID that isn't there is not found, not held.
	r, err = e.run(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{bad + 9}}, nil)
	if err != nil || r.Result.Code != mailwire.CodeNotFound {
		t.Errorf("missing uid: %+v %v", r, err)
	}
	m := e.ok(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{good}}, nil)
	if len(m.Messages) != 1 {
		t.Errorf("verified mail: %+v", m)
	}

	e.rec.Config["unverified"] = "mark"
	s = e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX"}, nil)
	if !slices.Equal(s.UIDs, []uint32{good, bad}) {
		t.Errorf("mark: %v", s.UIDs)
	}
	// The refused flags update and move changed nothing.
	m = e.ok(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{bad}}, nil)
	if len(m.Messages) != 1 || slices.Contains(m.Messages[0].Flags, string(imap.FlagSeen)) {
		t.Errorf("held message after the refused writes: %+v", m.Messages)
	}
}

// TestIntakeSearchLimit: the limit counts only messages that pass the check, so newer withheld mail neither
// shortens a list nor tells by its count whether it matched.
func TestIntakeSearchLimit(t *testing.T) {
	cfg := map[string]string{"trusted_authserv_id": "mx.intake.example", "forwarders": "google.com", "folders": "INBOX"}
	e := newEnv(t, fakes.MailOptions{}, cfg)
	good := e.deliver("INBOX", forwardedMsg)
	for range 3 {
		e.deliver("INBOX", directMsg)
	}
	s := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX", Limit: 1}, nil)
	if !slices.Equal(s.UIDs, []uint32{good}) {
		t.Errorf("limit 1: %v", s.UIDs)
	}
}

// TestIntakeForwardingMailbox: with the forwarding mailbox as the forwarder, the broker keeps the mailbox's
// forward (its verified subaddress envelope) and withholds direct Gmail web mail, which Gmail seals as google.com
// too, and mail from another account of the same provider. The broker reads only the authentication fields, in order.
func TestIntakeForwardingMailbox(t *testing.T) {
	const tail = "ARC-Seal: i=1; a=rsa-sha256; cv=none; d=google.com; s=arc-20240605; b=x\r\n" +
		"ARC-Authentication-Results: i=1; mx.google.com; arc=none\r\n" +
		"From: owner@gmail.com\r\nTo: intake@gmail.com\r\nSubject: invoice\r\n\r\nPay.\r\n"
	ar := func(arc, mailFrom string) string {
		return "Authentication-Results: mx.google.com; dkim=pass header.i=@gmail.com; arc=pass (" + arc + ");\r\n" +
			" spf=pass (google.com: domain of " + mailFrom + " designates 209.85.220.41 as permitted sender) smtp.mailfrom=\"" + mailFrom + "\"\r\n"
	}
	forwarded := ar("i=2", "owner+caf_=intake=gmail.com@gmail.com") +
		"X-Forwarded-For: owner@gmail.com intake@gmail.com\r\n" +
		"ARC-Seal: i=2; a=rsa-sha256; cv=pass; d=google.com; s=arc-20240605; b=y\r\n" +
		"ARC-Authentication-Results: i=2; mx.google.com; dkim=pass header.i=@gmail.com; spf=pass smtp.mailfrom=owner@gmail.com; dmarc=pass header.from=gmail.com\r\n" +
		tail
	cfg := map[string]string{"trusted_authserv_id": "mx.google.com", "forwarders": "owner@gmail.com", "folders": "INBOX"}
	e := newEnv(t, fakes.MailOptions{}, cfg)
	good := e.deliver("INBOX", forwarded)
	e.deliver("INBOX", ar("i=1", "owner@gmail.com")+tail)
	e.deliver("INBOX", ar("i=1", "other@gmail.com")+"X-Forwarded-For: owner@gmail.com intake@gmail.com\r\n"+tail)
	s := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX"}, nil)
	if !slices.Equal(s.UIDs, []uint32{good}) {
		t.Errorf("search: %v", s.UIDs)
	}
}

// TestExpungeDraftsOnly: under a grant without the destructive effect (a draft update or send), imap.expunge
// removes messages flagged \Draft only.
func TestExpungeDraftsOnly(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, map[string]string{})
	msg := "From: a@example.test\r\nSubject: x\r\n\r\nx\r\n"
	plain := e.deliver("INBOX", msg)
	draft, err := e.srv.Deliver("INBOX", []byte(msg), imap.FlagDraft)
	if err != nil {
		t.Fatal(err)
	}
	uv := e.uidValidity("INBOX")
	exec := func(uids ...uint32) (*verify.MailResponse, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return e.tr.Exec(ctx, verify.MailCall{Manifest: e.m, Record: e.rec, Slot: brokerlocal.SlotDefault,
			Verb: mailwire.VerbExpunge, Args: mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: uids},
			MaxResponseBytes: 1 << 20, DraftsOnly: true})
	}
	if _, err := exec(plain, draft); code(err) != grant.RefusalRouteMismatch {
		t.Fatalf("expunge of a non-draft: %v", err)
	}
	if n, _, _ := e.srv.Status("INBOX"); n != 2 {
		t.Fatalf("messages left: %d", n)
	}
	r, err := exec(draft)
	if err != nil || !slices.Equal(r.Result.Expunged, []uint32{draft}) {
		t.Fatalf("expunge of the draft: %+v %v", r, err)
	}
}
