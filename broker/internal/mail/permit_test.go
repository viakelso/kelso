package mail

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/netguard"
)

// A mailbox that whoever asks may not use isn't even connected to: by a verb, an attachment, a submission or IDLE, nor when
// nobody decides.
func TestMailNotPermitted(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, map[string]string{"smtp_host": "localhost"})
	e.tr.c.Dialer = &netguard.Dialer{AllowPrivate: []string{"localhost"}, Resolver: netguard.StaticResolver{"localhost": {netip127()}},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("the server was dialed")
			return nil, errors.New("not in this test")
		}}
	var whom []string
	refuse := Permit(func(_ store.Credential, w []string, _ appuse.Use) error {
		whom = w
		return &state.ChangeError{Code: grant.RefusalUseNotPermitted, Reason: "not_authorized_for_consumer"}
	})
	call := verify.MailCall{Manifest: e.m, Record: e.rec, Slot: brokerlocal.SlotDefault, MaxResponseBytes: 1 << 20}
	call.Grant.Act.Consumer = "app_1"
	verbs := map[string]func() error{
		"a verb": func() error {
			c := call
			c.Verb, c.Args = mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}
			_, err := e.tr.Exec(context.Background(), c)
			return err
		},
		"an attachment": func() error {
			c := call
			c.Verb, c.Args = mailwire.VerbFetchPart, mailwire.Args{Folder: "INBOX", UIDValidity: 1, UIDs: []uint32{1}, Part: "2"}
			_, err := e.tr.Part(context.Background(), c)
			return err
		},
		"a submission": func() error {
			c := call
			c.Verb, c.Args = mailwire.VerbSubmit, mailwire.Args{From: e.srv.Login, Rcpt: []string{"bob@example.org"}}
			c.Body, c.Write = []byte("From: "+e.srv.Login+"\r\nTo: bob@example.org\r\nSubject: x\r\n\r\nx\r\n"), true
			_, err := e.tr.Send(context.Background(), c, bytes.NewReader(nil), 0)
			return err
		},
	}
	for what, run := range verbs {
		whom = nil
		e.tr.SetPermit(refuse)
		var oe *verify.OutboundError
		if err := run(); !errors.As(err, &oe) || oe.Code != grant.RefusalUseNotPermitted || oe.Sent || oe.Detail != "not_authorized_for_consumer" {
			t.Errorf("%s: %#v", what, err)
		}
		if !slices.Equal(whom, []string{"app_1"}) {
			t.Errorf("%s: asked for %q", what, whom)
		}
		e.tr.permits.Store(nil)
		if err := run(); !errors.As(err, &oe) || oe.Sent {
			t.Errorf("%s, nobody decides: %v", what, err)
		}
	}

	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	e.rec.Connector, e.rec.Major, e.rec.Status = "mail", 1, brokerlocal.StatusActive
	e.tr.SetPermit(refuse)
	f := IdleFolder{Con: e.rec.ID, Slot: brokerlocal.SlotDefault, Folder: "INBOX", For: []string{"app_1", grant.ConsumerPrograms}}
	if err := e.tr.idleOnce(context.Background(), IdleConfig{State: idleState{rec: e.rec, ms: ms}}, f, nil); !errors.Is(err, errConnectionGone) {
		t.Errorf("IDLE: %v", err)
	}
	if !slices.Equal(whom, f.For) {
		t.Errorf("IDLE asked for %q", whom)
	}
}
