package google_test

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
)

// A client replies from what google.message.get gives (thread_id, message_id, references) against the Gmail fake,
// and the other side's scripted answer names the reply: the fake's messages carry the thread headers the connector
// projects, and the sent reply is in the mailbox with the Message-ID Gmail would give it.
func TestReplyRoundTripOnTheFake(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	get := func(id string) google.Message {
		t.Helper()
		out, err := google.MessageGet.Invoke(e.ctx(google.MessageGet), json.RawMessage(`{"id":"`+id+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		return out.(google.Message)
	}
	if m := get(fakes.GmailPlain); m.MessageID != "<lunch-1@example.com>" || m.InReplyTo != "" || m.References != nil {
		t.Fatalf("fixture %q %q %q", m.MessageID, m.InReplyTo, m.References)
	}
	sc := e.fakes.Gmail.Script
	sc.At(fakes.Change{At: fakes.ScriptEpoch.Add(time.Minute), Kind: fakes.ChangeMessage, ID: "m50bob",
		Data: map[string]any{"thread_id": "t" + fakes.GmailPlain, "body": "Friday then?", "reply_to": "Bob <bob@home.example.org>"}})
	sc.Advance(2 * time.Minute)
	bob := get("m50bob")
	if bob.InReplyTo != "<lunch-1@example.com>" || !slices.Equal(bob.References, []string{"<lunch-1@example.com>"}) ||
		bob.MessageID != "<m50bob@example.com>" || len(bob.ReplyTo) != 1 || bob.ReplyTo[0].Address != "bob@home.example.org" {
		t.Fatalf("scripted reply %+v", bob)
	}

	in, _ := json.Marshal(map[string]any{"to": []string{"bob@example.com"}, "subject": "Re: " + bob.Subject, "body": "Yes.",
		"thread_id": bob.ThreadID, "in_reply_to": bob.MessageID, "references": bob.References})
	out, err := google.MessageSend.Invoke(e.ctx(google.MessageSend), in)
	if err != nil {
		t.Fatal(err)
	}
	sent := get(out.(google.Sent).ID)
	if sent.ThreadID != bob.ThreadID || sent.MessageID == "" || sent.InReplyTo != bob.MessageID ||
		!slices.Equal(sent.References, []string{"<lunch-1@example.com>", bob.MessageID}) || !slices.Equal(sent.Labels, []string{"SENT"}) {
		t.Fatalf("sent reply %+v", sent)
	}

	sc.At(fakes.Change{At: fakes.ScriptEpoch.Add(3 * time.Minute), Kind: fakes.ChangeMessage, ID: "m51bob",
		Data: map[string]any{"thread_id": bob.ThreadID, "body": "Great."}})
	sc.Advance(2 * time.Minute)
	if m := get("m51bob"); m.InReplyTo != sent.MessageID ||
		!slices.Equal(m.References, []string{"<lunch-1@example.com>", bob.MessageID, sent.MessageID}) {
		t.Fatalf("answer to the reply: in_reply_to %q references %q", m.InReplyTo, m.References)
	}
}
