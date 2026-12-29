package fakes_test

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

type wireMsg struct {
	ID       string   `json:"id"`
	ThreadID string   `json:"threadId"`
	Labels   []string `json:"labelIds"`
	Payload  struct {
		Headers []struct{ Name, Value string } `json:"headers"`
	} `json:"payload"`
}

func (m wireMsg) header(name string) string {
	for _, h := range m.Payload.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

func (c *caller) gmailGet(id string, q url.Values) wireMsg {
	c.t.Helper()
	api := "https://" + fakes.HostGmail + "/gmail/v1/users/me/messages/"
	st, _, b := c.do("GET", api+id+"?"+q.Encode(), fakes.GoogleToken, nil)
	if st != 200 {
		c.t.Fatalf("get %s: %d %s", id, st, b)
	}
	var m wireMsg
	if err := json.Unmarshal(b, &m); err != nil {
		c.t.Fatal(err)
	}
	return m
}

// Every message carries a Message-ID, as Gmail's do, and a scripted reply threads as a mail client's reply does:
// In-Reply-To the message answered, References the thread's ids root first. A message sent through the API lands
// in the mailbox (SENT, in its thread) with the Message-ID Gmail gives it, so a scripted answer to it threads too.
func TestGmailRepliesThread(t *testing.T) {
	c := newCaller(t)
	api := "https://" + fakes.HostGmail + "/gmail/v1/users/me"

	plain := c.gmailGet(fakes.GmailPlain, nil)
	if got := plain.header("Message-ID"); got != "<lunch-1@example.com>" {
		t.Fatalf("fixture Message-ID %q", got)
	}
	if got := c.gmailGet(fakes.GmailInvoice, nil).header("Message-ID"); got != "<"+fakes.GmailInvoice+"@vendor.example.com>" {
		t.Fatalf("default Message-ID %q", got)
	}
	// format=metadata lists only the metadataHeaders asked for, as Gmail does.
	meta := c.gmailGet(fakes.GmailPlain, url.Values{"format": {"metadata"}, "metadataHeaders": {"message-id", "Subject"}})
	if len(meta.Payload.Headers) != 2 || meta.header("Message-ID") == "" || meta.header("Subject") == "" {
		t.Fatalf("metadata headers %+v", meta.Payload.Headers)
	}

	sc := c.env.Gmail.Script
	thread := "t" + fakes.GmailPlain
	sc.At(fakes.Change{At: fakes.ScriptEpoch.Add(time.Minute), Kind: fakes.ChangeMessage, ID: "m40re1",
		Data: map[string]any{"thread_id": thread, "body": "Friday works.", "cc": "Ann <ann@example.com>"}})
	sc.Advance(2 * time.Minute)
	re1 := c.gmailGet("m40re1", nil)
	if re1.ThreadID != thread || re1.header("In-Reply-To") != "<lunch-1@example.com>" ||
		re1.header("References") != "<lunch-1@example.com>" || re1.header("Subject") != "Re: Lunch on Friday?" ||
		re1.header("Message-ID") != "<m40re1@example.com>" || re1.header("Cc") != "Ann <ann@example.com>" {
		t.Fatalf("first reply %+v", re1)
	}

	// The owner answers through the API, in the thread, without a Message-ID.
	raw := "To: bob@example.com\r\nSubject: Re: Lunch on Friday?\r\nIn-Reply-To: <m40re1@example.com>\r\n" +
		"References: <lunch-1@example.com> <m40re1@example.com>\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nSee you there."
	st, _, b := c.do("POST", api+"/messages/send", fakes.GoogleToken,
		map[string]string{"raw": base64.URLEncoding.EncodeToString([]byte(raw)), "threadId": thread})
	var sent wireMsg
	if st != 200 || json.Unmarshal(b, &sent) != nil || sent.ThreadID != thread {
		t.Fatalf("send: %d %s", st, b)
	}
	own := c.gmailGet(sent.ID, nil)
	ownID := own.header("Message-ID")
	if !reflect.DeepEqual(own.Labels, []string{"SENT"}) || own.ThreadID != thread || !strings.HasSuffix(ownID, "@mail.gmail.com>") ||
		own.header("From") != fakes.GmailAddress || own.header("Date") == "" {
		t.Fatalf("sent message %+v", own)
	}
	if got := c.env.Gmail.Sent(); len(got) != 1 || got[0] != raw {
		t.Fatalf("Sent() %q", got)
	}
	st, _, b = c.do("GET", api+"/messages?q="+url.QueryEscape("rfc822msgid:"+strings.Trim(ownID, "<>")), fakes.GoogleToken, nil)
	if st != 200 || !strings.Contains(string(b), `"id":"`+sent.ID+`"`) || strings.Count(string(b), `"id"`) != 1 {
		t.Fatalf("rfc822msgid search: %d %s", st, b)
	}
	st, _, b = c.do("GET", api+"/messages?q="+url.QueryEscape("in:sent see you there"), fakes.GoogleToken, nil)
	if st != 200 || !strings.Contains(string(b), `"id":"`+sent.ID+`"`) {
		t.Fatalf("sent text search: %d %s", st, b)
	}

	// Bob answers the owner's message: the chain grows by one.
	sc.At(fakes.Change{At: fakes.ScriptEpoch.Add(3 * time.Minute), Kind: fakes.ChangeMessage, ID: "m41re2",
		Data: map[string]any{"thread_id": thread, "body": "Great."}})
	sc.Advance(2 * time.Minute)
	re2 := c.gmailGet("m41re2", nil)
	if re2.header("In-Reply-To") != ownID || re2.header("References") != "<lunch-1@example.com> <m40re1@example.com> "+ownID {
		t.Fatalf("second reply %+v", re2)
	}

	// in_reply_to alone picks the message answered and joins its thread; references given are kept as given.
	sc.At(fakes.Change{At: fakes.ScriptEpoch.Add(5 * time.Minute), Kind: fakes.ChangeMessage, ID: "m42late",
		Data: map[string]any{"in_reply_to": "<m40re1@example.com>", "subject": "Re: lunch", "message_id": "<late@example.org>"}},
		fakes.Change{At: fakes.ScriptEpoch.Add(5 * time.Minute), Kind: fakes.ChangeMessage, ID: "m43refs",
			Data: map[string]any{"in_reply_to": "<x@example.org>", "references": []string{"<r@example.org>", "<x@example.org>"}}})
	sc.Advance(2 * time.Minute)
	late := c.gmailGet("m42late", nil)
	if late.ThreadID != thread || late.header("Message-ID") != "<late@example.org>" || late.header("Subject") != "Re: lunch" ||
		late.header("References") != "<lunch-1@example.com> <m40re1@example.com>" {
		t.Fatalf("in_reply_to reply %+v", late)
	}
	refs := c.gmailGet("m43refs", nil)
	if refs.ThreadID != "tm43refs" || refs.header("In-Reply-To") != "<x@example.org>" || refs.header("References") != "<r@example.org> <x@example.org>" {
		t.Fatalf("given references %+v", refs)
	}
}
