package google_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

// TestLargestPagesFitTheRequestCap: message list and search and draft list send the list request and one read per
// item, so their largest page is sized from the request cap of one op run (kit.MaxRequests). Against a mailbox far
// larger than a page, asking for 50 (or more) serves a full page with a cursor within the cap; it used to send one
// request past it, and every search with limit 50 failed.
func TestLargestPagesFitTheRequestCap(t *testing.T) {
	e := newEnv(t, fakes.GmailToken)
	for i := range 120 {
		e.fakes.Gmail.PutMessage(fakes.GmailMessage{ID: fmt.Sprintf("m9%03dcap", i), From: "Ann <ann@example.com>",
			To: account, Subject: fmt.Sprintf("capcheck %d", i), Date: "Mon, 2 Jan 2006 15:04:05 +0000",
			Labels: []string{"INBOX"}, Body: "capcheck body"})
	}
	for i := range 60 {
		e.fakes.Gmail.PutDraft(fmt.Sprintf("To: ann@example.com\r\nSubject: draft %d\r\nMIME-Version: 1.0\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\n\r\nbody\r\n", i))
	}
	for _, c := range []struct {
		op    kit.AnyOp
		input string
	}{
		{google.MessageSearch, `{"q":"capcheck","limit":50}`},
		{google.MessageSearch, `{"q":"capcheck","limit":500}`},
		{google.MessageList, `{"labels":["INBOX"],"limit":50}`},
		{google.DraftList, `{"limit":50}`},
	} {
		t.Run(c.op.Definition().ID+" "+c.input, func(t *testing.T) {
			ctx := e.ctx(c.op)
			out, err := c.op.Invoke(ctx, json.RawMessage(c.input))
			if err != nil {
				t.Fatalf("invoke: %v (violations %v)", err, ctx.Violations)
			}
			b, _ := json.Marshal(out)
			var page struct {
				Items []json.RawMessage `json:"items"`
				Next  string            `json:"next"`
			}
			if err := json.Unmarshal(b, &page); err != nil {
				t.Fatal(err)
			}
			if len(ctx.Sent) > kit.MaxRequests || len(ctx.Violations) > 0 {
				t.Fatalf("sent %d requests (cap %d), violations %v", len(ctx.Sent), kit.MaxRequests, ctx.Violations)
			}
			if len(page.Items) != kit.MaxRequests-1 || page.Next == "" {
				t.Fatalf("%d items, next %q: want a full page of %d with a cursor", len(page.Items), page.Next,
					kit.MaxRequests-1)
			}
		})
	}
}
