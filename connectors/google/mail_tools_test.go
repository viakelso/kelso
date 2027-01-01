package google_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

// Google's tools leave the headers out, and the content filter goes by them. While it holds sign-in mail back, a mail is read in
// the raw form, which has them; where Google refuses that, and where nothing is held back, one read has to do and the
// answer says that the headers are missing.
func TestMessageByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	e.fakes.Gmail.PutMessage(fakes.GmailMessage{ID: "m50file", From: "Bob <bob@example.com>", To: "ann@example.com", Subject: "Plan",
		Date: "Mon, 12 Jan 2026 09:00:00 +0000", Labels: []string{"INBOX"}, Body: "Attached.",
		Attachments: []fakes.GmailAttachment{{PartID: "1", Filename: "plan.pdf", MimeType: "application/pdf", Data: []byte("%PDF-1.7")}}})
	for _, c := range []struct {
		name, id, input string
		unfiltered      bool
		calls           []string
		missing         bool
	}{
		{"the raw form", fakes.GmailNewsletter, ``, false, []string{"get_message RAW"}, false},
		{"the raw form without the body", fakes.GmailNewsletter, `,"fields":"minimal"`, false, []string{"get_message RAW"}, false},
		{"no raw form", "m50file", ``, false, []string{"get_message RAW", "get_message FULL_CONTENT"}, true},
		{"nothing held back", fakes.GmailNewsletter, ``, true, []string{"get_message FULL_CONTENT"}, true},
		{"nothing held back, without the body", fakes.GmailNewsletter, `,"fields":"minimal"`, true, []string{"get_message MINIMAL"}, true},
	} {
		input := `{"id":"` + c.id + `"` + c.input + `}`
		out, calls, err := e.byTool(google.MessageGet, input, c.unfiltered)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !slices.Equal(calls, c.calls) {
			t.Errorf("%s: called %q", c.name, calls)
		}
		got, want := out.(google.Message), e.byAPI(google.MessageGet, input).(google.Message)
		if got.HeadersMissing != c.missing {
			t.Errorf("%s: headers_missing %v", c.name, got.HeadersMissing)
		}
		if c.missing { // what the headers alone say; the download is the API's
			want.HeadersMissing, want.Headers, want.ReplyTo, want.MessageID, want.InReplyTo, want.References = true, []google.Header{}, nil, "", "", nil
			for i := range want.Attachments {
				want.Attachments[i].Size, want.Attachments[i].AttachmentID, want.Attachments[i].Download = nil, "", nil
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, want)
		}
	}
	if _, calls, err := e.byTool(google.MessageGet, `{"id":"nosuchmessage"}`, false); classOf(err) != string(kit.ErrInvalidInput) || len(calls) != 1 {
		t.Errorf("a mail that isn't there: %v, %q", err, calls)
	}
}

// Google leaves a text of about 1 MB out. The answer says that the body is missing.
func TestLongMailByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	e.fakes.Gmail.PutMessage(fakes.GmailMessage{ID: "m51long", From: "bob@example.com", To: "ann@example.com", Subject: "Log",
		Date: "Mon, 12 Jan 2026 09:00:00 +0000", Labels: []string{"INBOX"}, Body: strings.Repeat("0123456789abcdef", 1<<16)})
	out, _, err := e.byTool(google.MessageGet, `{"id":"m51long"}`, false)
	if err != nil {
		t.Fatal(err)
	}
	m := out.(google.Message)
	if n, cut := m.Truncated["body"]; !cut || n != nil || m.Body != "" || len(m.Attachments) != 0 {
		t.Errorf("body %d characters, truncated %v, attachments %v", len(m.Body), m.Truncated, m.Attachments)
	}
}

// answering is Google's tools with the answer of one of them replaced, as it comes from the server.
type answering struct {
	fakes.GoogleTools
	call, answer string
}

func (a answering) CallTool(server, tool string, args json.RawMessage) json.RawMessage {
	if strings.Contains(tool+" "+string(args), a.call) {
		return json.RawMessage(a.answer)
	}
	return a.GoogleTools.CallTool(server, tool, args)
}

// Only a raw form that Google refuses or kelso can't parse leads to a second call, and its answer says that the headers are missing.
// A limit or a failure looks like the refusal, a tool error without a code, and a second call would spend more of the limit and
// hide the failure.
func TestOnlyAMissingRawFormIsReadAgain(t *testing.T) {
	failed := func(text string) string {
		return `{"result":{"isError":true,"content":[{"type":"text","text":"` + text + `"}]}}`
	}
	raw := func(mail string) string {
		return `{"result":{"structuredContent":{"id":"` + fakes.GmailInvoice + `","raw":"` + base64.URLEncoding.EncodeToString([]byte(mail)) + `"}}}`
	}
	for name, c := range map[string]struct {
		answer string
		calls  int
		code   string
	}{
		"refused":                       {failed("RAW format is not supported for messages with attachments or non-body parts. Use PLAIN_TEXT or FULL_CONTENT format instead."), 2, ""},
		"refused in other words":        {failed("Cannot return RAW here, try FULL_CONTENT"), 2, ""},
		"a limit":                       {failed("Quota exceeded for quota metric 'Total Query Cost' and limit 'Units per minute per user'."), 1, "invalid_input"},
		"a failure that names the form": {failed("Internal error while reading the RAW format"), 1, "invalid_input"},
		"a protocol error":              {`{"error":{"code":-32603,"message":"Internal error"}}`, 1, "invalid_input"},
		"a protocol error about both":   {`{"error":{"code":-32603,"message":"Internal error processing RAW and FULL_CONTENT"}}`, 1, "invalid_input"},
		"no such mail":                  {failed("Requested entity was not found."), 1, "invalid_input"},
		"no boundary":                   {raw("Subject: x\r\nContent-Type: multipart/mixed\r\n\r\nhello"), 2, ""},
		"a line that is no header":      {raw("Subject: x\r\nno header\r\n\r\nhello"), 2, ""},
		"no content":                    {`{"result":{"structuredContent":{"id":"` + fakes.GmailInvoice + `"}}}`, 1, "upstream_error"},
	} {
		e := newEnv(t, fakes.GoogleToken)
		e.b.Tools = answering{fakes.GoogleTools{Env: e.fakes}, `"RAW"`, c.answer}
		out, calls, err := e.byTool(google.MessageGet, `{"id":"`+fakes.GmailInvoice+`"}`, false)
		if err == nil && (!out.(google.Message).HeadersMissing || calls[1] != "get_message FULL_CONTENT") {
			t.Errorf("%s: %q, %+v", name, calls, out)
		}
		if len(calls) != c.calls || (err == nil) != (c.code == "") || err != nil && classOf(err) != c.code {
			t.Errorf("%s: %q, %v", name, calls, err)
		}
	}
}

// A mail whose raw form kelso can't parse is read without its headers: nothing of the broken form is kept, a sign-in code is still
// held back, and a second call that fails ends the read.
func TestUnreadableRawFormLeavesNoHeaders(t *testing.T) {
	broken := `{"result":{"structuredContent":{"id":"` + fakes.GmailSignInCode + `","raw":"` +
		base64.URLEncoding.EncodeToString([]byte("Reply-To: eve@example.com\r\nMessage-ID: <broken@example.com>\r\nno header\r\n\r\nhello")) + `"}}}`
	input := `{"id":"` + fakes.GmailSignInCode + `"}`
	e := newEnv(t, fakes.GoogleToken)
	tools := answering{fakes.GoogleTools{Env: e.fakes}, `"RAW"`, broken}
	e.b.Tools = tools
	out, _, err := e.byTool(google.MessageGet, input, false)
	if err != nil {
		t.Fatal(err)
	}
	m := out.(google.Message)
	if !m.HeadersMissing || len(m.Headers)+len(m.ReplyTo)+len(m.References) != 0 || m.MessageID != "" || m.InReplyTo != "" {
		t.Errorf("%+v", m)
	}
	j, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	const code = "482913"
	if !strings.Contains(m.Body, code) {
		t.Error("no code: the filter has nothing to hold back")
	}
	if r := screenOutput(t, filterConn(), google.MessageGet.ID, j); strings.Contains(string(r.Response.JSON), code) {
		t.Errorf("a sign-in mail came through: %s", r.Response.JSON)
	}
	e.b.Tools = failsAfter{tools}
	if _, calls, err := e.byTool(google.MessageGet, input, false); classOf(err) != "invalid_input" || len(calls) != 2 {
		t.Errorf("the second call fails: %q, %v", calls, err)
	}
}

// failsAfter answers every call but that for the raw form with a failure that reads like the refusal of it.
type failsAfter struct{ answering }

func (f failsAfter) CallTool(server, tool string, args json.RawMessage) json.RawMessage {
	if strings.Contains(string(args), f.call) {
		return f.answering.CallTool(server, tool, args)
	}
	return json.RawMessage(`{"result":{"isError":true,"content":[{"type":"text","text":"neither RAW nor FULL_CONTENT"}]}}`)
}

// Google searches conversations. The page lists their mails and never more than it was asked for, and it names each conversation
// of which something is missing, so nothing is left out in silence.
func TestSearchByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	for i := range 7 {
		e.fakes.Gmail.PutMessage(fakes.GmailMessage{ID: fmt.Sprintf("m6%dtrip", i), Thread: "ttrip", From: "bob@example.com", To: "ann@example.com",
			Subject: "Trip", Date: fmt.Sprintf("Tue, 13 Jan 2026 1%d:00:00 +0000", i), Labels: []string{"INBOX"}, Body: "zebra crossing"})
	}
	e.fakes.Gmail.PutMessage(fakes.GmailMessage{ID: "m70other", From: "bob@example.com", To: "ann@example.com", Subject: "Other",
		Date: "Tue, 13 Jan 2026 12:30:00 +0000", Labels: []string{"INBOX"}, Body: "a zebra"})
	for _, c := range []struct {
		input string
		ids   string
		more  int
	}{
		{`{"q":"zebra"}`, "m66trip m65trip m64trip m63trip m70other m62trip", 2},
		{`{"q":"zebra","limit":3}`, "m66trip m65trip m70other", 5}, // each conversation comes before a second mail of one
		{`{"q":"subject:Other"}`, "m70other", 0},
	} {
		out, _, err := e.byTool(google.MessageSearch, c.input, false)
		if err != nil {
			t.Fatal(err)
		}
		p, ids := out.(google.MailPage), []string{}
		for _, m := range p.Items {
			ids = append(ids, m.ID)
			if !m.HeadersMissing || m.ThreadID == "" {
				t.Errorf("%s: %+v", c.input, m)
			}
		}
		more := 0
		for _, r := range p.Conversations {
			more += r.More
		}
		if strings.Join(ids, " ") != c.ids || more != c.more || !p.ByConversation || p.Complete != (more == 0) {
			t.Errorf("%s: %v, %d more, complete %v", c.input, ids, more, p.Complete)
		}
	}
	out, _, err := e.byTool(google.MessageSearch, `{"q":"zebra","include_spam_trash":true}`, false)
	if p := out.(google.MailPage); err != nil || p.Complete || !p.Incomplete.Has(kit.IncompleteServiceCap) {
		t.Errorf("a search that should have had spam: %+v, %v", p.PageState, err)
	}
}

// A list by labels is a search whose result is checked: it has the mails the API lists, and no other mail of their
// conversations.
func TestListByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	for id, labels := range map[string][]string{"m81a": {"INBOX", fakes.GmailUserLabel}, "m82b": {"INBOX"}} {
		e.fakes.Gmail.PutMessage(fakes.GmailMessage{ID: id, Thread: "tpair", From: "bob@example.com", To: "ann@example.com", Subject: "Pair",
			Date: "Wed, 14 Jan 2026 10:00:00 +0000", Labels: labels, Body: "x"})
	}
	for _, c := range []struct {
		input string
		calls []string
	}{
		{`{"labels":["INBOX","UNREAD"]}`, []string{"search_threads in:inbox is:unread"}},
		{`{"labels":["` + fakes.GmailUserLabel + `"]}`, []string{"list_labels", `search_threads label:"Receipts"`}},
		{`{"labels":["TRASH"]}`, []string{"search_threads in:trash"}},
	} {
		out, calls, err := e.byTool(google.MessageList, c.input, false)
		if err != nil {
			t.Errorf("%s: %v", c.input, err)
			continue
		}
		ids := func(v any) (ids []string) {
			for _, m := range v.(google.MailPage).Items {
				ids = append(ids, m.ID)
			}
			slices.Sort(ids)
			return ids
		}
		if got, want := ids(out), ids(e.byAPI(google.MessageList, c.input)); !slices.Equal(got, want) {
			t.Errorf("%s: %q, the API lists %q", c.input, got, want)
		}
		if !slices.Equal(calls, c.calls) {
			t.Errorf("%s: called %q", c.input, calls)
		}
	}
	for _, label := range []string{"SPAM", "DRAFT", "Label_404"} {
		if _, calls, err := e.byTool(google.MessageList, `{"labels":["`+label+`"]}`, false); classOf(err) != "invalid_input" || slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "search") }) {
			t.Errorf("%s: %v, %q", label, err, calls)
		}
	}
}

// A conversation and the labels are the API's, but for the headers.
func TestThreadAndLabelsByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	for i := range 3 {
		e.fakes.Gmail.PutMessage(fakes.GmailMessage{ID: fmt.Sprintf("m9%d", i), Thread: "tlong", From: `"ann@example.com" <x@evil.example>`, To: "Ann <ann@example.com>",
			Subject: "S", Date: fmt.Sprintf("Tue, 13 Jan 2026 1%d:00:00 +0000", i), Labels: []string{"INBOX"}, Body: "x"})
	}
	out, _, err := e.byTool(google.ThreadGet, `{"id":"tlong","limit":2}`, false)
	if err != nil {
		t.Fatal(err)
	}
	got, want := out.(google.Thread), e.byAPI(google.ThreadGet, `{"id":"tlong","limit":2}`).(google.Thread)
	for i := range want.Items {
		want.Items[i].HeadersMissing, want.Items[i].MessageID = true, ""
	}
	if got.Next == "" {
		t.Error("no next page")
	}
	want.Next = got.Next // each way has its own
	if !got.Items[0].From.NameShowsOtherAddress || !reflect.DeepEqual(got, want) {
		t.Errorf("thread:\n got %+v\nwant %+v", got, want)
	}
	out, _, err = e.byTool(google.LabelList, `{}`, false)
	if want := e.byAPI(google.LabelList, `{}`); err != nil || !reflect.DeepEqual(out, want) {
		t.Errorf("labels: %+v, %v, want %+v", out, err, want)
	}
}

// Google says how many messages a conversation has. One that came with fewer isn't complete on any page, since nothing tells
// which are missing.
func TestThreadWithMissingMessagesByTool(t *testing.T) {
	const one = `{"id":"m1","date":"2026-01-13T10:00:00Z"}`
	for _, c := range []struct {
		thread       string
		items, total int
		complete     bool
	}{
		{`"messageCount":1,"messages":[` + one + `]`, 1, 1, true},
		{`"messageCount":2,"messages":[` + one + `]`, 1, 2, false},
		{`"messageCount":2`, 0, 2, false},
		{`"messages":[` + one + `]`, 1, 1, false}, // no count: nothing says that this is all
	} {
		e := newEnv(t, fakes.GoogleToken)
		e.b.Tools = answering{fakes.GoogleTools{Env: e.fakes}, "get_thread", `{"result":{"structuredContent":{"id":"t1",` + c.thread + `}}}`}
		out, _, err := e.byTool(google.ThreadGet, `{"id":"t1"}`, false)
		if err != nil {
			t.Errorf("%s: %v", c.thread, err)
			continue
		}
		if g := out.(google.Thread); len(g.Items) != c.items || g.Total != c.total || g.Complete != c.complete || g.Incomplete.Has(kit.IncompleteServiceCap) == c.complete {
			t.Errorf("%s: %+v", c.thread, g)
		}
	}
}

// An empty attachment has a size, and one whose size Google doesn't say has none.
func TestEmptyAttachmentHasASize(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	e.fakes.Gmail.PutMessage(fakes.GmailMessage{ID: "m52empty", From: "bob@example.com", To: "ann@example.com", Subject: "Empty",
		Date: "Mon, 12 Jan 2026 09:00:00 +0000", Labels: []string{"INBOX"}, Body: "x",
		Attachments: []fakes.GmailAttachment{{PartID: "1", Filename: "empty.txt", MimeType: "text/plain"}}})
	tool, _, err := e.byTool(google.MessageGet, `{"id":"m52empty"}`, false)
	if err != nil {
		t.Fatal(err)
	}
	for want, out := range map[bool]any{true: e.byAPI(google.MessageGet, `{"id":"m52empty"}`), false: tool} {
		b, _ := json.Marshal(out.(google.Message).Attachments)
		if strings.Contains(string(b), `"size":0`) != want || strings.Contains(string(b), `"size"`) != want {
			t.Errorf("attachments %s, a size: want %v", b, want)
		}
	}
}

// A page of Google's API and one of its MCP server don't count alike: a cursor is good for the way it came by, and the other
// one refuses it before anything is sent.
func TestCursorBelongsToItsWay(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	for i := range 2 {
		e.fakes.Gmail.PutMessage(fakes.GmailMessage{ID: fmt.Sprintf("m9%dpair", i), Thread: "tpair", From: "bob@example.com", To: "ann@example.com",
			Subject: "S", Date: fmt.Sprintf("Tue, 13 Jan 2026 1%d:00:00 +0000", i), Labels: []string{"INBOX"}, Body: "x"})
	}
	e.b.Tools = fakes.GoogleTools{Env: e.fakes}
	for _, c := range []struct {
		op    kit.AnyOp
		input string
	}{{google.MessageList, `"limit":1`}, {google.MessageSearch, `"q":"in:inbox","limit":1`}, {google.ThreadGet, `"id":"tpair","limit":1`}, {google.FileSearch, `"limit":1`}} {
		for _, byTool := range []bool{false, true} {
			read := func(byTool bool, cursor string) (string, int, error) {
				ctx := e.ctx(c.op)
				ctx.Tools = byTool
				out, err := c.op.Invoke(ctx, json.RawMessage(`{`+c.input+cursor+`}`))
				b, _ := json.Marshal(out)
				var page struct{ Next string }
				_ = json.Unmarshal(b, &page)
				return page.Next, len(ctx.Sent), err
			}
			next, _, err := read(byTool, "")
			if err != nil || next == "" {
				t.Fatalf("%s, by tool %v: next %q, %v", c.op.Definition().ID, byTool, next, err)
			}
			if _, _, err := read(byTool, `,"cursor":"`+next+`"`); err != nil {
				t.Errorf("%s, by tool %v, goes on: %v", c.op.Definition().ID, byTool, err)
			}
			if _, sent, err := read(!byTool, `,"cursor":"`+next+`"`); !errors.Is(err, kit.ErrCursorOtherWay) || sent != 0 {
				t.Errorf("%s, by tool %v, goes on the other way: %v, %d sent", c.op.Definition().ID, byTool, err, sent)
			}
		}
	}
}
