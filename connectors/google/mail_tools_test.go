package google_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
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
				want.Attachments[i].Size, want.Attachments[i].AttachmentID, want.Attachments[i].Download = 0, "", nil
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, want)
		}
	}
	if _, calls, err := e.byTool(google.MessageGet, `{"id":"nosuchmessage"}`, false); classOf(err) != string(kit.ErrInvalidInput) || len(calls) != 2 {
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

// A limit isn't a refusal of the raw form: nothing more is asked of the service.
func TestLimitIsNoRefusalOfTheRawForm(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	limit := &kit.CallError{Code: "rate_limited", Reason: "too many"}
	e.b.Tools = fakes.GoogleTools{Env: e.fakes}
	c := &limitedCtx{Ctx: e.ctx(google.MessageGet), err: limit}
	c.Tools = true
	if _, err := google.MessageGet.Invoke(c, json.RawMessage(`{"id":"`+fakes.GmailInvoice+`"}`)); !errors.Is(err, limit) || c.calls != 1 {
		t.Errorf("%v after %d calls", err, c.calls)
	}
}

type limitedCtx struct {
	*conformance.Ctx
	err   error
	calls int
}

func (c *limitedCtx) CallTool(*kit.ToolRequest) (json.RawMessage, error) {
	c.calls++
	return nil, c.err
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
	if !got.Items[0].From.NameShowsOtherAddress || !reflect.DeepEqual(got, want) {
		t.Errorf("thread:\n got %+v\nwant %+v", got, want)
	}
	out, _, err = e.byTool(google.LabelList, `{}`, false)
	if want := e.byAPI(google.LabelList, `{}`); err != nil || !reflect.DeepEqual(out, want) {
		t.Errorf("labels: %+v, %v, want %+v", out, err, want)
	}
}
