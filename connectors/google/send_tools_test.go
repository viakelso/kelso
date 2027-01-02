package google_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

// previewByTool is the preview of a call that byTool makes.
func (e *env) previewByTool(op kit.AnyOp, input string) (kit.Preview, error) {
	e.t.Helper()
	e.b.Tools = fakes.GoogleTools{Env: e.fakes}
	c := e.ctx(op)
	c.Tools, c.Previewing = true, true
	pv, err := op.RenderPreview(c, json.RawMessage(input))
	if len(c.Violations) > 0 {
		e.t.Errorf("%s: %q", op.Definition().ID, c.Violations)
	}
	return pv, err
}

// lastArgs are the arguments of the last tool call that op makes on input.
func (e *env) lastArgs(op kit.AnyOp, input string) map[string]any {
	e.t.Helper()
	e.b.Tools = fakes.GoogleTools{Env: e.fakes}
	c := e.ctx(op)
	c.Tools = true
	if _, err := op.Invoke(c, json.RawMessage(input)); err != nil {
		e.t.Fatalf("%s %s: %v", op.Definition().ID, input, err)
	}
	last := c.Sent[len(c.Sent)-1]
	if last.Method != conformance.MethodTool {
		e.t.Fatalf("sent %s %s", last.Method, last.URL)
	}
	b, _ := json.Marshal(last.Body)
	var call struct{ Arguments map[string]any }
	if err := json.Unmarshal(b, &call); err != nil {
		e.t.Fatal(err)
	}
	return call.Arguments
}

func notes(pv kit.Preview) string { return strings.Join(pv.RiskNotes, "\n") }

// What the approver sees is what the tool is given: no display names and no reply headers, which it doesn't take. Whatever else the
// tool could do (an HTML form, attachments, a signature, a draft sent as it is) is never asked for.
func TestSendByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	thread := "t" + fakes.GmailPlain
	const mail = `"to":["Ann <Ann@example.com>"],"bcc":["zoe@example.com","ann@example.com"],"subject":"Re: Lunch","body":"Yes.\r\nBob"`
	for _, c := range []struct{ name, input, thread string }{
		{"a mail", `{` + mail + `}`, ""},
		{"a reply", `{` + mail + `,"thread_id":"` + thread + `"}`, thread},
		{"a reply as by the API", `{` + mail + `,"thread_id":"` + thread + `","in_reply_to":"<lunch-1@example.com>","references":["<lunch-0@example.com>"]}`, thread},
	} {
		want := map[string]any{"to": []any{"Ann@example.com"}, "bcc": []any{"zoe@example.com"}, "subject": "Re: Lunch", "body": "Yes.\nBob"}
		text := "To: Ann@example.com\nBcc: zoe@example.com\nSubject: Re: Lunch\n\nYes.\nBob"
		if c.thread != "" {
			want["replyThreadId"] = c.thread
			text = strings.Replace(text, "\n\n", "\nReply in thread "+c.thread+"\n\n", 1)
		}
		if got := e.lastArgs(google.MessageSend, c.input); !sameJSON(got, want) {
			t.Errorf("%s: sent %v, want %v", c.name, got, want)
		}
		if pv, err := e.previewByTool(google.MessageSend, c.input); err != nil || !strings.HasSuffix(pv.Text, text) {
			t.Errorf("%s: preview %q, %v", c.name, pv.Text, err)
		}
	}
	out, calls, err := e.byTool(google.MessageSend, `{`+mail+`}`, false)
	if err != nil {
		t.Fatal(err)
	}
	sent := out.(google.Sent)
	if n, unknown := sent.Truncated["labels"]; sent.ID == "" || sent.ThreadID == "" || !unknown || n != nil || sent.DraftKept || !slices.Equal(calls, []string{"send_message"}) {
		t.Errorf("%q: %+v", calls, sent)
	}

	before := len(e.fakes.Gmail.Sent())
	if _, calls, err := e.byTool(google.MessageSend, `{`+mail+`,"in_reply_to":"<lunch-1@example.com>"}`, false); classOf(err) != "invalid_input" || len(calls) > 0 {
		t.Errorf("a reply without its conversation: %q, %v", calls, err)
	}
	if _, err := google.MessageSend.Invoke(e.ctx(google.MessageSend), json.RawMessage(`{`+mail+`,"thread_id":"`+thread+`"}`)); classOf(err) != "invalid_input" {
		t.Errorf("a reply by the API without in_reply_to: %v", err)
	}
	if n := len(e.fakes.Gmail.Sent()); n != before {
		t.Errorf("%d mails sent by refused calls", n-before)
	}
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// A reply draft answers the newest message of its conversation, read and screened before; Google copies that message's text into
// the draft, and the preview says that it doesn't show it.
func TestCreateDraftByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	thread := "t" + fakes.GmailPlain
	e.fakes.Gmail.PutMessage(fakes.GmailMessage{ID: "m90newer", Thread: thread, From: "bob@example.com", To: fakes.GmailAddress, Subject: "Re: Lunch on Friday?",
		Labels: []string{"INBOX"}, MessageID: "<lunch-2@example.com>", Body: "Or Monday?", Received: fakeNow})
	const mail = `"to":["Bob <bob@example.com>"],"subject":"Re: Lunch","body":"Monday."`
	for _, c := range []struct {
		name, input string
		calls       []string
		quotes      bool
	}{
		{"a draft", `{` + mail + `}`, []string{"create_draft"}, false},
		{"a reply", `{` + mail + `,"thread_id":"` + thread + `"}`, []string{"get_thread MINIMAL", "get_message RAW", "create_draft"}, true},
	} {
		pv, err := e.previewByTool(google.DraftCreate, c.input)
		if err != nil || strings.Contains(notes(pv), "below the text shown") != c.quotes {
			t.Errorf("%s: preview %q, %v", c.name, notes(pv), err)
		}
		out, calls, err := e.byTool(google.DraftCreate, c.input, false)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		saved := out.(google.DraftSaved)
		if saved.ID == "" || saved.Version == "" || !slices.Equal(calls, c.calls) {
			t.Errorf("%s: %q, %+v", c.name, calls, saved)
		}
		d := e.byAPI(google.DraftGet, `{"id":"`+saved.ID+`"}`).(google.Draft)
		if (d.ThreadID == thread && d.InReplyTo == "<lunch-2@example.com>" && strings.Contains(d.Body, "Or Monday?") && d.Quoted) != c.quotes || !strings.HasPrefix(d.Body, "Monday.") || d.Formatted {
			t.Errorf("%s: saved %+v", c.name, d)
		}
	}
	if _, calls, err := e.byTool(google.DraftCreate, `{`+mail+`,"thread_id":"nosuchthread"}`, false); err == nil || slices.Contains(calls, "create_draft") {
		t.Errorf("a reply in no conversation: %q, %v", calls, err)
	}
}

const draftWithHTML = "To: ann@example.com\r\nSubject: Plan\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<p>See the <b>plan</b>.</p>\r\n"

// Google's tool keeps what it is given empty and moves no draft: a change that would come out otherwise than the approver saw it is
// refused, before anything is written and in the preview.
func TestUpdateDraftByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	file, _ := e.fakes.Gmail.PutDraft(draftWithFile)
	formatted, _ := e.fakes.Gmail.PutDraft(draftWithHTML)
	thread := "t" + fakes.GmailPlain
	const all = `"to":["ann@example.com"],"cc":["bob@example.com"],"bcc":["zoe@example.com"],"subject":"New","body":"Newer."`
	for _, c := range []struct{ name, input, refused string }{
		{"all of it", `{"id":"` + fakes.GmailDraftNotes + `",` + all + `}`, ""},
		{"a reply", `{"id":"` + fakes.GmailDraftReply + `","to":["bob@example.com"],"subject":"Re: Lunch","body":"No.","thread_id":"` + thread + `"}`, ""},
		{"no cc any more", `{"id":"` + fakes.GmailDraftNotes + `","to":["ann@example.com"],"bcc":["zoe@example.com"],"subject":"New","body":"x"}`, "out of cc"},
		{"no text", `{"id":"` + fakes.GmailDraftNotes + `",` + strings.Replace(all, "Newer.", "", 1) + `}`, "give a body"},
		{"no longer a reply", `{"id":"` + fakes.GmailDraftReply + `","to":["bob@example.com"],"subject":"Re: Lunch","body":"No."}`, "give that thread_id"},
		{"made a reply", `{"id":"` + fakes.GmailDraftNotes + `",` + all + `,"thread_id":"` + thread + `"}`, "is no reply"},
		{"one with HTML", `{"id":"` + formatted + `",` + all + `}`, "other than plain text"},
		{"one with a file", `{"id":"` + file + `",` + all + `}`, "open it in Gmail"},
	} {
		pv, perr := e.previewByTool(google.DraftUpdate, c.input)
		_, calls, err := e.byTool(google.DraftUpdate, c.input, false)
		wrote := slices.Contains(calls, "update_draft")
		if c.refused == "" {
			if err != nil || perr != nil || !wrote || strings.Contains(notes(pv), "is refused:") {
				t.Errorf("%s: %q, %v; preview %q, %v", c.name, calls, err, notes(pv), perr)
			}
			continue
		}
		if perr != nil { // a draft that Google doesn't show whole has no preview
			pv.RiskNotes = []string{perr.Error()}
		}
		if classOf(err) != "conflict" || !strings.Contains(err.Error(), c.refused) || wrote || !strings.Contains(notes(pv), c.refused) {
			t.Errorf("%s: %q, %v; preview %q", c.name, calls, err, notes(pv))
		}
	}
	d := e.byAPI(google.DraftGet, `{"id":"`+fakes.GmailDraftNotes+`"}`).(google.Draft)
	if d.Subject != "New" || strings.TrimSpace(d.Body) != "Newer." || len(d.Cc) != 1 || len(d.Bcc) != 1 {
		t.Errorf("the draft is now %+v", d)
	}
	if d := e.byAPI(google.DraftGet, `{"id":"`+fakes.GmailDraftReply+`"}`).(google.Draft); d.ThreadID != thread || d.InReplyTo == "" || strings.TrimSpace(d.Body) != "No." {
		t.Errorf("the reply is now %+v", d)
	}
}

// Google sends a draft as it is by then, so kelso sends the text that it checked instead, and only if that is all there is. The
// draft stays, and the answer and the preview say so.
func TestSendDraftByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	file, fileV := e.fakes.Gmail.PutDraft(draftWithFile)
	formatted, formattedV := e.fakes.Gmail.PutDraft(draftWithHTML)
	long, longV := e.fakes.Gmail.PutDraft("To: ann@example.com\r\nSubject: Long\r\n\r\n" + strings.Repeat("word ", 5000))
	in := func(id, version, more string) string {
		return `{"id":"` + id + `","version":"` + version + `",` + more + `}`
	}
	const ann = `"to":["ann@example.com"]`
	for _, c := range []struct{ name, input, refused, text, thread string }{
		{"a reply", in(fakes.GmailDraftReply, "md5002", `"to":["bob@example.com"]`), "", "Yes, 12:30 works.", "t" + fakes.GmailPlain},
		{"no reply", in(fakes.GmailDraftNotes, "md5001", ann+`,"cc":["bob@example.com"],"bcc":["zoe@example.com"]`), "", "Hi Ann,\n\nhere they are.", ""},
		{"one with HTML", in(formatted, formattedV, ann), "", "See the plan.", ""},
		{"changed since", in(fakes.GmailDraftReply, "md5009", `"to":["bob@example.com"]`), "has changed since", "", ""},
		{"others named", in(fakes.GmailDraftNotes, "md5001", ann), "exactly the draft's recipients", "", ""},
		{"one with a file", in(file, fileV, ann), "open it in Gmail", "", ""},
		{"longer than shown", in(long, longV, ann), "longer than kelso shows", "", ""},
	} {
		drafts, sent := len(e.fakes.Gmail.Drafts()), len(e.fakes.Gmail.Sent())
		pv, perr := e.previewByTool(google.DraftSend, c.input)
		if c.refused != "" {
			_, calls, err := e.byTool(google.DraftSend, c.input, false)
			if classOf(err) != "conflict" || !strings.Contains(err.Error(), c.refused) || slices.Contains(calls, "send_message") || len(e.fakes.Gmail.Sent()) != sent {
				t.Errorf("%s: %q, %v", c.name, calls, err)
			}
			if perr == nil && !strings.Contains(notes(pv), "the send is refused") {
				t.Errorf("%s: preview %q", c.name, notes(pv))
			}
			continue
		}
		if perr != nil || !strings.HasSuffix(pv.Text, c.text) || !strings.Contains(notes(pv), "The draft stays in the mailbox") || strings.Contains(notes(pv), "is refused") {
			t.Errorf("%s: preview %q %q, %v", c.name, pv.Text, notes(pv), perr)
		}
		args := e.lastArgs(google.DraftSend, c.input)
		thread, _ := args["replyThreadId"].(string)
		if args["body"] != c.text || args["draftId"] != nil || thread != c.thread {
			t.Errorf("%s: sent %v", c.name, args)
		}
		out, _, err := e.byTool(google.DraftSend, c.input, false)
		if err != nil || !out.(google.Sent).DraftKept || len(e.fakes.Gmail.Drafts()) != drafts {
			t.Errorf("%s: %+v, %v, %d drafts of %d", c.name, out, err, len(e.fakes.Gmail.Drafts()), drafts)
		}
	}
}
