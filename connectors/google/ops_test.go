package google_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

var conn = kit.Connection{ID: "con_test", Label: "work", Connector: "google", Account: account}

// account is the connection's pinned account: the fake mailbox, lower-cased as the manifest's probe reports it.
var account = strings.ToLower(fakes.GmailAddress)

// env is one Gmail fake with a ctx factory per op.
type env struct {
	t     *testing.T
	fakes *fakes.Env
	b     *conformance.Backend
}

func newEnv(t *testing.T, token string) *env {
	f := fakes.Start(t)
	return &env{t: t, fakes: f, b: &conformance.Backend{Client: f.Client(), Credential: token}}
}

func (e *env) ctx(op kit.AnyOp) *conformance.Ctx {
	m := loadManifest(e.t)
	c := conformance.NewCtx(e.t.Context(), m, manifestOp(e.t, m, op.Definition().ID), conn, e.b, fakeNow)
	c.Ops = google.Connector().Ops // declared op reads (kit.ReadOp)
	return c
}

func classOf(err error) string {
	var se *kit.Error
	var ce *kit.CallError
	switch {
	case errors.As(err, &se):
		return string(se.Class)
	case errors.As(err, &ce):
		return string(ce.Code)
	case err == nil:
		return ""
	}
	return "other: " + err.Error()
}

// "the documented scope sets allow exactly what the setup guide says": a send-only grant (gmail.send,
// openid, email) can send but not read; reads fail as source_forbidden, never as an auth failure.
func TestSendOnlyCredential(t *testing.T) {
	e := newEnv(t, fakes.GmailSendToken)
	for _, c := range []struct {
		op    kit.AnyOp
		input string
	}{
		{google.MessageList, `{}`},
		{google.MessageSearch, `{"q":"code"}`},
		{google.MessageGet, `{"id":"` + fakes.GmailPlain + `"}`},
	} {
		_, err := c.op.Invoke(e.ctx(c.op), json.RawMessage(c.input))
		if got := classOf(err); got != string(kit.ErrSourceForbidden) {
			t.Errorf("%s: %s, want source_forbidden", c.op.Definition().ID, got)
		}
	}
	out, err := google.MessageSend.Invoke(e.ctx(google.MessageSend), json.RawMessage(`{"to":["ann@example.com"],"subject":"s","body":"b"}`))
	if err != nil {
		t.Fatal(err)
	}
	if s := out.(google.Sent); s.ID == "" || !reflect.DeepEqual(s.Labels, []string{"SENT"}) {
		t.Fatalf("sent %+v", s)
	}
}

func TestBadCredential(t *testing.T) {
	e := newEnv(t, "KELSOCANARY-not-a-known-token")
	_, err := google.MessageGet.Invoke(e.ctx(google.MessageGet), json.RawMessage(`{"id":"`+fakes.GmailPlain+`"}`))
	if got := classOf(err); got != string(kit.ErrAuthInvalid) {
		t.Fatalf("%s, want auth_invalid", got)
	}
}

// What Gmail receives is exactly the message the approver saw: recipients, subject, reply headers and text, with
// nothing added.
func TestSendDeliversWhatThePreviewShows(t *testing.T) {
	e := newEnv(t, fakes.GmailToken)
	input := json.RawMessage(`{"to":["Ann <ann@example.com>","ANN@example.com"],"cc":["\"Doe, Bob\" <bob@example.com>"],` +
		`"bcc":["Zoë <zoe@example.com>"],"subject":"Re: Grüße","body":"Line 1\nLine 2\n",` +
		`"thread_id":"tm07plain","in_reply_to":"<orig-1@mail.example.com>"}`)

	pctx := e.ctx(google.MessageSend)
	pv, err := google.MessageSend.RenderPreview(pctx, input)
	if err != nil {
		t.Fatal(err)
	}
	if len(pctx.Sent) != 0 || len(e.fakes.Gmail.Sent()) != 0 {
		t.Fatal("a preview sends nothing")
	}
	wantText := "From: work\nTo: ann@example.com (Ann)\nCc: bob@example.com (Doe, Bob)\nBcc: zoe@example.com (Zoë)\n" +
		"Subject: Re: Grüße\nReply in thread tm07plain to <orig-1@mail.example.com>\n\nLine 1\nLine 2\n"
	if pv.Text != wantText {
		t.Fatalf("preview text\n%q\nwant\n%q", pv.Text, wantText)
	}

	d, err := google.MessageSend.Describe(e.ctx(google.MessageSend), input)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"ann@example.com", "bob@example.com", "zoe@example.com"}; !reflect.DeepEqual(d.Targets["recipient"], want) {
		t.Fatalf("recipient targets %v, want %v", d.Targets["recipient"], want)
	}

	ctx := e.ctx(google.MessageSend)
	if _, err := google.MessageSend.Invoke(ctx, input); err != nil {
		t.Fatal(err)
	}
	if len(ctx.Sent) != 1 {
		t.Fatalf("%d requests, want exactly one (wire: single)", len(ctx.Sent))
	}
	if body := ctx.Sent[0].Body.(map[string]any); body["threadId"] != "tm07plain" {
		t.Fatalf("threadId %v", body["threadId"])
	}
	sent := e.fakes.Gmail.Sent()
	if len(sent) != 1 {
		t.Fatalf("%d messages sent", len(sent))
	}
	m, err := mail.ReadMessage(strings.NewReader(sent[0]))
	if err != nil {
		t.Fatal(err)
	}
	addrs := func(name string) []string {
		list, err := m.Header.AddressList(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var out []string
		for _, a := range list {
			out = append(out, a.Name+" <"+a.Address+">")
		}
		return out
	}
	if got := addrs("To"); !reflect.DeepEqual(got, []string{"Ann <ann@example.com>"}) {
		t.Fatalf("To %v (a duplicate recipient is sent once)", got)
	}
	if got := addrs("Cc"); !reflect.DeepEqual(got, []string{"Doe, Bob <bob@example.com>"}) {
		t.Fatalf("Cc %v", got)
	}
	if got := addrs("Bcc"); !reflect.DeepEqual(got, []string{"Zoë <zoe@example.com>"}) {
		t.Fatalf("Bcc %v", got)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if subject != "Re: Grüße" || m.Header.Get("In-Reply-To") != "<orig-1@mail.example.com>" || m.Header.Get("References") != "<orig-1@mail.example.com>" {
		t.Fatalf("headers %v", m.Header)
	}
	text, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, m.Body))
	if err != nil || string(text) != "Line 1\r\nLine 2\r\n" {
		t.Fatalf("body %q %v", text, err)
	}
	if len(m.Header) != 9 {
		t.Fatalf("unexpected headers: %v", m.Header)
	}
}

// Replaying a page cursor with other arguments fails (09 Pagination).
func TestCursorBoundToArguments(t *testing.T) {
	e := newEnv(t, fakes.GmailToken)
	out, err := google.MessageList.Invoke(e.ctx(google.MessageList), json.RawMessage(`{"limit":2}`))
	if err != nil {
		t.Fatal(err)
	}
	next := out.(google.MailPage).Next
	if next == "" {
		t.Fatal("no next page")
	}
	_, err = google.MessageList.Invoke(e.ctx(google.MessageList), json.RawMessage(`{"limit":2,"labels":["INBOX"],"cursor":"`+next+`"}`))
	if got := classOf(err); got != string(problem.CursorInvalid) {
		t.Fatalf("%s, want cursor_invalid", got)
	}
	_, err = google.MessageSearch.Invoke(e.ctx(google.MessageSearch), json.RawMessage(`{"q":"a","limit":2,"cursor":"`+next+`"}`))
	if got := classOf(err); got != string(problem.CursorInvalid) {
		t.Fatalf("other op: %s, want cursor_invalid", got)
	}
}

// roundTrip answers every request with fn's response, recording the requests: a hostile or broken Gmail.
type roundTrip struct {
	fn   func(r *http.Request) (int, string)
	seen []string
}

func (rt *roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.seen = append(rt.seen, r.Method+" "+r.URL.String())
	status, body := rt.fn(r)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func hostile(t *testing.T, fn func(r *http.Request) (int, string)) (*conformance.Backend, *roundTrip) {
	rt := &roundTrip{fn: fn}
	return &conformance.Backend{Client: &http.Client{Transport: rt}, Credential: fakes.GmailToken}, rt
}

func TestHostileListResponses(t *testing.T) {
	m := loadManifest(t)
	ctxFor := func(b *conformance.Backend) *conformance.Ctx {
		return conformance.NewCtx(t.Context(), m, manifestOp(t, m, "google.message.list"), conn, b, fakeNow)
	}
	for _, id := range []string{"..", "a/b", "", "%2e%2e", "x?y"} {
		b, rt := hostile(t, func(*http.Request) (int, string) {
			return 200, `{"messages":[{"id":` + strconv.Quote(id) + `}]}`
		})
		// The id never goes into a path: the message is left out and counted, the page still answers.
		out, err := google.MessageList.Invoke(ctxFor(b), json.RawMessage(`{}`))
		if err != nil {
			t.Errorf("id %q: %v", id, err)
			continue
		}
		if p := out.(google.MailPage); len(p.Items) != 0 || p.Omitted != 1 || p.Complete || !slices.Equal(p.Incomplete, kit.Incomplete{kit.IncompleteWithheld}) {
			t.Errorf("id %q: %+v", id, p)
		}
		if len(rt.seen) != 1 {
			t.Errorf("id %q: %d requests, want only the list", id, len(rt.seen))
		}
	}
	// A list longer than the page asked for never fans out past the requested limit.
	var many bytes.Buffer
	many.WriteString(`{"messages":[`)
	for i := range 500 {
		if i > 0 {
			many.WriteString(",")
		}
		many.WriteString(`{"id":"m` + strconv.Itoa(i) + `"}`)
	}
	many.WriteString(`]}`)
	b, rt := hostile(t, func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, "/messages") {
			return 200, many.String()
		}
		return 200, `{"id":"x","threadId":"x","payload":{"headers":[{"name":"Subject","value":"hi\r\nBcc: x"}]}}`
	})
	out, err := google.MessageList.Invoke(ctxFor(b), json.RawMessage(`{"limit":3}`))
	if err != nil {
		t.Fatal(err)
	}
	page := out.(google.MailPage)
	if len(rt.seen) != 1+3 || len(page.Items) != 3 {
		t.Fatalf("%d requests, %d items; want 1+3", len(rt.seen), len(page.Items))
	}
	if page.Items[0].Subject != "hi  Bcc: x" {
		t.Fatalf("subject %q: header values are one line", page.Items[0].Subject)
	}
	// One message whose read answers with something that isn't a message, and one deleted since the list: the page
	// lists the others, the odd one counted in omitted, the deleted one skipped.
	b, _ = hostile(t, func(r *http.Request) (int, string) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/messages"):
			return 200, `{"messages":[{"id":"m1"},{"id":"odd"},{"id":"gone"},{"id":"m2"}]}`
		case strings.HasSuffix(r.URL.Path, "/odd"):
			return 200, `<html>`
		case strings.HasSuffix(r.URL.Path, "/gone"):
			return 404, `{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND"}}`
		}
		id := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		return 200, `{"id":"` + id + `","threadId":"t","payload":{"headers":[{"name":"Subject","value":"s"}]}}`
	})
	out, err = google.MessageList.Invoke(ctxFor(b), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if p := out.(google.MailPage); len(p.Items) != 2 || p.Items[0].ID != "m1" || p.Items[1].ID != "m2" || p.Omitted != 1 || p.Complete {
		t.Fatalf("odd message: %+v", p)
	}
	// A 2xx answer that isn't JSON is an upstream error, not a crash.
	b, _ = hostile(t, func(*http.Request) (int, string) { return 200, "<html>" })
	if _, err := google.MessageList.Invoke(ctxFor(b), json.RawMessage(`{}`)); classOf(err) != string(problem.UpstreamError) {
		t.Fatalf("%v", err)
	}
}

// TestDraftListOddDraft: a draft whose read answers with no message (Gmail's answer for a message that is
// a draft and a sent one at once, which an IMAP client left), with a body that isn't JSON, or with an id that isn't
// one is left out and counted; the other drafts are listed. A draft deleted since the list is skipped. Another
// failure (the service refusing the token) still fails the list.
func TestDraftListOddDraft(t *testing.T) {
	m := loadManifest(t)
	ctxFor := func(b *conformance.Backend) *conformance.Ctx {
		return conformance.NewCtx(t.Context(), m, manifestOp(t, m, "google.draft.list"), conn, b, fakeNow)
	}
	draft := func(id string) string {
		return `{"id":"` + id + `","message":{"id":"m` + id + `","threadId":"t","payload":{"headers":[{"name":"To","value":"a@example.org"},{"name":"Subject","value":"s"}]}}}`
	}
	b, _ := hostile(t, func(r *http.Request) (int, string) {
		switch id := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]; id {
		case "drafts":
			return 200, `{"drafts":[{"id":"d1"},{"id":"nomsg"},{"id":"html"},{"id":"badid"},{"id":"gone"},{"id":"a/b"},{"id":"d2"}]}`
		case "nomsg":
			return 200, `{"id":"nomsg"}`
		case "html":
			return 200, `<html>`
		case "badid":
			return 200, `{"id":"badid","message":{"id":"x/y"}}`
		case "gone":
			return 404, `{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND"}}`
		default:
			return 200, draft(id)
		}
	})
	out, err := google.DraftList.Invoke(ctxFor(b), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	p := out.(kit.Page[google.DraftSummary])
	if len(p.Items) != 2 || p.Items[0].ID != "d1" || p.Items[1].ID != "d2" || p.Omitted != 4 || p.Complete || !slices.Equal(p.Incomplete, kit.Incomplete{kit.IncompleteWithheld}) {
		t.Fatalf("%+v", p)
	}
	b, _ = hostile(t, func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, "/drafts") {
			return 200, `{"drafts":[{"id":"d1"}]}`
		}
		return 401, `{"error":{"code":401,"message":"Invalid Credentials","status":"UNAUTHENTICATED"}}`
	})
	if _, err := google.DraftList.Invoke(ctxFor(b), json.RawMessage(`{}`)); err == nil {
		t.Fatal("a refused token listed")
	}
}

func TestDefinitions(t *testing.T) {
	c := google.Connector()
	if problems := kit.CheckConnector(c, loadManifest(t)); len(problems) > 0 {
		t.Fatal(problems)
	}
	// The send op's recipient pattern compiles in the JSON Schema and refuses header injection already there.
	var schema struct {
		Properties map[string]struct {
			Items struct {
				Pattern string `json:"pattern"`
			} `json:"items"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(google.MessageSend.Definition().InputSchema, &schema); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"to", "cc", "bcc"} {
		if p := schema.Properties[f].Items.Pattern; p != google.AddressPattern {
			t.Fatalf("%s pattern %q, want %q", f, p, google.AddressPattern)
		}
	}
}

// A recipient whose display name shows another address is previewed address first and called out.
func TestPreviewFlagsLookalikeRecipients(t *testing.T) {
	e := newEnv(t, fakes.GmailToken)
	input := json.RawMessage(`{"to":["\"ceo@example.com\" <mallory@evil.example>","Ann <ann@example.com>"],"subject":"x","body":"y"}`)
	pv, err := google.MessageSend.RenderPreview(e.ctx(google.MessageSend), input)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pv.Text, "To: mallory@evil.example (ceo@example.com), ann@example.com (Ann)\n") {
		t.Fatalf("preview: %q", pv.Text)
	}
	want := "The display name of mallory@evil.example shows a different mail address; the mail goes to mallory@evil.example."
	if !slices.Contains(pv.RiskNotes, want) || len(pv.RiskNotes) != 2 {
		t.Fatalf("risk notes: %q", pv.RiskNotes)
	}
}

// Credentials with mail scopes only (gmail.readonly and gmail.send) can't change labels or reach the calendar:
// source_forbidden, never an auth failure, so setup can say which consent is missing.
func TestMailCredentialLacksOtherScopes(t *testing.T) {
	e := newEnv(t, fakes.GmailToken)
	for _, c := range []struct {
		op    kit.AnyOp
		input string
	}{
		{google.MessageLabelsUpdate, `{"id":"` + fakes.GmailPlain + `","remove":["INBOX"]}`},
		{google.CalendarList, `{}`},
		{google.EventList, `{"calendar":"primary"}`},
		{google.EventCreate, `{"calendar":"primary","summary":"x","start":"2026-02-02","end":"2026-02-03"}`},
		{google.EventDelete, `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `"}`},
		{google.MessageTrash, `{"id":"` + fakes.GmailPlain + `"}`},
		{google.DraftCreate, `{"to":["ann@example.com"],"subject":"s","body":"b"}`},
		{google.DraftDelete, `{"id":"` + fakes.GmailDraftReply + `"}`},
	} {
		_, err := c.op.Invoke(e.ctx(c.op), json.RawMessage(c.input))
		if got := classOf(err); got != string(kit.ErrSourceForbidden) {
			t.Errorf("%s: %s, want source_forbidden", c.op.Definition().ID, got)
		}
	}
	// Mail reads still work with it.
	if _, err := google.ThreadGet.Invoke(e.ctx(google.ThreadGet), json.RawMessage(`{"id":"t`+fakes.GmailPlain+`"}`)); err != nil {
		t.Errorf("thread get with gmail.readonly: %v", err)
	}
}

// The label write archives and marks read in the fake mailbox, and a repeat gives the same labels.
func TestLabelsUpdateIsNatural(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	in := json.RawMessage(`{"id":"` + fakes.GmailSignInCode + `","remove":["INBOX","UNREAD"],"add":["starred"]}`)
	var outs []google.LabelsUpdated
	for range 2 {
		out, err := google.MessageLabelsUpdate.Invoke(e.ctx(google.MessageLabelsUpdate), in)
		if err != nil {
			t.Fatal(err)
		}
		outs = append(outs, out.(google.LabelsUpdated))
	}
	if !reflect.DeepEqual(outs[0], outs[1]) || !reflect.DeepEqual(outs[0].Labels, []string{"STARRED"}) {
		t.Fatalf("labels = %+v", outs)
	}
	list, err := google.MessageList.Invoke(e.ctx(google.MessageList), json.RawMessage(`{"labels":["INBOX"],"limit":50}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list.(google.MailPage).Items {
		if m.ID == fakes.GmailSignInCode {
			t.Error("an archived message is still in the inbox")
		}
	}
}

// An answer patches only the account's own attendee entry (attendeesOmitted), so attendees added since the read,
// or left out of a partial list, are never removed; the organizer the input names must be the event's.
func TestRespondPatchesOnlyOwnEntry(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	in := json.RawMessage(`{"calendar":"primary","event":"` + fakes.CalendarReview + `","response":"tentative","organizer":"partner@outside.example.net","send_updates":"none"}`)
	out, err := google.EventRespond.Invoke(e.ctx(google.EventRespond), in)
	if err != nil {
		t.Fatal(err)
	}
	ev := out.(google.Event)
	got := map[string]string{}
	for _, a := range ev.Attendees {
		got[a.Email] = a.Response
	}
	want := map[string]string{"partner@outside.example.net": "accepted", account: "tentative"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("attendees after the answer = %v, want %v", got, want)
	}
	if sent := e.fakes.Calendar.SendUpdates(); !slices.Equal(sent, []string{"none"}) {
		t.Fatalf("sendUpdates = %v", sent)
	}
	// The same answer through the address spelling of the calendar is the same call.
	in = json.RawMessage(`{"calendar":"` + fakes.GmailAddress + `","event":"` + fakes.CalendarReview + `","response":"tentative","organizer":"partner@outside.example.net"}`)
	if _, err := google.EventRespond.Invoke(e.ctx(google.EventRespond), in); err != nil {
		t.Fatal(err)
	}
	if sent := e.fakes.Calendar.SendUpdates(); !slices.Equal(sent, []string{"none", "all"}) {
		t.Fatalf("sendUpdates = %v", sent)
	}
}

// An update that would mail people the input doesn't name is refused before anything is sent; with send_updates
// none it goes through.
func TestUpdateNamesEveryoneItMails(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	_, err := google.EventUpdate.Invoke(e.ctx(google.EventUpdate),
		json.RawMessage(`{"calendar":"primary","event":"`+fakes.CalendarStandup+`","summary":"Standup"}`))
	if classOf(err) != "conflict" {
		t.Fatalf("update mailing unlisted attendees: %v", err)
	}
	if sent := e.fakes.Calendar.SendUpdates(); len(sent) != 0 {
		t.Fatalf("a refused update reached the service: %v", sent)
	}
	_, err = google.EventUpdate.Invoke(e.ctx(google.EventUpdate),
		json.RawMessage(`{"calendar":"primary","event":"`+fakes.CalendarStandup+`","attendees":["Bob <bob@example.com>"],"summary":"Standup"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = google.EventUpdate.Invoke(e.ctx(google.EventUpdate),
		json.RawMessage(`{"calendar":"primary","event":"`+fakes.CalendarStandup+`","attendees":[],"removed_attendees":["bob@example.com"],"send_updates":"none"}`))
	if err != nil {
		t.Fatal(err)
	}
	if sent := e.fakes.Calendar.SendUpdates(); !slices.Equal(sent, []string{"all", "none"}) {
		t.Fatalf("sendUpdates = %v", sent)
	}
}

// The ops that read before they write read only through declared reads of the read op their
// manifest entry lists. The preview reads with kit.ReadOp (the gateway screens it as the read op's output; a raw
// kit.Read in a preview is a violation), Run reads with kit.Read, and the write is the only request of the op's own
// routes, so the plan an approver signs is the write. A Ctx that sends no declared reads fails closed before
// anything is sent.
func TestWritesReadThroughDeclaredReads(t *testing.T) {
	m := loadManifest(t)
	e := newEnv(t, fakes.GoogleToken)
	for _, c := range []struct {
		op           kit.AnyOp
		readOp       string
		input        string
		write        string
		previewReads []string
		runReads     []string
	}{
		{google.MessageLabelsUpdate, "google.message.get", `{"id":"` + fakes.GmailPlain + `","remove":["INBOX"]}`,
			"POST /users/me/messages/{id}/modify",
			[]string{"google.message.get GET /users/me/messages/{id}"},
			[]string{"google.message.get GET /users/me/messages/{id}"}},
		{google.EventUpdate, "google.calendar.event.get", `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `","summary":"x","send_updates":"none"}`,
			"PATCH /calendars/{calendar}/events/{event}",
			[]string{"google.calendar.event.get GET /calendars/{calendar}/events/{event}"},
			[]string{"google.calendar.event.get GET /calendars/{calendar}/events/{event}"}},
		{google.EventRespond, "google.calendar.event.get", `{"calendar":"primary","event":"` + fakes.CalendarReview + `","response":"accepted","organizer":"partner@outside.example.net"}`,
			"PATCH /calendars/{calendar}/events/{event}",
			[]string{"google.calendar.event.get GET /calendars/{calendar}/events/{event}"},
			[]string{"google.calendar.event.get GET /calendars/{calendar}/events/{event}"}},
		// 1.6.0
		{google.MessageTrash, "google.message.get", `{"id":"` + fakes.GmailInvoice + `"}`,
			"POST /users/me/messages/{id}/trash",
			[]string{"google.message.get GET /users/me/messages/{id}"},
			[]string{"google.message.get GET /users/me/messages/{id}"}},
		{google.MessageUntrash, "google.message.get", `{"id":"` + fakes.GmailInvoice + `"}`,
			"POST /users/me/messages/{id}/untrash",
			[]string{"google.message.get GET /users/me/messages/{id}"},
			[]string{"google.message.get GET /users/me/messages/{id}"}},
		// 1.9.0: the preview and Run read the raw draft that Run checks and send sends (google.draft.raw.get).
		{google.DraftSend, "google.draft.get,google.draft.raw.get", `{"id":"` + fakes.GmailDraftNotes + `","version":"md5001","to":["ann@example.com"],"cc":["bob@example.com"],"bcc":["zoe@example.com"]}`,
			"POST /users/me/drafts/send",
			[]string{"google.draft.raw.get GET /users/me/drafts/{id}"},
			[]string{"google.draft.raw.get GET /users/me/drafts/{id}"}},
		{google.DraftUpdate, "google.draft.get,google.draft.raw.get", `{"id":"` + fakes.GmailDraftReply + `","to":["bob@example.com"],"subject":"Re: Lunch","body":"ok"}`,
			"PUT /users/me/drafts/{id}",
			[]string{"google.draft.raw.get GET /users/me/drafts/{id}"},
			[]string{"google.draft.raw.get GET /users/me/drafts/{id}"}},
		{google.DraftDelete, "google.draft.get", `{"id":"` + fakes.GmailDraftReply + `"}`,
			"DELETE /users/me/drafts/{id}",
			[]string{"google.draft.get GET /users/me/drafts/{id}"}, nil},
		{google.EventDelete, "google.calendar.event.get", `{"calendar":"primary","event":"` + fakes.CalendarStandup + `","send_updates":"all","attendees":["bob@example.com"]}`,
			"DELETE /calendars/{calendar}/events/{event}",
			[]string{"google.calendar.event.get GET /calendars/{calendar}/events/{event}"},
			[]string{"google.calendar.event.get GET /calendars/{calendar}/events/{event}"}},
	} {
		id := c.op.Definition().ID
		mo := manifestOp(t, m, id)
		want := strings.Split(c.readOp, ",")
		if !slices.Equal(mo.Reads, want) {
			t.Errorf("%s: reads %v, want %v", id, mo.Reads, want)
		}
		if mo.Routes[0].Method+" "+mo.Routes[0].Path != c.write || slices.ContainsFunc(mo.Routes[1:], func(rt manifest.Route) bool { return rt.Tool == nil }) {
			t.Errorf("%s: routes %v, want %s alone by the API", id, mo.Routes, c.write)
		}
		if !slices.ContainsFunc(google.Connector().Ops, func(o kit.AnyOp) bool { return o.Definition().ID == id }) {
			t.Errorf("%s is not offered by the connector", id)
		}

		ctx := e.ctx(c.op)
		ctx.Previewing = true
		if _, err := c.op.RenderPreview(ctx, json.RawMessage(c.input)); err != nil {
			t.Fatalf("%s preview: %v", id, err)
		}
		ctx.Previewing = false
		if !slices.Equal(ctx.Reads, c.previewReads) || len(ctx.Violations) != 0 || len(ctx.Sent) != len(c.previewReads) {
			t.Errorf("%s preview: reads %v, violations %v, sent %d", id, ctx.Reads, ctx.Violations, len(ctx.Sent))
		}

		ctx = e.ctx(c.op)
		if _, err := c.op.Invoke(ctx, json.RawMessage(c.input)); err != nil {
			t.Fatalf("%s run: %v", id, err)
		}
		if !slices.Equal(ctx.Reads, c.runReads) || len(ctx.Violations) != 0 || len(ctx.Sent) != len(c.runReads)+1 {
			t.Errorf("%s run: reads %v, violations %v, sent %d", id, ctx.Reads, ctx.Violations, len(ctx.Sent))
		}
		if last := ctx.Asked[len(ctx.Asked)-1]; last.Method+" "+last.PathTemplate != c.write {
			t.Errorf("%s run: last request %s %s, want %s", id, last.Method, last.PathTemplate, c.write)
		}

		// No declared reads: the preview and the run fail closed and send nothing.
		ctx = e.ctx(c.op)
		np := plainCtx{ctx}
		if _, err := c.op.RenderPreview(np, json.RawMessage(c.input)); !errors.Is(err, kit.ErrNoReader) {
			t.Errorf("%s preview without reads: %v", id, err)
		}
		_, err := c.op.Invoke(np, json.RawMessage(c.input))
		if len(c.runReads) > 0 && !errors.Is(err, kit.ErrNoReader) {
			t.Errorf("%s run without reads: %v", id, err)
		}
		if n := len(ctx.Sent); n > 1 || (len(c.runReads) > 0 && n != 0) {
			t.Errorf("%s without reads sent %d request(s)", id, n)
		}
	}
}

// plainCtx hides the conformance Ctx's Reader and OpReader: a runtime that sends no declared reads.
type plainCtx struct{ c *conformance.Ctx }

func (p plainCtx) Deadline() (time.Time, bool)                 { return p.c.Deadline() }
func (p plainCtx) Done() <-chan struct{}                       { return p.c.Done() }
func (p plainCtx) Err() error                                  { return p.c.Err() }
func (p plainCtx) Value(k any) any                             { return p.c.Value(k) }
func (p plainCtx) Connection() kit.Connection                  { return p.c.Connection() }
func (p plainCtx) Do(r *kit.Request, out any) error            { return p.c.Do(r, out) }
func (p plainCtx) DoRaw(r *kit.Request) (*kit.Response, error) { return p.c.DoRaw(r) }
func (p plainCtx) Request(m, path string, o ...kit.RequestOption) *kit.Request {
	return p.c.Request(m, path, o...)
}

// An attendee whose address kelso can't parse still gets the service's mail, and the input can't name
// them, so an update of that event is refused, not run with them skipped.
func TestUpdateRefusesUnreadableAttendee(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	u := "https://" + fakes.HostCalendar + "/calendar/v3/calendars/primary/events/" + fakes.CalendarStandup + "?sendUpdates=none"
	body := `{"attendees":[{"email":"` + account + `","self":true},{"email":"not an address"}]}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPatch, u, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+fakes.GoogleToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.fakes.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setting up the event: %d", resp.StatusCode)
	}
	_, err = google.EventUpdate.Invoke(e.ctx(google.EventUpdate),
		json.RawMessage(`{"calendar":"primary","event":"`+fakes.CalendarStandup+`","summary":"Standup","send_updates":"none"}`))
	if classOf(err) != "conflict" {
		t.Fatalf("update with an unreadable attendee: %v", err)
	}
}

// editedCtx is a Ctx whose declared reads are followed by edit, as if someone changed the event between the op's
// check (readEvent) and its PATCH.
type editedCtx struct {
	plainCtx
	edit func()
}

func (c editedCtx) Read(readOp string, req *kit.Request) (*kit.Response, error) {
	resp, err := c.c.Read(readOp, req)
	c.edit()
	return resp, err
}

// Update, respond and delete send the version (etag) of the event they checked as If-Match, so an
// event changed between that read and the PATCH or DELETE is refused with conflict and the change mails nobody.
func TestCalendarWritesApplyToTheCheckedVersion(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	edit := func(event string) func() {
		return func() {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPatch, "https://"+fakes.HostCalendar+
				"/calendar/v3/calendars/primary/events/"+event, strings.NewReader(`{"location":"Room 2"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+fakes.GoogleToken)
			req.Header.Set("Content-Type", "application/json")
			res, err := e.fakes.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("the concurrent edit: %d", res.StatusCode)
			}
		}
	}
	for _, c := range []struct {
		op    kit.AnyOp
		event string
		input string
	}{
		{google.EventUpdate, fakes.CalendarHoliday, `{"calendar":"primary","event":"` + fakes.CalendarHoliday + `","summary":"x","send_updates":"all"}`},
		{google.EventRespond, fakes.CalendarReview, `{"calendar":"primary","event":"` + fakes.CalendarReview + `","response":"accepted","organizer":"partner@outside.example.net"}`},
		{google.EventDelete, fakes.CalendarStandup, `{"calendar":"primary","event":"` + fakes.CalendarStandup + `","send_updates":"all","attendees":["bob@example.com"]}`},
	} {
		id := c.op.Definition().ID
		before := len(e.fakes.Calendar.SendUpdates())
		ctx := e.ctx(c.op)
		_, err := c.op.Invoke(editedCtx{plainCtx{ctx}, edit(c.event)}, json.RawMessage(c.input))
		if got := classOf(err); got != string(kit.ErrConflict) {
			t.Errorf("%s after a concurrent edit: %s (%v), want conflict", id, got, err)
		}
		last := ctx.Asked[len(ctx.Asked)-1]
		if last.Method == http.MethodGet || last.Header.Get("If-Match") == "" {
			t.Errorf("%s: the write carries no If-Match: %+v", id, last)
		}
		if n := len(e.fakes.Calendar.SendUpdates()) - before; n != 1 {
			// Only the concurrent edit was applied (and recorded); the op's write was not.
			t.Errorf("%s: %d writes applied, want only the concurrent edit", id, n)
		}
	}
}

// TestReplyReferencesChecked (google 1.12.0): references are Message-IDs, given with in_reply_to, at most max_items;
// anything else is refused before Gmail is called, so no header can be smuggled through them.
func TestReplyReferencesChecked(t *testing.T) {
	e := newEnv(t, fakes.GmailToken)
	many := make([]string, 101)
	for i := range many {
		many[i] = fmt.Sprintf("<r%d@example.com>", i)
	}
	tooMany, _ := json.Marshal(many)
	for name, refs := range map[string]string{
		"no in_reply_to": `"references":["<r@example.com>"]`,
		"not an id":      `"thread_id":"tm07plain","in_reply_to":"<a@example.com>","references":["r@example.com"]`,
		"injection":      `"thread_id":"tm07plain","in_reply_to":"<a@example.com>","references":["<r@example.com>\r\nBcc: evil@example.net"]`,
		"over max_items": `"thread_id":"tm07plain","in_reply_to":"<a@example.com>","references":` + string(tooMany),
	} {
		in := json.RawMessage(`{"to":["ann@example.com"],"subject":"s","body":"b",` + refs + `}`)
		if _, err := google.MessageSend.Invoke(e.ctx(google.MessageSend), in); classOf(err) != string(kit.ErrInvalidInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(e.fakes.Gmail.Sent()); n != 0 {
		t.Errorf("%d messages sent", n)
	}
}
