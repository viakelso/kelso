package google_test

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/mail"
	"reflect"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

// A draft is sent only in the version the input names (the one the approver saw), to exactly the recipients the input
// names: a draft changed after that, or one with other recipients, is refused and nothing is sent; the version it
// names is sent as saved.
func TestDraftSendSendsTheNamedVersion(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	invoke := func(op kit.AnyOp, in string) (any, error) {
		t.Helper()
		return op.Invoke(e.ctx(op), json.RawMessage(in))
	}
	out, err := invoke(google.DraftCreate, `{"to":["Ann <ann@example.com>"],"bcc":["zoe@example.com"],"subject":"Plan","body":"v1"}`)
	if err != nil {
		t.Fatal(err)
	}
	v1 := out.(google.DraftSaved)
	out, err = invoke(google.DraftUpdate, `{"id":"`+v1.ID+`","to":["Ann <ann@example.com>"],"bcc":["zoe@example.com"],"subject":"Plan","body":"v2"}`)
	if err != nil {
		t.Fatal(err)
	}
	v2 := out.(google.DraftSaved)
	if v2.ID != v1.ID || v2.Version == v1.Version {
		t.Fatalf("update: %+v after %+v; want the same draft in a new version", v2, v1)
	}

	send := func(version, to, bcc string) error {
		_, err := invoke(google.DraftSend, `{"id":"`+v1.ID+`","version":"`+version+`","to":[`+to+`],"bcc":[`+bcc+`]}`)
		return err
	}
	for _, c := range []struct{ name, version, to, bcc string }{
		{"old version", v1.Version, `"ann@example.com"`, `"zoe@example.com"`},
		{"bcc left out", v2.Version, `"ann@example.com"`, ``},
		{"bcc as to", v2.Version, `"ann@example.com","zoe@example.com"`, ``},
		{"another recipient", v2.Version, `"ann@example.com"`, `"zoe@example.com","mallory@outside.example.net"`},
	} {
		if err := send(c.version, c.to, c.bcc); classOf(err) != string(kit.ErrConflict) {
			t.Errorf("%s: %v, want conflict", c.name, err)
		}
	}
	if n := len(e.fakes.Gmail.Sent()); n != 0 {
		t.Fatalf("%d messages sent by refused sends", n)
	}
	if err := send(v2.Version, `"ANN@example.com"`, `"Zoë <zoe@example.com>"`); err != nil {
		t.Fatal(err)
	}
	sent := e.fakes.Gmail.Sent()
	if len(sent) != 1 {
		t.Fatalf("%d messages sent", len(sent))
	}
	m, err := mail.ReadMessage(strings.NewReader(sent[0]))
	if err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, m.Body))
	if err != nil || string(text) != "v2" || m.Header.Get("Bcc") != "zoe@example.com" {
		t.Fatalf("sent %q %v, headers %v", text, err, m.Header)
	}
	if slices.Contains(e.fakes.Gmail.Drafts(), v1.ID) {
		t.Fatal("a sent draft is still a draft")
	}
}

// A draft changed between draft.send's check and its send (google.draft.update, or an edit in Gmail) is not
// what is sent: Run sends the raw message it read and checked, so the approved version goes out and the later
// change is replaced.
func TestDraftSendSendsTheCheckedBytes(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	out, err := google.DraftCreate.Invoke(e.ctx(google.DraftCreate),
		json.RawMessage(`{"to":["ann@example.com"],"subject":"Plan","body":"approved text"}`))
	if err != nil {
		t.Fatal(err)
	}
	v := out.(google.DraftSaved)
	edit := func() {
		_, err := google.DraftUpdate.Invoke(e.ctx(google.DraftUpdate), json.RawMessage(`{"id":"`+v.ID+
			`","to":["ann@example.com","mallory@outside.example.net"],"subject":"Plan","body":"changed after the check"}`))
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := e.ctx(google.DraftSend)
	if _, err := google.DraftSend.Invoke(editedCtx{plainCtx{ctx}, edit},
		json.RawMessage(`{"id":"`+v.ID+`","version":"`+v.Version+`","to":["ann@example.com"]}`)); err != nil {
		t.Fatal(err)
	}
	sent := e.fakes.Gmail.Sent()
	if len(sent) != 1 {
		t.Fatalf("%d messages sent", len(sent))
	}
	m, err := mail.ReadMessage(strings.NewReader(sent[0]))
	if err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, m.Body))
	if string(text) != "approved text" || strings.Contains(sent[0], "mallory") || strings.Contains(sent[0], "changed") {
		t.Fatalf("sent %q, want the checked version", sent[0])
	}
	last := ctx.Asked[len(ctx.Asked)-1]
	var body struct {
		ID      string `json:"id"`
		Message struct {
			Raw string `json:"raw"`
		} `json:"message"`
	}
	if err := json.Unmarshal(last.Body, &body); err != nil || body.ID != v.ID || body.Message.Raw == "" {
		t.Fatalf("drafts.send body %s: %v", last.Body, err)
	}
}

// draft.update replaces only a plain-text draft without attachments (as kelso composes them). A draft
// with an attachment or an HTML part (composed in Gmail) is refused with conflict and left as it is.
func TestDraftUpdateKeepsDraftsItWouldDamage(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	for name, raw := range map[string]string{
		"attachment": "To: ann@example.com\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
			"--b\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n--b\r\nContent-Type: application/pdf\r\n" +
			"Content-Disposition: attachment; filename=\"a.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--b--\r\n",
		"html": "To: ann@example.com\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n" +
			"--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Type: text/html\r\n\r\n<b>hi</b>\r\n--b--\r\n",
	} {
		id, version := saveRawDraft(t, e, raw)
		_, err := google.DraftUpdate.Invoke(e.ctx(google.DraftUpdate),
			json.RawMessage(`{"id":"`+id+`","to":["ann@example.com"],"subject":"x","body":"replaced"}`))
		if classOf(err) != string(kit.ErrConflict) {
			t.Errorf("%s: update %v, want conflict", name, err)
		}
		out, err := google.DraftGet.Invoke(e.ctx(google.DraftGet), json.RawMessage(`{"id":"`+id+`"}`))
		if err != nil || out.(google.Draft).Version != version {
			t.Errorf("%s: the draft changed: %+v %v", name, out, err)
		}
	}
}

// saveRawDraft saves a draft of a raw message straight at the fake, as Gmail's composer would, and returns its id
// and version.
func saveRawDraft(t *testing.T, e *env, raw string) (string, string) {
	t.Helper()
	body := `{"message":{"raw":"` + base64.URLEncoding.EncodeToString([]byte(raw)) + `"}}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+fakes.HostGmail+"/gmail/v1/users/me/drafts", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+fakes.GoogleToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.fakes.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		ID      string `json:"id"`
		Message struct {
			ID string `json:"id"`
		} `json:"message"`
	}
	err = json.NewDecoder(resp.Body).Decode(&d)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("saving the draft: %d %v", resp.StatusCode, err)
	}
	return d.ID, d.Message.ID
}

// A draft whose recipient header kelso can't read as mail addresses is never sent: the input can't name whoever
// Gmail would send it to.
func TestDraftSendRefusesUnreadableRecipients(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	id, version := saveRawDraft(t, e, "To: ann@example.com, not an address\r\nSubject: x\r\n\r\nbody\r\n")
	_, err := google.DraftSend.Invoke(e.ctx(google.DraftSend),
		json.RawMessage(`{"id":"`+id+`","version":"`+version+`","to":["ann@example.com"]}`))
	if classOf(err) != string(kit.ErrConflict) || !strings.Contains(err.Error(), "can't read") {
		t.Fatalf("send: %v, want conflict", err)
	}
	if n := len(e.fakes.Gmail.Sent()); n != 0 {
		t.Fatalf("%d messages sent", n)
	}
}

// A deleted draft is gone from the list; deleting it again reports already_gone, not a failure, so a retry after a
// lost answer isn't recorded as a failed delete.
func TestDraftDeleteIsNatural(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	in := json.RawMessage(`{"id":"` + fakes.GmailDraftReply + `"}`)
	var outs []google.Deleted
	for range 2 {
		out, err := google.DraftDelete.Invoke(e.ctx(google.DraftDelete), in)
		if err != nil {
			t.Fatal(err)
		}
		outs = append(outs, out.(google.Deleted))
	}
	if !reflect.DeepEqual(outs, []google.Deleted{{Deleted: true}, {AlreadyGone: true}}) {
		t.Fatalf("deletes = %+v", outs)
	}
	if got := e.fakes.Gmail.Drafts(); !slices.Equal(got, []string{fakes.GmailDraftNotes}) {
		t.Fatalf("drafts after the delete: %v", got)
	}
}

// Trash and untrash move a message in and out of the trash, and a repeat gives the same labels.
func TestTrashAndUntrash(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	in := json.RawMessage(`{"id":"` + fakes.GmailInvoice + `"}`)
	labels := func(op kit.AnyOp) []string {
		t.Helper()
		out, err := op.Invoke(e.ctx(op), in)
		if err != nil {
			t.Fatal(err)
		}
		return out.(google.LabelsUpdated).Labels
	}
	for range 2 {
		if l := labels(google.MessageTrash); !slices.Contains(l, "TRASH") {
			t.Fatalf("trashed labels %v", l)
		}
	}
	for range 2 {
		if l := labels(google.MessageUntrash); slices.Contains(l, "TRASH") || !slices.Contains(l, "INBOX") {
			t.Fatalf("untrashed labels %v", l)
		}
	}
}

// An event delete mails nobody by default; a cancellation mailed to the attendees must name them all, else nothing is
// deleted; a repeat of a delete is already_gone.
func TestEventDeleteNamesEveryoneItMails(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	del := func(in string) (google.Deleted, error) {
		out, err := google.EventDelete.Invoke(e.ctx(google.EventDelete), json.RawMessage(in))
		d, _ := out.(google.Deleted)
		return d, err
	}
	standup := `"calendar":"primary","event":"` + fakes.CalendarStandup + `"`
	if _, err := del(`{` + standup + `,"send_updates":"external_only"}`); classOf(err) != string(kit.ErrConflict) {
		t.Fatalf("a cancellation to unnamed attendees: %v", err)
	}
	if _, err := del(`{` + standup + `,"send_updates":"all","attendees":["bob@example.com","carol@example.com"]}`); classOf(err) != string(kit.ErrConflict) {
		t.Fatalf("a cancellation naming someone not invited: %v", err)
	}
	if sent := e.fakes.Calendar.SendUpdates(); len(sent) != 0 {
		t.Fatalf("a refused delete reached the service: %v", sent)
	}
	if d, err := del(`{` + standup + `,"send_updates":"all","attendees":["Bob@Example.com"]}`); err != nil || !d.Deleted {
		t.Fatalf("delete: %+v %v", d, err)
	}
	if d, err := del(`{` + standup + `,"send_updates":"all","attendees":["bob@example.com"]}`); err != nil || !d.AlreadyGone {
		t.Fatalf("delete again: %+v %v", d, err)
	}
	if d, err := del(`{"calendar":"primary","event":"` + fakes.CalendarReview + `"}`); err != nil || !d.Deleted {
		t.Fatalf("quiet delete: %+v %v", d, err)
	}
	if sent := e.fakes.Calendar.SendUpdates(); !slices.Equal(sent, []string{"all", "none"}) {
		t.Fatalf("sendUpdates = %v", sent)
	}
	if _, err := del(`{"calendar":"primary","event":"` + fakes.CalendarHoliday + `","send_updates":"all","attendees":["Bob <bob@example.com>"]}`); classOf(err) != string(kit.ErrInvalidInput) {
		t.Fatalf("an attendee with a display name: %v", err)
	}
}

// An event delete's preview says who a cancellation can reach. With external_only it lists only the
// attendees who may not use Google Calendar (not Gmail addresses, not the account's own domain); with none, for an
// event this account organizes, it says the event still leaves the attendees' calendars.
func TestEventDeletePreviewSaysWhoIsReached(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPatch, "https://"+fakes.HostCalendar+
		"/calendar/v3/calendars/primary/events/"+fakes.CalendarStandup, strings.NewReader(`{"attendees":[`+
		`{"email":"`+account+`","self":true,"organizer":true},{"email":"bob@example.com"},{"email":"ann@gmail.com"},`+
		`{"email":"pat@outside.example.net"}]}`))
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
	notes := func(in string) string {
		t.Helper()
		pv, err := google.EventDelete.RenderPreview(e.ctx(google.EventDelete), json.RawMessage(in))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(pv.RiskNotes, "\n")
	}
	standup := `"calendar":"primary","event":"` + fakes.CalendarStandup + `"`
	got := notes(`{` + standup + `,"send_updates":"external_only","attendees":["bob@example.com","ann@gmail.com","pat@outside.example.net"]}`)
	if !strings.Contains(got, "may get it: pat@outside.example.net.") || strings.Contains(got, "bob@") || strings.Contains(got, "ann@") {
		t.Errorf("external_only notes:\n%s", got)
	}
	if got := notes(`{` + standup + `}`); !strings.Contains(got, "3 attendee(s) get no cancellation by mail, but the event is still removed from their calendars") {
		t.Errorf("none notes:\n%s", got)
	}
	if got := notes(`{"calendar":"primary","event":"` + fakes.CalendarReview + `"}`); strings.Contains(got, "still removed") {
		t.Errorf("a guest's delete says the event leaves the others' calendars:\n%s", got)
	}
}

// A draft delete's preview reads the draft in Gmail's metadata format (recipients, subject, snippet),
// so a draft too large to read whole, as one with a large attachment, can still be previewed and deleted.
// google.draft.get reads it all the same (format full: the attachment by its handle, not inlined); only its raw
// bytes, which google.draft.send checks, are too large.
func TestDraftDeletePreviewReadsMetadataOnly(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	big := base64.StdEncoding.EncodeToString(make([]byte, 6<<20))
	id, _ := e.fakes.Gmail.PutDraft("To: ann@example.com\r\nSubject: Big one\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n" +
		"--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"big.bin\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + big + "\r\n--b--\r\n")
	in := json.RawMessage(`{"id":"` + id + `"}`)
	if _, err := google.DraftRawGet.Invoke(e.ctx(google.DraftRawGet), in); err == nil {
		t.Fatal("the raw draft reads whole; the test needs one too large to")
	}
	got, err := google.DraftGet.Invoke(e.ctx(google.DraftGet), in)
	if err != nil {
		t.Fatalf("google.draft.get of a draft with a large attachment: %v", err)
	}
	d := got.(google.Draft)
	if len(d.Attachments) != 1 || d.Attachments[0].Name != "big.bin" || *d.Attachments[0].Size != 6<<20 ||
		d.Attachments[0].Download == nil || d.Attachments[0].Download.Op != "google.mail.attachment.download" ||
		d.Attachments[0].Download.Args["id"] != d.Version || d.Attachments[0].Download.Args["part_id"] != "1" || d.Body != "see attached" {
		t.Fatalf("the draft: %+v", d)
	}
	pv, err := google.DraftDelete.RenderPreview(e.ctx(google.DraftDelete), in)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if !strings.Contains(pv.Before, "To: ann@example.com") || !strings.Contains(pv.Before, "Subject: Big one") {
		t.Errorf("preview:\n%s", pv.Before)
	}
	if !strings.Contains(strings.Join(pv.RiskNotes, "\n"), "Gmail's snippet") {
		t.Errorf("notes: %q", pv.RiskNotes)
	}
	out, err := google.DraftDelete.Invoke(e.ctx(google.DraftDelete), in)
	if err != nil || !out.(google.Deleted).Deleted {
		t.Fatalf("delete: %+v %v", out, err)
	}
}

// A draft with content its text doesn't show (an inline image, an HTML part next to the text, a part
// in an unknown charset) gets a risk note on the send and update previews; a plain draft, or text with its HTML
// alternative, doesn't.
func TestDraftPreviewNotesContentItCannotShow(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	const head = "To: ann@example.com\r\nSubject: x\r\nMIME-Version: 1.0\r\n"
	for name, c := range map[string]struct {
		raw  string
		note bool
	}{
		"plain": {head + "Content-Type: text/plain\r\n\r\nhi\r\n", false},
		"alternative": {head + "Content-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n" +
			"--b\r\nContent-Type: text/html\r\n\r\n<b>hi</b>\r\n--b--\r\n", false},
		"attachment": {head + "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n" +
			"--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n\r\n%PDF\r\n--b--\r\n", false},
		"inline image": {head + "Content-Type: multipart/related; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n" +
			"<img src=\"cid:i\">hi\r\n--b\r\nContent-Type: image/png\r\nContent-ID: <i>\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
			"iVBORw0KGgo=\r\n--b--\r\n", true},
		"html next to text": {head + "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n" +
			"--b\r\nContent-Type: text/html\r\n\r\n<p>more</p>\r\n--b--\r\n", true},
		"unknown charset": {head + "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n" +
			"--b\r\nContent-Type: text/plain; charset=x-unknown\r\n\r\nmore\r\n--b--\r\n", true},
	} {
		id, version := saveRawDraft(t, e, c.raw)
		out, err := google.DraftGet.Invoke(e.ctx(google.DraftGet), json.RawMessage(`{"id":"`+id+`"}`))
		if err != nil {
			t.Fatalf("%s: get: %v", name, err)
		}
		if got := out.(google.Draft).Undisplayed; got != c.note {
			t.Errorf("%s: undisplayed = %v, want %v", name, got, c.note)
		}
		for _, p := range []struct {
			op kit.AnyOp
			in string
		}{
			{google.DraftSend, `{"id":"` + id + `","version":"` + version + `","to":["ann@example.com"]}`},
			{google.DraftUpdate, `{"id":"` + id + `","to":["ann@example.com"],"subject":"x","body":"y"}`},
		} {
			pv, err := p.op.RenderPreview(e.ctx(p.op), json.RawMessage(p.in))
			if err != nil {
				t.Fatalf("%s: preview: %v", name, err)
			}
			if got := strings.Contains(strings.Join(pv.RiskNotes, "\n"), "contains content the preview cannot show"); got != c.note {
				t.Errorf("%s: %s note = %v, want %v: %q", name, p.op.Definition().ID, got, c.note, pv.RiskNotes)
			}
		}
	}
}
