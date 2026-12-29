package google_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

// datedMessage is a thread message Gmail received at ms (internalDate).
func datedMessage(id string, ms int64, headers ...string) string {
	m := headerMessage(id, headers...)
	return strings.Replace(m, `"threadId":"t1",`, `"threadId":"t1","internalDate":"`+strconv.FormatInt(ms, 10)+`",`, 1)
}

// total is a truncated count, -1 when the field isn't named and -2 when it is named without a count.
func total(t kit.Truncated, field string) int {
	n, ok := t[field]
	switch {
	case !ok:
		return -1
	case n == nil:
		return -2
	}
	return *n
}

// A thread longer than a page shows its newest messages first, oldest first within the page, and the cursor reads
// back to the older ones until the thread is whole; total is the thread's count on every page. Gmail answers the
// thread in any order: the pages follow when Gmail received each message.
func TestThreadPagesFromTheNewest(t *testing.T) {
	const n = 8
	var msgs []string
	for _, i := range []int{3, 0, 7, 5, 1, 6, 2, 4} { // m<i> received at i: Gmail's order isn't the thread's
		msgs = append(msgs, datedMessage("m"+strconv.Itoa(i), 1_000_000+int64(i), "Subject", "s"))
	}
	b, _ := hostile(t, func(*http.Request) (int, string) {
		return 200, `{"id":"t1","messages":[` + strings.Join(msgs, ",") + `]}`
	})
	page := func(cfg map[string]string, in string) google.Thread {
		t.Helper()
		out, err := run(t, b, google.ThreadGet, cfg, in)
		if err != nil {
			t.Fatal(err)
		}
		return out.(google.Thread)
	}
	ids := func(th google.Thread) []string {
		var out []string
		for _, m := range th.Items {
			out = append(out, m.ID)
		}
		return out
	}
	small := map[string]string{"max_items": "3"}
	first := page(small, `{"id":"t1"}`)
	if got := ids(first); !slices.Equal(got, []string{"m5", "m6", "m7"}) || first.Complete || first.Next == "" || first.Total != n {
		t.Fatalf("first page %v complete %v next %q total %d: want the newest three, oldest first", got, first.Complete, first.Next, first.Total)
	}
	var all []string
	in := `{"id":"t1"}`
	for range n {
		th := page(small, in)
		all = append(ids(th), all...)
		if th.Total != n {
			t.Errorf("total %d on a later page", th.Total)
		}
		if th.Next == "" {
			if !th.Complete {
				t.Errorf("last page not complete")
			}
			break
		}
		in = `{"id":"t1","cursor":` + strconv.Quote(th.Next) + `}`
	}
	if want := []string{"m0", "m1", "m2", "m3", "m4", "m5", "m6", "m7"}; !slices.Equal(all, want) {
		t.Errorf("pages %v, want %v", all, want)
	}
	// A limit below max_items pages by it; one above is max_items.
	if got := ids(page(small, `{"id":"t1","limit":2}`)); !slices.Equal(got, []string{"m6", "m7"}) {
		t.Errorf("limit 2: %v", got)
	}
	if got := ids(page(small, `{"id":"t1","limit":50}`)); len(got) != 3 {
		t.Errorf("limit 50 at max_items 3: %v", got)
	}
	// The whole thread fits the default: one complete page, no cursor.
	if th := page(nil, `{"id":"t1"}`); len(th.Items) != n || !th.Complete || th.Next != "" || th.Total != n {
		t.Errorf("default: %d items, complete %v, next %q", len(th.Items), th.Complete, th.Next)
	}
}

// A thread message whose id isn't one is left out and counted (omitted, withheld) on the first page only, and isn't
// part of total.
func TestThreadWithholdsBadIDs(t *testing.T) {
	b, _ := hostile(t, func(*http.Request) (int, string) {
		return 200, `{"id":"t1","messages":[` + datedMessage("m1", 1, "Subject", "s") + `,` + datedMessage("../x", 2, "Subject", "s") + `,` +
			datedMessage("m3", 3, "Subject", "s") + `]}`
	})
	out, err := run(t, b, google.ThreadGet, map[string]string{"max_items": "1"}, `{"id":"t1"}`)
	if err != nil {
		t.Fatal(err)
	}
	th := out.(google.Thread)
	if len(th.Items) != 1 || th.Items[0].ID != "m3" || th.Omitted != 1 || !slices.Equal(th.Incomplete, kit.Incomplete{kit.IncompleteWithheld}) || th.Total != 2 || th.Next == "" {
		t.Fatalf("first page %+v", th)
	}
	out, err = run(t, b, google.ThreadGet, map[string]string{"max_items": "1"}, `{"id":"t1","cursor":`+strconv.Quote(th.Next)+`}`)
	if err != nil {
		t.Fatal(err)
	}
	if th := out.(google.Thread); len(th.Items) != 1 || th.Items[0].ID != "m1" || th.Omitted != 0 || !th.Complete {
		t.Fatalf("second page %+v", th)
	}
}

// What a setting cuts in a summary is named in truncated with the header's count: recipients past max_recipients,
// references past max_items. A whole summary has no truncated.
func TestSummaryTruncated(t *testing.T) {
	var refs []string
	for i := range 7 {
		refs = append(refs, "<r"+strconv.Itoa(i)+"@example.org>")
	}
	msg := datedMessage("m1", 1, "To", strings.Join(addresses(5), ", "), "Cc", strings.Join(addresses(2), ", "),
		"References", strings.Join(refs, " "), "Subject", "s")
	b, _ := hostile(t, func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, "/messages") {
			return 200, `{"messages":[{"id":"m1"}]}`
		}
		return 200, msg
	})
	out, err := run(t, b, google.MessageList, map[string]string{"max_recipients": "3", "max_items": "4"}, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	s := out.(kit.Page[google.MessageSummary]).Items[0]
	if len(s.To) != 3 || total(s.Truncated, "to") != 5 || total(s.Truncated, "cc") != -1 ||
		len(s.References) != 4 || total(s.Truncated, "references") != 7 {
		t.Errorf("summary %d to, %d references, truncated %v", len(s.To), len(s.References), s.Truncated)
	}
	out, err = run(t, b, google.MessageList, nil, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if s := out.(kit.Page[google.MessageSummary]).Items[0]; s.Truncated != nil {
		t.Errorf("whole summary truncated %v", s.Truncated)
	}
	b2, _ := json.Marshal(s)
	if !strings.Contains(string(b2), `"truncated":{"references":7,"to":5}`) {
		t.Errorf("wire form %s", b2)
	}
}

// A history record's messages past max_items are counted in the record's truncated.
func TestHistoryRecordTruncated(t *testing.T) {
	var added []string
	for i := range 5 {
		added = append(added, `{"message":{"id":"m`+strconv.Itoa(i)+`","threadId":"t1","labelIds":["INBOX"]}}`)
	}
	b, _ := hostile(t, func(*http.Request) (int, string) {
		return 200, `{"historyId":"9","history":[{"id":"8","messagesAdded":[` + strings.Join(added, ",") + `]}]}`
	})
	out, err := run(t, b, google.HistoryList, map[string]string{"max_items": "2"}, `{"start_history_id":"1"}`)
	if err != nil {
		t.Fatal(err)
	}
	rec := out.(google.HistoryPage).Items[0]
	if len(rec.Messages) != 2 || total(rec.Truncated, "messages") != 5 {
		t.Errorf("record %d messages, truncated %v", len(rec.Messages), rec.Truncated)
	}
}

// google.message.get names the links and attachments past their fixed bounds (100 each) with their counts, and a
// body cut at max_body_chars with its length in characters (120 words "x" and the spaces between them).
func TestMessageGetTruncated(t *testing.T) {
	var html strings.Builder
	for i := range 120 {
		html.WriteString(`<a href="https://example.org/` + strconv.Itoa(i) + `">x</a> `)
	}
	var parts []string
	parts = append(parts, `{"partId":"0","mimeType":"text/html","body":{"data":"`+base64.URLEncoding.EncodeToString([]byte(html.String()))+`"}}`)
	for i := range 103 {
		parts = append(parts, `{"partId":"`+strconv.Itoa(i+1)+`","mimeType":"application/pdf","filename":"f`+strconv.Itoa(i)+`.pdf","body":{"attachmentId":"a`+strconv.Itoa(i)+`","size":10}}`)
	}
	b, _ := hostile(t, func(*http.Request) (int, string) {
		return 200, `{"id":"m1","threadId":"t1","payload":{"mimeType":"multipart/mixed","headers":[],"parts":[` + strings.Join(parts, ",") + `]}}`
	})
	out, err := run(t, b, google.MessageGet, map[string]string{"max_body_chars": "10"}, `{"id":"m1"}`)
	if err != nil {
		t.Fatal(err)
	}
	m := out.(google.Message)
	if len(m.Links) != 100 || total(m.Truncated, "links") != 120 || len(m.Attachments) != 100 ||
		total(m.Truncated, "attachments") != 103 || len([]rune(m.Body)) != 10 || total(m.Truncated, "body") != 239 {
		t.Errorf("%d links, %d attachments, body %q: links %d attachments %d body %d", len(m.Links), len(m.Attachments), m.Body, total(m.Truncated, "links"), total(m.Truncated, "attachments"), total(m.Truncated, "body"))
	}
}

// An event read names attendees past max_attendees and recurrence lines past 10 with their counts.
func TestEventTruncated(t *testing.T) {
	var att, rec []string
	for i := range 4 {
		att = append(att, `{"email":"a`+strconv.Itoa(i)+`@example.org","responseStatus":"accepted"}`)
	}
	for i := range 12 {
		rec = append(rec, strconv.Quote("EXDATE:2026010"+strconv.Itoa(i%10)+"T090000Z"))
	}
	b, _ := hostile(t, func(*http.Request) (int, string) {
		return 200, `{"id":"e1","status":"confirmed","summary":"s","attendees":[` + strings.Join(att, ",") +
			`],"recurrence":[` + strings.Join(rec, ",") + `]}`
	})
	out, err := run(t, b, google.EventGet, map[string]string{"max_attendees": "3"}, `{"calendar":"primary","event":"e1","fields":"full"}`)
	if err != nil {
		t.Fatal(err)
	}
	e := out.(google.Event)
	if len(e.Attendees) != 3 || total(e.Truncated, "attendees") != 4 || len(e.Recurrence) != 10 || total(e.Truncated, "recurrence") != 12 {
		t.Errorf("%d attendees, %d recurrence lines: truncated %v", len(e.Attendees), len(e.Recurrence), e.Truncated)
	}
}

// google.draft.send's preview counts every attachment the draft sends, not the 100 the read lists.
func TestDraftSendNotesEveryAttachment(t *testing.T) {
	var b strings.Builder
	b.WriteString("To: ann@example.com\r\nSubject: many\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n")
	for i := range 103 {
		b.WriteString("--B\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=f" + strconv.Itoa(i) + ".pdf\r\n\r\nx\r\n")
	}
	b.WriteString("--B--\r\n")
	raw := base64.URLEncoding.EncodeToString([]byte(b.String()))
	be, _ := hostile(t, func(*http.Request) (int, string) {
		return 200, `{"id":"d1","message":{"id":"md1","threadId":"t1","raw":"` + raw + `"}}`
	})
	m := loadManifest(t)
	ctx := conformance.NewCtx(t.Context(), m, manifestOp(t, m, google.DraftSend.ID), conn, be, fakeNow)
	ctx.Ops = google.Connector().Ops
	pv, err := google.DraftSend.RenderPreview(ctx, json.RawMessage(`{"id":"d1","version":"md1","to":["ann@example.com"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if notes := strings.Join(pv.RiskNotes, "\n"); !strings.Contains(notes, "The draft's 103 attachment(s) are sent with it") {
		t.Errorf("notes: %s", notes)
	}
}

// google.draft.send's preview names whatever else it shows cut short: a subject past max_body_chars, with its length.
func TestDraftSendNotesCutSubject(t *testing.T) {
	subject := strings.Repeat("s", 50)
	raw := base64.URLEncoding.EncodeToString([]byte("To: ann@example.com\r\nSubject: " + subject + "\r\n\r\nhi\r\n"))
	be, _ := hostile(t, func(*http.Request) (int, string) {
		return 200, `{"id":"d1","message":{"id":"md1","threadId":"t1","raw":"` + raw + `"}}`
	})
	m := loadManifest(t)
	notes := func(cfg map[string]string) string {
		c := conn
		c.Config = cfg
		ctx := conformance.NewCtx(t.Context(), m, manifestOp(t, m, google.DraftSend.ID), c, be, fakeNow)
		ctx.Ops = google.Connector().Ops
		pv, err := google.DraftSend.RenderPreview(ctx, json.RawMessage(`{"id":"d1","version":"md1","to":["ann@example.com"]}`))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(pv.RiskNotes, "\n")
	}
	if got := notes(map[string]string{"max_body_chars": "30"}); !strings.Contains(got, "cut short; the draft is sent whole: subject (50 in all).") {
		t.Errorf("cut subject: %s", got)
	}
	if got := notes(nil); strings.Contains(got, "cut short") {
		t.Errorf("whole subject: %s", got)
	}
}
