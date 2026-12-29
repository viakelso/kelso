package filter_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
	"viakelso.com/kelso/screen/markers"
	"viakelso.com/kelso/screen/normalize"
)

// Raw Gmail responses: the gateway screens a raw call's output {status, content_type, body} with
// every string through the detectors (AllStrings), the manifest's item map moved under "body" and Gmail's encoded fields
// (google 1.7.0 raw.encoded, raw.content). These maps are the ones the pipeline builds for those requests.

var gmailEncoded = []manifest.EncodedField{{Key: "data", Encoding: manifest.EncodingBase64URL},
	{Key: "raw", Encoding: manifest.EncodingBase64URL}}

func rawMailItem(path string) *manifest.ItemMap {
	return &manifest.ItemMap{Path: path, Sender: "payload.headers[name=From].value",
		Subject: "payload.headers[name=Subject].value", Headers: "payload.headers",
		Keep: []string{"labelIds", "internalDate"}, Fields: map[string]string{"snippet": "snippet", "payload": "payload", "raw": "raw"}}
}

func rawMessageMap() screen.FieldMap {
	return screen.FieldMap{AllStrings: true, Item: rawMailItem("body"), Scope: map[string]string{"labels": "labelIds"},
		Encoded: gmailEncoded}
}

func rawThreadMap() screen.FieldMap {
	return screen.FieldMap{AllStrings: true, Item: rawMailItem("body.messages[*]"),
		Scope: map[string]string{"labels": "labelIds"}, Encoded: gmailEncoded}
}

// rawOut is a raw call's output for a Gmail JSON body.
func rawOut(t *testing.T, body any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"status": 200, "content_type": "application/json; charset=UTF-8", "body": body})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// everyText is the output and every encoded string in it decoded, as a reader could decode it: base64url values,
// and the MIME of a raw message (its base64 and quoted-printable parts) as the normaliser decodes it.
func everyText(t *testing.T, out []byte) string {
	t.Helper()
	var root any
	if err := json.Unmarshal(out, &root); err != nil {
		t.Fatal(err)
	}
	texts := []string{string(out)}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		case string:
			if b, err := base64.URLEncoding.WithPadding(base64.NoPadding).DecodeString(strings.TrimRight(x, "=")); err == nil {
				texts = append(texts, string(b), normalize.DecodeMIME(string(b)).S)
			}
		}
	}
	walk(root)
	return strings.Join(texts, "\n")
}

func noneOf(t *testing.T, what string, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("%s: %q survived", what, s)
		}
	}
}

func rawBody(t *testing.T, r filter.Result) map[string]any {
	t.Helper()
	b, _ := decode(t, r.Response.JSON)["body"].(map[string]any)
	if b == nil {
		t.Fatalf("no body: %s", r.Response.JSON)
	}
	return b
}

func b64(s string) string { return base64.URLEncoding.EncodeToString([]byte(s)) }

func unb64(t *testing.T, s string) string {
	t.Helper()
	b, err := base64.URLEncoding.WithPadding(base64.NoPadding).DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		t.Fatalf("not base64url: %q", s)
	}
	return string(b)
}

// An OTP mail read raw in format full or raw: the code never passes, decoded or not, and a sign-in mail is dropped
// whole (its id, thread id and labels kept), as google.message.get drops it.
func TestRawGmailOTPMail(t *testing.T) {
	for _, format := range []string{"full", "raw"} {
		for _, m := range fakes.GmailFixtures {
			if len(m.Expect.OTPs) == 0 && len(m.Expect.AuthLinks) == 0 {
				continue
			}
			t.Run(format+"/"+m.ID, func(t *testing.T) {
				r := run(t, gmailConn(), "http.raw", rawMessageMap(), rawOut(t, m.Wire(format)))
				for _, sink := range [][]byte{r.Response.JSON, r.Log} {
					all := everyText(t, sink)
					noneOf(t, m.ID, all, m.Expect.OTPs...)
					noneOf(t, m.ID, all, m.Expect.AuthLinks...)
				}
				b := rawBody(t, r)
				if b["id"] != m.ID || b["threadId"] != m.ThreadID() {
					t.Errorf("ids not kept: %v", b)
				}
				if m.Expect.AuthMail {
					droppedWhole(t, m, rawBody(t, r), everyText(t, r.Response.JSON))
				}
				for _, keep := range m.Expect.MustKeep {
					if !strings.Contains(everyText(t, r.Response.JSON), keep) {
						t.Errorf("%q was removed", keep)
					}
				}
			})
		}
	}
}

// droppedWhole checks a removed auth mail: none of its body is left, decoded or not, only markers stand where its
// text was, and its labels are kept.
func droppedWhole(t *testing.T, m fakes.GmailMessage, b map[string]any, all string) {
	t.Helper()
	for _, line := range strings.Split(m.Body, "\n") {
		if words := strings.Fields(line); len(words) >= 4 && strings.Contains(all, strings.Join(words[:4], " ")) {
			t.Errorf("auth mail body survived: %q", line)
		}
	}
	if p, ok := b["payload"].(map[string]any); ok && (p["body"] != nil || p["parts"] != nil) {
		t.Errorf("auth mail payload kept: %v", p)
	}
	for _, k := range []string{"raw", "snippet"} {
		if v, ok := b[k].(string); ok && !strings.HasPrefix(v, "[kelso:") {
			t.Errorf("auth mail %s kept: %q", k, v)
		}
	}
	if l, _ := b["labelIds"].([]any); len(l) == 0 {
		t.Errorf("labels not kept: %v", b)
	}
}

// A mail that isn't auth mail keeps its text: the part is decoded, the code span removed, and the part given back
// base64url with the marker inside.
func TestRawGmailPartReencoded(t *testing.T) {
	m, _ := fakes.GmailFixture(fakes.GmailForwardedCode)
	r := run(t, gmailConn(), "http.raw", rawMessageMap(), rawOut(t, m.Wire("full")))
	p := rawBody(t, r)["payload"].(map[string]any)
	data, _ := p["body"].(map[string]any)["data"].(string)
	text := unb64(t, data)
	if strings.Contains(text, "551204") || !strings.Contains(text, "can you check the dashboard") ||
		!strings.Contains(text, "[kelso:removed otp]") {
		t.Fatalf("part: %q", text)
	}
	if !strings.Contains(r.Screening.Note, "kelso:") {
		t.Errorf("no note: %+v", r.Screening)
	}
	// A plain mail passes byte for byte, encoded as it came.
	plain, _ := fakes.GmailFixture(fakes.GmailPlain)
	r = run(t, gmailConn(), "http.raw", rawMessageMap(), rawOut(t, plain.Wire("full")))
	got := rawBody(t, r)["payload"].(map[string]any)["body"].(map[string]any)["data"]
	if got != plain.Wire("full")["payload"].(map[string]any)["body"].(map[string]any)["data"] {
		t.Errorf("plain part changed: %v", got)
	}
}

// A thread read raw: each message is an item, so the sign-in mail goes whole and the colleague's keeps its text.
func TestRawGmailThread(t *testing.T) {
	signIn, _ := fakes.GmailFixture(fakes.GmailSignInCode)
	plain, _ := fakes.GmailFixture(fakes.GmailPlain)
	thread := map[string]any{"id": "t1", "messages": []any{signIn.Wire("full"), plain.Wire("full")}}
	r := run(t, gmailConn(), "http.raw", rawThreadMap(), rawOut(t, thread))
	all := everyText(t, r.Response.JSON)
	noneOf(t, "thread", all, "482913", "expires in 10 minutes")
	if !strings.Contains(all, "Meeting room 4021") {
		t.Errorf("the plain message lost its text: %s", all)
	}
	msgs := rawBody(t, r)["messages"].([]any)
	droppedWhole(t, signIn, msgs[0].(map[string]any), all)
	if p, _ := msgs[1].(map[string]any)["payload"].(map[string]any); p == nil || p["body"] == nil {
		t.Errorf("the plain message's payload: %v", msgs[1])
	}
}

// An attachment read raw: text is decoded and screened; what isn't text (an image, a PDF, a value that isn't
// base64url) is withheld under the mailbox lock and passes, listed as unscreened, where no lock applies.
func TestRawGmailAttachment(t *testing.T) {
	att := func(data string) []byte {
		return rawOut(t, map[string]any{"attachmentId": "a1", "size": 10, "data": data})
	}
	fm := screen.FieldMap{AllStrings: true, Encoded: gmailEncoded}

	r := run(t, gmailConn(), "http.raw", fm, att(b64("Your verification code is 482913. It expires soon.")))
	text := unb64(t, rawBody(t, r)["data"].(string))
	if strings.Contains(text, "482913") || !strings.Contains(text, "It expires soon") {
		t.Fatalf("text attachment: %q", text)
	}

	png := string([]byte{0x89, 'P', 'N', 'G', 0, 0, 0xff, 0xfe, 'x'})
	for name, data := range map[string]string{"binary": b64(png), "not base64": "%%%not-base64%%%"} {
		r = run(t, gmailConn(), "http.raw", fm, att(data))
		if got := rawBody(t, r)["data"]; got != markers.Unreadable {
			t.Errorf("%s under the lock: %v", name, got)
		}
		if len(r.Screening.Unscreened) != 1 || r.Screening.Unscreened[0] != "body.data" {
			t.Errorf("%s: unscreened %v", name, r.Screening.Unscreened)
		}
		noLock := gmailConn()
		noLock.Locks = nil
		r = run(t, noLock, "http.raw", fm, att(data))
		if got := rawBody(t, r)["data"]; got != data {
			t.Errorf("%s without a lock: %v", name, got)
		}
		if len(r.Screening.Unscreened) != 1 || r.Screening.Unscreened[0] != "body.data" {
			t.Errorf("%s without a lock: unscreened %v", name, r.Screening.Unscreened)
		}
	}
}

// Every string of a raw response runs through the detectors, whatever its length: a code in a short snippet is
// removed, and an id keeps its bytes.
func TestRawShortStringsScreened(t *testing.T) {
	out := rawOut(t, map[string]any{"id": "m1", "snippet": "Your code is 482913"})
	r := run(t, gmailConn(), "http.raw", screen.FieldMap{AllStrings: true}, out)
	if strings.Contains(string(r.Response.JSON), "482913") || rawBody(t, r)["id"] != "m1" {
		t.Fatalf("short snippet: %s", r.Response.JSON)
	}
	// Without AllStrings (a typed op's map that doesn't name the field) the short snippet isn't screened: the raw
	// tier needs the flag.
	r = run(t, gmailConn(), "http.raw", screen.FieldMap{}, out)
	if !strings.Contains(string(r.Response.JSON), "482913") {
		t.Fatalf("without AllStrings: %s", r.Response.JSON)
	}
}

// A raw binary body the files rules let through (body_base64, which the gateway declares encoded): withheld under
// the mailbox lock, passed and listed unscreened elsewhere; one that decodes to text is screened.
func TestRawBinaryBodyUnderLock(t *testing.T) {
	fm := screen.FieldMap{AllStrings: true, Encoded: []manifest.EncodedField{{Key: "body_base64", Encoding: manifest.EncodingBase64}}}
	bin := base64.StdEncoding.EncodeToString([]byte{0x89, 'P', 'N', 'G', 0, 0, 0xff, 0xfe})
	out, _ := json.Marshal(map[string]any{"status": 200, "content_type": "image/png", "body": nil, "body_base64": bin, "bytes": 8})
	r := run(t, gmailConn(), "http.raw", fm, out)
	if got := decode(t, r.Response.JSON)["body_base64"]; got != markers.Unreadable {
		t.Fatalf("under the lock: %v", got)
	}
	noLock := gmailConn()
	noLock.Locks = nil
	r = run(t, noLock, "http.raw", fm, out)
	if got := decode(t, r.Response.JSON)["body_base64"]; got != bin || len(r.Screening.Unscreened) != 1 {
		t.Fatalf("without a lock: %v %v", got, r.Screening.Unscreened)
	}
	text := base64.StdEncoding.EncodeToString([]byte("Your verification code is 482913\x07"))
	out, _ = json.Marshal(map[string]any{"status": 200, "body": nil, "body_base64": text, "bytes": 34})
	r = run(t, gmailConn(), "http.raw", fm, out)
	got, _ := base64.StdEncoding.DecodeString(decode(t, r.Response.JSON)["body_base64"].(string))
	if strings.Contains(string(got), "482913") || !strings.Contains(string(got), "[kelso:removed otp]") {
		t.Fatalf("text: %q", got)
	}
}

// Raw Gmail reads that leave out the headers (format=minimal, fields= without payload.headers, a thread list's
// snippets) can't be classified as auth mail: under the mailbox lock each such item is withheld whole, its ids kept
// and its path listed as unscreened; without a lock it passes with the detectors' spans removed. A message whose
// headers are there is classified as before.
func TestRawGmailUnclassifiableUnderLock(t *testing.T) {
	signIn, _ := fakes.GmailFixture(fakes.GmailSignInCode)
	plain, _ := fakes.GmailFixture(fakes.GmailPlain)
	snippet := "Your Example sign-in code expires in 10 minutes"
	minimal := map[string]any{"id": "m1", "threadId": "t1", "labelIds": []any{"INBOX"}, "snippet": snippet,
		"sizeEstimate": 1200}
	fieldsOnly := map[string]any{"id": "m2", "snippet": snippet}
	threadList := screen.FieldMap{AllStrings: true, Encoded: gmailEncoded,
		Item: &manifest.ItemMap{Path: "body.threads[*]", Sender: "payload.headers[name=From].value",
			Subject: "payload.headers[name=Subject].value", Fields: map[string]string{"snippet": "snippet"}}}
	threads := map[string]any{"threads": []any{
		map[string]any{"id": "t1", "snippet": snippet, "historyId": "9"},
		map[string]any{"id": "t2", "snippet": "Lunch on Friday?", "historyId": "8"}}}

	withheld := func(t *testing.T, name string, r filter.Result, item map[string]any, ids ...string) {
		t.Helper()
		all := everyText(t, r.Response.JSON)
		noneOf(t, name, all, "sign-in code expires", "Lunch on Friday")
		for _, id := range ids {
			if item[id] == nil {
				t.Errorf("%s: %s not kept: %v", name, id, item)
			}
		}
		if s, _ := item["snippet"].(string); s != markers.Unclassified {
			t.Errorf("%s: snippet = %q, want the unclassified marker", name, s)
		}
		if len(r.Screening.Unscreened) == 0 {
			t.Errorf("%s: no unscreened path: %+v", name, r.Screening)
		}
	}
	r := run(t, gmailConn(), "http.raw", rawMessageMap(), rawOut(t, minimal))
	withheld(t, "format=minimal", r, rawBody(t, r), "id", "threadId", "labelIds")
	r = run(t, gmailConn(), "http.raw", rawMessageMap(), rawOut(t, fieldsOnly))
	withheld(t, "fields selection", r, rawBody(t, r), "id")
	r = run(t, gmailConn(), "http.raw", threadList, rawOut(t, threads))
	for i, th := range rawBody(t, r)["threads"].([]any) {
		withheld(t, "thread list "+string(rune('0'+i)), r, th.(map[string]any), "id")
	}

	// No lock: the item passes, screened by the detectors only.
	open := gmailConn()
	open.Locks = nil
	r = run(t, open, "http.raw", threadList, rawOut(t, threads))
	if all := everyText(t, r.Response.JSON); !strings.Contains(all, "Lunch on Friday") || !strings.Contains(all, "expires in 10 minutes") {
		t.Errorf("without a lock the thread list lost its text: %s", all)
	}
	// A lock on another mailbox doesn't reach it either.
	other := gmailConn()
	other.Locks[0].Scope = map[string]string{"mailbox": "other@example.com"}
	r = run(t, other, "http.raw", rawMessageMap(), rawOut(t, fieldsOnly))
	if !strings.Contains(everyText(t, r.Response.JSON), "expires in 10 minutes") {
		t.Errorf("a lock on another mailbox withheld the message: %s", r.Response.JSON)
	}

	// Headers present: classified as before (the sign-in mail dropped whole, the plain one kept).
	r = run(t, gmailConn(), "http.raw", rawMessageMap(), rawOut(t, signIn.Wire("full")))
	droppedWhole(t, signIn, rawBody(t, r), everyText(t, r.Response.JSON))
	r = run(t, gmailConn(), "http.raw", rawMessageMap(), rawOut(t, plain.Wire("full")))
	if !strings.Contains(everyText(t, r.Response.JSON), "Meeting room 4021") {
		t.Errorf("the plain message lost its text: %s", r.Response.JSON)
	}
	// A raw message names its sender and subject in its own MIME header block: classified, not withheld.
	r = run(t, gmailConn(), "http.raw", rawMessageMap(), rawOut(t, plain.Wire("raw")))
	if !strings.Contains(everyText(t, r.Response.JSON), "Meeting room 4021") {
		t.Errorf("the plain raw message was withheld: %s", r.Response.JSON)
	}
}
