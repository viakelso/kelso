package google_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// These tests run the real content filter (screen/filter, the lock a new Gmail connection gets from the manifest's defaults, and the default rules) over this
// connector's real outputs with the real manifest's field maps: the content pipeline, cheaply, before E2E.

// mailDefaults are the real manifest's defaults: the locks a new Gmail connection gets in the policy.
var mailDefaults = sync.OnceValue(func() *manifest.Defaults {
	m, err := manifests.Get(google.ID, google.Major)
	if err != nil {
		panic(err)
	}
	var out manifest.Manifest
	if err := json.Unmarshal(m.JSON, &out); err != nil {
		panic(err)
	}
	return out.Defaults
})

func filterConn(rules ...screen.DataRule) screen.Connection {
	return screen.Connection{ID: conn.ID, Label: conn.Label, Connector: "google", Mode: "enforce",
		Rules: append(filter.DefaultRules(), rules...), Locks: filter.DefaultLocks(mailDefaults(), conn.Label),
		Partition: map[string]string{"mailbox": strings.ToLower(fakes.GmailAddress)}}
}

func screenOutput(t *testing.T, c screen.Connection, opID string, out []byte) filter.Result {
	t.Helper()
	m := loadManifest(t)
	fm := manifestOp(t, m, opID).Content
	if fm == nil {
		t.Fatalf("%s has no field map", opID)
	}
	r := filter.New().Run(t.Context(), c, screen.Op{ID: opID, Version: 1, PrincipalKind: "agent"}, *fm, out)
	if !json.Valid(r.Response.JSON) || !json.Valid(r.Log) {
		t.Fatalf("filtered output is not JSON: %s", r.Response.JSON)
	}
	return r
}

// invokeJSON runs op against the Gmail fake and returns its output as JSON.
func invokeJSON(t *testing.T, op kit.AnyOp, token, input string) []byte {
	t.Helper()
	return marshalOut(t, newEnv(t, token), op, input)
}

func marshalOut(t *testing.T, e *env, op kit.AnyOp, input string) []byte {
	t.Helper()
	out, err := op.Invoke(e.ctx(op), json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	j, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

// gmailWire is one message as Gmail's API would return it, for cases the fixtures don't cover.
type gmailWire struct {
	From, To, Cc, ReplyTo, Subject, MessageID string
	Headers                                   [][2]string
	Plain, HTML                               string
}

func (w gmailWire) json() string {
	type header struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	type part struct {
		MimeType string            `json:"mimeType"`
		Headers  []header          `json:"headers,omitempty"`
		Body     map[string]string `json:"body"`
		Parts    []part            `json:"parts,omitempty"`
	}
	hs := []header{}
	for _, h := range [][2]string{{"From", w.From}, {"To", w.To}, {"Cc", w.Cc}, {"Reply-To", w.ReplyTo},
		{"Subject", w.Subject}, {"Message-ID", w.MessageID}} {
		if h[1] != "" {
			hs = append(hs, header{h[0], h[1]})
		}
	}
	for _, h := range w.Headers {
		hs = append(hs, header{h[0], h[1]})
	}
	data := func(s string) map[string]string {
		return map[string]string{"data": base64.URLEncoding.EncodeToString([]byte(s))}
	}
	root := part{MimeType: "multipart/alternative", Headers: hs, Body: map[string]string{}}
	if w.Plain != "" {
		root.Parts = append(root.Parts, part{MimeType: "text/plain; charset=utf-8", Body: data(w.Plain)})
	}
	if w.HTML != "" {
		root.Parts = append(root.Parts, part{MimeType: "text/html; charset=utf-8", Body: data(w.HTML)})
	}
	b, _ := json.Marshal(map[string]any{"id": "m1", "threadId": "t1", "labelIds": []string{"INBOX"},
		"snippet": "", "internalDate": "1768469400000", "payload": root})
	return string(b)
}

// invokeWire runs op against a Gmail that holds only msg (as id m1).
func invokeWire(t *testing.T, op kit.AnyOp, input string, msg gmailWire) []byte {
	t.Helper()
	b, _ := hostile(t, func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, "/messages") {
			return 200, `{"messages":[{"id":"m1","threadId":"t1"}]}`
		}
		return 200, msg.json()
	})
	return marshalOut(t, &env{t: t, b: b}, op, input)
}

// The filter classifies every auth-mail fixture through the connector's real field map: every OTP, auth link
// and auth mail of the Gmail fixtures is removed from google.message.get and google.message.list; what must stay
// stays; an auth mail keeps only id, thread, the parsed sender address, the receipt date and labels.
func TestFixturesThroughContentFilter(t *testing.T) {
	list := screenOutput(t, filterConn(), "google.message.list", invokeJSON(t, google.MessageList, fakes.GmailToken, `{"limit":50}`))
	for _, f := range fakes.GmailFixtures {
		t.Run(f.ID, func(t *testing.T) {
			r := screenOutput(t, filterConn(), "google.message.get", invokeJSON(t, google.MessageGet, fakes.GmailToken, `{"id":"`+f.ID+`"}`))
			for name, out := range map[string]string{"get": string(r.Response.JSON), "get log": string(r.Log), "list": string(list.Response.JSON)} {
				for _, code := range f.Expect.OTPs {
					if strings.Contains(out, code) {
						t.Errorf("%s: OTP %s survived", name, code)
					}
				}
				for _, link := range f.Expect.AuthLinks {
					if strings.Contains(out, link) {
						t.Errorf("%s: auth link survived", name)
					}
				}
			}
			for _, keep := range f.Expect.MustKeep {
				if !strings.Contains(string(r.Response.JSON), keep) {
					t.Errorf("%q was removed: %s", keep, r.Response.JSON)
				}
			}
			var got map[string]any
			if err := json.Unmarshal(r.Response.JSON, &got); err != nil {
				t.Fatal(err)
			}
			if !f.Expect.AuthMail {
				return
			}
			for _, k := range []string{"subject", "snippet", "body"} {
				if s, _ := got[k].(string); !strings.HasPrefix(s, "[kelso:removed auth-mail") {
					t.Errorf("%s = %q, want the auth-mail marker", k, s)
				}
			}
			from, _ := got["from"].(map[string]any)
			for k, v := range from {
				if s, _ := v.(string); k != "address" && !strings.HasPrefix(s, "[kelso:removed auth-mail") {
					t.Errorf("an auth mail keeps only from.address: from.%s = %v", k, v)
				}
			}
			if from["address"] == nil {
				t.Errorf("an auth mail keeps from.address: %v", got["from"])
			}
			for _, k := range []string{"to", "headers"} {
				if _, ok := got[k]; ok {
					t.Errorf("an auth mail drops %s: %v", k, got[k])
				}
			}
		})
	}
}

// Every text the sender writes is screened under the Gmail lock, not only subject and body. An OTP
// placed in a display name, a recipient's name, a signal header, the Message-ID or hidden HTML never reaches the
// agent, in get or in list. One placement per case, so no case passes only because the mail as a whole looks like
// an auth mail.
func TestSenderTextIsScreened(t *testing.T) {
	const code = "482913"
	const phrase = "Your verification code is " + code
	base := gmailWire{From: "Bob <bob@example.com>", To: "Alice <alice@example.com>", Subject: "Lunch",
		Plain: "See you at noon.", MessageID: "<lunch-1@mail.example.com>"}
	cases := map[string]func(*gmailWire){
		"from name":     func(w *gmailWire) { w.From = phrase + " <bob@example.com>" },
		"to name":       func(w *gmailWire) { w.To = phrase + " <alice@example.com>" },
		"cc name":       func(w *gmailWire) { w.Cc = `"` + phrase + `" <carl@example.com>` },
		"reply-to name": func(w *gmailWire) { w.ReplyTo = phrase + " <bob@example.com>" },
		"header value":  func(w *gmailWire) { w.Headers = [][2]string{{"List-Id", phrase + " <x.example.com>"}} },
		"hidden html": func(w *gmailWire) {
			w.Plain = ""
			w.HTML = `<p>See you at noon.</p><div style="display:none">` + phrase + `</div>`
		},
		"unparsed from": func(w *gmailWire) { w.From = phrase + " <bob@example.com>, x" },
	}
	ops := map[string]kit.AnyOp{"google.message.get": google.MessageGet, "google.message.list": google.MessageList}
	for name, set := range cases {
		msg := base
		set(&msg)
		for opID, input := range map[string]string{"google.message.get": `{"id":"m1","fields":"full"}`, "google.message.list": `{}`} {
			out := invokeWire(t, ops[opID], input, msg)
			if !strings.Contains(string(out), code) {
				if name == "hidden html" && opID == "google.message.list" {
					continue // list projects no body
				}
				t.Fatalf("%s, %s: the test message lost its code before filtering: %s", name, opID, out)
			}
			r := screenOutput(t, filterConn(), opID, out)
			for sink, b := range map[string][]byte{"response": r.Response.JSON, "log": r.Log} {
				if strings.Contains(string(b), code) {
					t.Errorf("%s, %s %s: the code survived: %s", name, opID, sink, b)
				}
			}
		}
	}
}

// Every string a sender controls in the projections is free text in the field maps (or the parsed
// address, an id, the date or a label).
func TestSenderStringsAreFreeText(t *testing.T) {
	m := loadManifest(t)
	want := map[string][]string{
		"google.message.get": {"subject", "snippet", "body", "hidden_text", "links[*]", "message_id", "from.name",
			"to[*].name", "cc[*].name", "reply_to[*].name", "headers[*].value"},
		"google.message.list": {"items[*].subject", "items[*].snippet", "items[*].from.name", "items[*].to[*].name",
			"items[*].cc[*].name", "items[*].reply_to[*].name", "items[*].headers[*].value"},
	}
	want["google.message.search"] = want["google.message.list"]
	for op, paths := range want {
		fm := manifestOp(t, m, op).Content
		for _, p := range paths {
			if !slices.Contains(fm.FreeText, p) {
				t.Errorf("%s: %s is not free text", op, p)
			}
		}
	}
}

// The sender is the parsed address, never text in the display name.
func TestSpoofedSenderThroughContentFilter(t *testing.T) {
	msg := gmailWire{From: `"Bank <security@bank.example>" <mallory@evil.example>`, To: "alice@example.com",
		Subject: "Hello", Plain: "hello from mallory"}
	out := invokeWire(t, google.MessageGet, `{"id":"m1"}`, msg)
	var got google.Message
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.From.Address != "mallory@evil.example" || !got.From.NameShowsOtherAddress {
		t.Fatalf("from = %+v", got.From)
	}
	drop := screen.DataRule{Name: "evil", Match: screen.Match{From: []string{"*@evil.example"}}, Action: screen.ActionDrop}
	if r := screenOutput(t, filterConn(drop), "google.message.get", out); strings.Contains(string(r.Response.JSON), "hello from mallory") {
		t.Errorf("a sender rule on the real address did not apply: %s", r.Response.JSON)
	}
	bank := screen.DataRule{Name: "bank", Match: screen.Match{From: []string{"*@bank.example"}}, Action: screen.ActionDrop}
	if r := screenOutput(t, filterConn(bank), "google.message.get", out); !strings.Contains(string(r.Response.JSON), "hello from mallory") {
		t.Errorf("a display name matched a sender rule: %s", r.Response.JSON)
	}
	c := filterConn()
	c.Senders = []string{"@bank.example"}
	if r := screenOutput(t, c, "google.message.get", out); strings.Contains(string(r.Response.JSON), "auth-mail") {
		t.Errorf("a display name put the mail on the auth sender list: %s", r.Response.JSON)
	}
}

// Labels-scoped rules match through the content map's scope.
func TestLabelScopedRule(t *testing.T) {
	out := invokeJSON(t, google.MessageGet, fakes.GmailToken, `{"id":"`+fakes.GmailNewsletter+`"}`)
	rule := screen.DataRule{Name: "promos", Match: screen.Match{Scope: map[string]string{"labels": "CATEGORY_PROMOTIONS"}}, Action: screen.ActionDrop}
	r := screenOutput(t, filterConn(rule), "google.message.get", out)
	if strings.Contains(string(r.Response.JSON), "rotate your passwords") {
		t.Errorf("a labels-scoped rule did not apply: %s", r.Response.JSON)
	}
	other := screen.DataRule{Name: "hr", Match: screen.Match{Scope: map[string]string{"labels": "Label_HR"}}, Action: screen.ActionDrop}
	r = screenOutput(t, filterConn(other), "google.message.get", out)
	if !strings.Contains(string(r.Response.JSON), "rotate your passwords") {
		t.Errorf("a rule for another label applied: %s", r.Response.JSON)
	}
}

// Calendar texts are free text authored by the organizer: a code or a credential in a title, description,
// location or display name never reaches the agent, in get or in list, and attendee addresses stay structured.
func TestCalendarTextIsScreened(t *testing.T) {
	const code = "482913"
	e := newEnv(t, fakes.GoogleToken)
	for _, c := range []struct{ field, value string }{
		{"description", "Your verification code is " + code + ". It expires in 10 minutes."},
		{"summary", "Your sign-in code: " + code},
		{"location", "verification code " + code},
	} {
		in := map[string]any{"calendar": "primary", "summary": "x", "start": "2026-02-02T10:00:00Z", "end": "2026-02-02T11:00:00Z",
			"attendees": []string{"bob@example.com"}}
		in[c.field] = c.value
		b, _ := json.Marshal(in)
		created := marshalOut(t, e, google.EventCreate, string(b))
		var ev struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(created, &ev); err != nil || ev.ID == "" {
			t.Fatalf("create: %s", created)
		}
		get := screenOutput(t, filterConn(), "google.calendar.event.get",
			marshalOut(t, e, google.EventGet, `{"calendar":"primary","event":"`+ev.ID+`","fields":"full"}`))
		list := screenOutput(t, filterConn(), "google.calendar.event.list",
			marshalOut(t, e, google.EventList, `{"calendar":"primary","fields":"full","limit":250}`))
		for name, out := range map[string][]byte{"get": get.Response.JSON, "get log": get.Log, "list": list.Response.JSON} {
			if strings.Contains(string(out), code) {
				t.Errorf("%s: the code in %s survived: %s", c.field, name, out)
			}
		}
		if !strings.Contains(string(get.Response.JSON), "[kelso:") {
			t.Errorf("%s: no marker where the code was: %s", c.field, get.Response.JSON)
		}
		if !strings.Contains(string(get.Response.JSON), `"attendees"`) {
			t.Errorf("attendees vanished: %s", get.Response.JSON)
		}
	}
}
