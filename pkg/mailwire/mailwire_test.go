package mailwire_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/grant/jcs"
	"viakelso.com/kelso/pkg/mailwire"
)

func TestClasses(t *testing.T) {
	for _, v := range mailwire.Verbs() {
		c, ok := mailwire.ClassOf(v)
		if !ok || (c.Kind != "read" && c.Kind != "write") {
			t.Fatalf("%s: class %v", v, c)
		}
		if strings.HasPrefix(v, "imap.fetch") || v == mailwire.VerbList || v == mailwire.VerbSearch {
			if c.Kind != "read" {
				t.Fatalf("%s must be a read", v)
			}
		}
	}
	if c, _ := mailwire.ClassOf(mailwire.VerbExpunge); !c.Critical() {
		t.Fatal("expunge must be destructive")
	}
	if c, _ := mailwire.ClassOf(mailwire.VerbSubmit); c.Kind != "write" || len(c.Effects) != 1 || c.Effects[0] != "outward" {
		t.Fatalf("submit: %v", c)
	}
	if mailwire.Known("imap.select") || mailwire.Known("") {
		t.Fatal("unknown verb accepted")
	}
}

func TestParse(t *testing.T) {
	cases := []struct {
		verb, args string
		ok         bool
	}{
		{mailwire.VerbList, `{}`, true},
		{mailwire.VerbList, `{"folder":"INBOX"}`, false},
		{mailwire.VerbStatus, `{"folder":"INBOX"}`, true},
		{mailwire.VerbStatus, `{"folder":""}`, false},
		{mailwire.VerbStatus, `{"Folder":"INBOX"}`, false}, // differently cased member
		{mailwire.VerbStatus, `{"folder":"INBOX","x":1}`, false},
		{mailwire.VerbStatus, `{"folder":"a*"}`, false},
		{mailwire.VerbStatus, `{"folder":"a\r\nb"}`, false},
		{mailwire.VerbStatus, `{"folder":"Входящие/Отчёты"}`, true},
		{mailwire.VerbStatus, `{"folder":"INBOX","folder":"Sent"}`, false}, // duplicate member
		{mailwire.VerbFetchMeta, `{"folder":"INBOX","uidvalidity":7,"uids":[1,2,3]}`, true},
		{mailwire.VerbFetchMeta, `{"folder":"INBOX","uids":[1]}`, false},
		{mailwire.VerbFetchMeta, `{"folder":"INBOX","uidvalidity":7,"uids":[2,1]}`, false},
		{mailwire.VerbFetchMeta, `{"folder":"INBOX","uidvalidity":7,"uids":[0]}`, false},
		{mailwire.VerbFetchMeta, `{"folder":"INBOX","uidvalidity":7,"uids":[]}`, false},
		{mailwire.VerbFetchText, `{"folder":"INBOX","uidvalidity":7,"uids":[4],"sections":[{"part":"1.2","max":2048}]}`, true},
		{mailwire.VerbFetchText, `{"folder":"INBOX","uidvalidity":7,"uids":[4],"sections":[{"part":"1.0"}]}`, false},
		{mailwire.VerbFetchText, `{"folder":"INBOX","uidvalidity":7,"uids":[4,5],"sections":[{"part":"1"}]}`, false},
		{mailwire.VerbFetchPart, `{"folder":"INBOX","part":"2","uidvalidity":7,"uids":[4]}`, true},
		{mailwire.VerbFetchPart, `{"folder":"INBOX","part":"HEADER","uidvalidity":7,"uids":[4]}`, false},
		{mailwire.VerbSearch, `{"criteria":{"all":[{"from":"a@b.c"},{"since":"2026-01-02"}]},"folder":"INBOX","limit":50}`, true},
		{mailwire.VerbSearch, `{"criteria":{"from":"a","to":"b"},"folder":"INBOX"}`, false},
		{mailwire.VerbSearch, `{"criteria":{"any":[{"from":"a"}]},"folder":"INBOX"}`, false},
		{mailwire.VerbSearch, `{"criteria":{"since":"2026-13-02"},"folder":"INBOX"}`, false},
		{mailwire.VerbSearch, `{"criteria":{"subject":"x\ny"},"folder":"INBOX"}`, false},
		{mailwire.VerbSearch, `{"criteria":{"header":{"name":"Message-ID","value":"<a@b>"}},"folder":"INBOX"}`, true},
		{mailwire.VerbSearch, `{"criteria":{"header":{"name":"X Bad","value":""}},"folder":"INBOX"}`, false},
		{mailwire.VerbStoreFlags, `{"add":["\\Seen"],"folder":"INBOX","uidvalidity":1,"uids":[3]}`, true},
		{mailwire.VerbStoreFlags, `{"add":["\\Deleted"],"folder":"INBOX","uidvalidity":1,"uids":[3]}`, false},
		{mailwire.VerbStoreFlags, `{"add":["\\Draft"],"folder":"INBOX","uidvalidity":1,"uids":[3]}`, false},
		{mailwire.VerbStoreFlags, `{"folder":"INBOX","remove":["\\Draft"],"uidvalidity":1,"uids":[3]}`, true},
		{mailwire.VerbStoreFlags, `{"add":["\\Seen"],"folder":"INBOX","remove":["\\Seen"],"uidvalidity":1,"uids":[3]}`, false},
		{mailwire.VerbStoreFlags, `{"folder":"INBOX","uidvalidity":1,"uids":[3]}`, false},
		{mailwire.VerbStoreFlags, `{"add":["$Junk","\\Flagged"],"folder":"INBOX","uidvalidity":1,"uids":[3]}`, true},
		{mailwire.VerbStoreFlags, `{"add":["a b"],"folder":"INBOX","uidvalidity":1,"uids":[3]}`, false},
		{mailwire.VerbMove, `{"folder":"INBOX","to":"Trash","uidvalidity":1,"uids":[3]}`, true},
		{mailwire.VerbMove, `{"folder":"INBOX","to":"inbox","uidvalidity":1,"uids":[3]}`, false},
		{mailwire.VerbAppend, `{"flags":["\\Draft","\\Seen"],"folder":"Drafts"}`, true},
		{mailwire.VerbAppend, `{"flags":["\\Deleted"],"folder":"Drafts"}`, false},
		{mailwire.VerbExpunge, `{"folder":"Drafts","uidvalidity":9,"uids":[12]}`, true},
		{mailwire.VerbHeld, `{"folder":"INBOX","limit":50}`, true},
		{mailwire.VerbHeld, `{"folder":"INBOX","uidvalidity":9,"uids":[12]}`, true},
		{mailwire.VerbHeld, `{"folder":"INBOX","uidvalidity":9,"uids":[12,13]}`, false},
		{mailwire.VerbHeld, `{"folder":"INBOX","limit":5,"uidvalidity":9,"uids":[12]}`, false},
		{mailwire.VerbHeld, `{"folder":"INBOX","uids":[12]}`, false},
		{mailwire.VerbRelease, `{"folder":"INBOX","uidvalidity":9,"uids":[12,13]}`, true},
		{mailwire.VerbRelease, `{"folder":"INBOX"}`, false},
		{mailwire.VerbDrop, `{"folder":"INBOX","uidvalidity":9,"uids":[12]}`, true},
		{mailwire.VerbDrop, `{"folder":"INBOX","limit":3,"uidvalidity":9,"uids":[12]}`, false},
		{mailwire.VerbSubmit, `{"from":"me@example.org","rcpt":["a@example.com","b@example.com"]}`, true},
		{mailwire.VerbSubmit, `{"from":"me@example.org","rcpt":["b@example.com","a@example.com"]}`, false},
		{mailwire.VerbSubmit, `{"from":"me@example.org","rcpt":["a@example.com","a@example.com"]}`, false},
		{mailwire.VerbSubmit, `{"from":"Me <me@example.org>","rcpt":["a@example.com"]}`, false},
		{mailwire.VerbSubmit, `{"from":"me@example.org","rcpt":["a@example.com>\r\nRCPT TO:<x@y.z"]}`, false},
		{mailwire.VerbSubmit, `{"from":"me@example.org","rcpt":[]}`, false},
		{"imap.select", `{}`, false},
	}
	for _, c := range cases {
		_, err := mailwire.Parse(c.verb, []byte(c.args))
		if (err == nil) != c.ok {
			t.Errorf("%s %s: err %v, want ok %v", c.verb, c.args, err, c.ok)
		}
		if err != nil && !errors.Is(err, mailwire.ErrArgs) {
			t.Errorf("%s: error not ErrArgs: %v", c.verb, err)
		}
	}
}

func TestEncodeRoundTrip(t *testing.T) {
	a := mailwire.Args{Folder: "INBOX", Criteria: &mailwire.Criteria{Any: []mailwire.Criteria{{From: "x@y.z"}, {Not: &mailwire.Criteria{Flag: `\Seen`}}}}, Limit: 10}
	b, err := mailwire.Encode(mailwire.VerbSearch, a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := mailwire.Parse(mailwire.VerbSearch, b)
	if err != nil || got.Limit != 10 || got.Criteria.Any[1].Not.Flag != `\Seen` {
		t.Fatalf("round trip: %v %+v", err, got)
	}
	h1, _ := mailwire.RequestHash(mailwire.VerbSearch, b, nil)
	// The same object spelled with other member order and spacing hashes the same: JCS.
	h2, _ := mailwire.RequestHash(mailwire.VerbSearch, []byte(` {"limit":10, "folder":"INBOX","criteria":{"any":[{"from":"x@y.z"},{"not":{"flag":"\\Seen"}}]}}`), nil)
	if !bytes.Equal(h1, h2) {
		t.Fatal("hash depends on spelling")
	}
	h3, _ := mailwire.RequestHash(mailwire.VerbFetchMeta, b, nil)
	h4, _ := mailwire.RequestHash(mailwire.VerbSearch, b, []byte("x"))
	if bytes.Equal(h1, h3) || bytes.Equal(h1, h4) {
		t.Fatal("hash ignores the verb or the body")
	}
}

func TestLimit(t *testing.T) {
	l, err := mailwire.ParseLimit("INBOX, Archive/*")
	if err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]bool{"INBOX": true, "inbox": true, "Archive/2026": true, "Archive": false, "Sent": false, "INBOX/x": false} {
		if l.Allows(f) != want {
			t.Errorf("%q: %v", f, !want)
		}
	}
	all, _ := mailwire.ParseLimit("")
	if !all.All() || !all.Allows("anything") {
		t.Fatal("empty limit must allow all")
	}
	if _, err := mailwire.ParseLimit("a\x01"); err == nil {
		t.Fatal("bad entry accepted")
	}
}

func TestSubmitBody(t *testing.T) {
	senders := mailwire.Senders(map[string]string{"from": "Me@Example.org, alias@example.org"})
	ok := "From: Me <me@example.org>\r\nTo: a@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
	if r, good := mailwire.CheckSubmitBody([]byte(ok), "me@example.org", senders); !good {
		t.Fatal(r)
	}
	for name, body := range map[string]string{
		"bcc":        "From: me@example.org\r\nBcc: x@y.z\r\n\r\nb",
		"bcc folded": "From: me@example.org\r\nBCC:\r\n x@y.z\r\n\r\nb",
		"resent":     "From: me@example.org\r\nResent-Bcc: x@y.z\r\n\r\nb",
		"other from": "From: boss@example.org\r\n\r\nb",
		"two from":   "From: me@example.org\r\nFrom: me@example.org\r\n\r\nb",
		"sender":     "From: me@example.org\r\nSender: x@evil.example\r\n\r\nb",
		"no from":    "To: a@example.com\r\n\r\nb",
		"garbage":    "From me@example.org\r\n\r\nb",
		// A space before the colon is a From or Bcc field to a lenient reader.
		"spaced from":   "From: me@example.org\r\nFrom : boss@example.org\r\n\r\nb",
		"spaced bcc":    "From: me@example.org\r\nBcc : x@y.z\r\n\r\nb",
		"resent from":   "From: me@example.org\r\nResent-From: boss@example.org\r\n\r\nb",
		"resent sender": "From: me@example.org\r\nResent-Sender: boss@example.org\r\n\r\nb",
		// A bare CR: a header line split for a lenient reader, or an end of DATA for a lenient server.
		"bare cr header": "From: me@example.org\r\nSubject: hi\rBcc: x@y.z\r\n\r\nb",
		"bare cr dot":    "From: me@example.org\r\n\r\nb\r.\r\nMAIL FROM:<x@y.z>\r\n",
		"trailing cr":    "From: me@example.org\r\n\r\nb\r",
	} {
		if _, good := mailwire.CheckSubmitBody([]byte(body), "me@example.org", senders); good {
			t.Errorf("%s accepted", name)
		}
	}
	if _, good := mailwire.CheckSubmitBody([]byte(ok), "evil@example.org", senders); good {
		t.Error("envelope sender outside the list accepted")
	}
	if got := mailwire.Senders(map[string]string{"login": "u@example.org"}); len(got) != 1 || got[0] != "u@example.org" {
		t.Errorf("login as sender: %v", got)
	}
	if got := mailwire.Senders(map[string]string{"login": "user"}); len(got) != 0 {
		t.Errorf("non-address login as sender: %v", got)
	}
}

// FuzzParse: Parse never panics, and what it accepts encodes back to the same canonical object.
func FuzzParse(f *testing.F) {
	for _, s := range []string{`{}`, `{"folder":"INBOX","uidvalidity":7,"uids":[1,2]}`,
		`{"criteria":{"all":[{"from":"a"},{"not":{"flag":"\\Seen"}}]},"folder":"INBOX"}`,
		`{"from":"a@b.co","rcpt":["c@d.co"]}`, `{"add":["\\Seen"],"folder":"x","uidvalidity":1,"uids":[1]}`} {
		for _, v := range mailwire.Verbs() {
			f.Add(v, []byte(s))
		}
	}
	f.Fuzz(func(t *testing.T, verb string, raw []byte) {
		a, err := mailwire.Parse(verb, raw)
		if err != nil {
			return
		}
		b, err := mailwire.Encode(verb, a)
		if err != nil {
			t.Fatalf("accepted arguments don't encode: %v", err)
		}
		c1, _ := jcs.Canonicalize(raw)
		c2, _ := jcs.Canonicalize(b)
		if !bytes.Equal(c1, c2) {
			t.Fatalf("encode differs: %s vs %s", c1, c2)
		}
	})
}
