package mail

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/mailwire"
)

// FuzzResultShaping: any message a server holds comes back from fetch_meta, fetch_text and fetch_part in the
// mailwire shapes, within the response limit, without a panic, and the shapes encode as JSON.
func FuzzResultShaping(f *testing.F) {
	f.Add([]byte(msg1), "1")
	f.Add([]byte(msg2), "")
	f.Add([]byte("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\n\r\nhi\r\n--x--\r\n"), "1.1")
	f.Add([]byte("Subject: =?utf-8?q?=E2=80?=\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!!"), "1")
	shared := newEnv(f, fakes.MailOptions{}, nil)
	f.Fuzz(func(t *testing.T, raw []byte, part string) {
		if len(raw) == 0 || len(raw) > 1<<16 {
			return
		}
		e := *shared // the same server and transport, this run's t
		e.t = t
		uid, err := e.srv.Deliver("INBOX", raw)
		if err != nil {
			return // the fake server refused to store it
		}
		uv := e.uidValidity("INBOX")
		a := mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}}
		check := func(verb string, a mailwire.Args) {
			if mailwire.Validate(verb, a) != nil {
				return
			}
			r, err := e.run(verb, a, nil)
			if err != nil {
				return
			}
			b, err := json.Marshal(r.Result)
			if err != nil || int64(len(b)) > 4<<20 {
				t.Fatalf("%s: result of %d bytes: %v", verb, len(b), err)
			}
		}
		check(mailwire.VerbFetchMeta, a)
		ta := a
		ta.Sections = []mailwire.Section{{Part: part, Max: 100}}
		check(mailwire.VerbFetchText, ta)
		pa := a
		pa.Part = part
		check(mailwire.VerbFetchPart, pa)
	})
}
