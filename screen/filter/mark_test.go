package filter_test

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

func marked(locks []screen.Lock, rules ...screen.DataRule) screen.Connection {
	c := gmailConn(rules...)
	c.Locks, c.Sensitive = locks, screen.SensitiveMark
	return c
}

// flagged reports whether the screening block marks kind (a span's, or an item's class) as let through.
func flagged(sc screen.Screening, kind string) bool {
	for _, f := range sc.Fields {
		for _, a := range f.Actions {
			if a.Kind == kind && a.Action == screen.ActionFlag {
				return true
			}
		}
	}
	return false
}

// Where sensitive text is let through, codes, links and sign-in mail stay in the response, each marked, and are gone from
// the log as before. A lock of a person's still holds.
func TestSensitiveMark(t *testing.T) {
	fm := fieldMap(t, "google", "google.message.get")
	codes := 0
	for _, m := range fakes.GmailFixtures {
		r := run(t, marked(nil), "google.message.get", fm, fakes.GmailProjectedGet(m.ID))
		out := string(r.Response.JSON)
		for _, c := range append(append([]string{}, m.Expect.OTPs...), m.Expect.AuthLinks...) {
			codes++
			in := strings.Contains(string(fakes.GmailProjectedGet(m.ID)), c)
			if in && !strings.Contains(out, c) {
				t.Errorf("%s: a code or link was taken out: %s", m.ID, out)
			}
			if strings.Contains(string(r.Log), c) {
				t.Errorf("%s: a code or link is in the log", m.ID)
			}
			if in && !flagged(r.Screening, screen.KindOTP) && !flagged(r.Screening, screen.KindAuthLink) && !flagged(r.Screening, screen.ItemAuthMail) {
				t.Errorf("%s: let through without a mark: %+v", m.ID, r.Screening.Fields)
			}
		}
		if m.Expect.AuthMail && !flagged(r.Screening, screen.ItemAuthMail) {
			t.Errorf("%s: a sign-in mail without a mark: %+v", m.ID, r.Screening.Fields)
		}
		checkFixture(t, m, run(t, marked(mailboxLocks(mailConn)), "google.message.get", fm, fakes.GmailProjectedGet(m.ID)))
	}
	if codes == 0 {
		t.Fatal("no fixture has a code")
	}
}

// Kelso's own tokens never leave, whatever lets sensitive text through and whoever keeps the field.
func TestKelsoTokenNeverPasses(t *testing.T) {
	const gw = "https://gw.example"
	keep := screen.DataRule{Name: "all", Action: screen.ActionKeep, AdminOnly: true, Match: screen.Match{Path: "body"}}
	own := screen.DataRule{Name: "own", Action: screen.ActionKeep, AdminOnly: true,
		Match: screen.Match{Path: "body", Detector: &screen.DetectorMatch{Kind: screen.KindKelsoToken}}}
	fm := fieldMap(t, "google", "google.message.get")
	get := func(t *testing.T, c screen.Connection, tok, text string) filter.Result {
		t.Helper()
		doc, err := json.Marshal(map[string]any{"id": "m1", "thread_id": tok, "from": "a@example.com", "subject": "hi", "body": text})
		if err != nil {
			t.Fatal(err)
		}
		return run(t, c, "google.message.get", fm, doc)
	}
	for kind, tok := range map[string]string{"opaque": "kelso_pat_pat_" + strings.Repeat("a7", 13) + "_" + strings.Repeat("Zz9", 14) + "A",
		"access token": canary.JWT("own", "at+jwt", gw)} {
		for name, text := range map[string]string{"plain": "token: " + tok + " bye", "HTML": "<p>token</p><a href=\"https://x.example/" + tok + "\">bye</a>"} {
			for _, c := range []screen.Connection{gmailConn(), marked(nil), marked(nil, keep), marked(nil, own)} {
				for _, c.Issuer = range []string{gw, ""} {
					r := get(t, c, tok, text)
					if strings.Contains(string(r.Response.JSON), tok) || strings.Contains(string(r.Log), tok) {
						t.Errorf("%s, %s, %+v: %s", kind, name, c.Rules, r.Response.JSON)
					}
					if !strings.Contains(string(r.Response.JSON), "bye") {
						t.Errorf("%s, %s: more than the token was taken out: %s", kind, name, r.Response.JSON)
					}
				}
			}
		}
	}
	// Another issuer's JWT is somebody's key like any other: held, or let through and marked, and never in the log.
	theirs := canary.JWT("theirs", "at+jwt", "https://idp.example")
	for _, c := range []screen.Connection{gmailConn(), marked(nil)} {
		c.Issuer = gw
		r := get(t, c, "t1", "token: "+theirs+" bye")
		let := c.Sensitive == screen.SensitiveMark
		if strings.Contains(string(r.Response.JSON), theirs) != let || flagged(r.Screening, screen.KindSecret) != let || strings.Contains(string(r.Log), theirs) {
			t.Errorf("another issuer's token, %q: %s", c.Sensitive, r.Response.JSON)
		}
	}
}
