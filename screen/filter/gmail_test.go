package filter_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

const mailConn = "work-mail"

// gmailConn is a Gmail connection with the lock its manifest suggests on every mailbox, as the policy has it.
func gmailConn(rules ...screen.DataRule) screen.Connection {
	return screen.Connection{ID: "con_test", Label: mailConn, Connector: "google", Mode: "enforce", Rules: rules,
		Locks: mailboxLocks(mailConn), Partition: map[string]string{"mailbox": strings.ToLower(fakes.GmailAddress)}}
}

func fieldMap(t *testing.T, connector, op string) screen.FieldMap {
	t.Helper()
	fm, err := fakes.FieldMap(connector, op)
	if err != nil {
		t.Fatal(err)
	}
	return fm
}

func run(t *testing.T, conn screen.Connection, opID string, fm screen.FieldMap, out []byte) filter.Result {
	t.Helper()
	f := filter.New()
	r := f.Run(context.Background(), conn, screen.Op{ID: opID, Version: 1, PrincipalKind: "agent"}, fm, out)
	if !json.Valid(r.Response.JSON) {
		t.Fatalf("filtered output is not JSON: %s", r.Response.JSON)
	}
	if !json.Valid(r.Log) {
		t.Fatalf("log rendering is not JSON: %s", r.Log)
	}
	return r
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// checkFixture asserts the expectations of one Gmail fixture on filtered message.get output.
func checkFixture(t *testing.T, m fakes.GmailMessage, r filter.Result) {
	t.Helper()
	out := string(r.Response.JSON)
	for _, sink := range []struct {
		name string
		b    string
	}{{"response", out}, {"log", string(r.Log)}} {
		for _, code := range m.Expect.OTPs {
			if strings.Contains(sink.b, code) {
				t.Errorf("%s: OTP %q survived in %s: %s", m.ID, code, sink.name, sink.b)
			}
		}
		for _, link := range m.Expect.AuthLinks {
			if strings.Contains(sink.b, link) {
				t.Errorf("%s: auth link survived in %s", m.ID, sink.name)
			}
		}
		if m.Expect.AuthMail && strings.Contains(sink.b, jsonText(m.Body)) {
			t.Errorf("%s: auth mail body survived in %s", m.ID, sink.name)
		}
	}
	for _, keep := range m.Expect.MustKeep {
		if !strings.Contains(out, keep) {
			t.Errorf("%s: %q was removed: %s", m.ID, keep, out)
		}
	}
	if m.Expect.AuthMail {
		got := decode(t, r.Response.JSON)
		for _, k := range []string{"subject", "snippet", "body"} {
			s, _ := got[k].(string)
			if !strings.HasPrefix(s, "[kelso:removed auth-mail") {
				t.Errorf("%s: %s = %q, want the auth-mail marker", m.ID, k, s)
			}
		}
		if got["id"] != m.ID || got["thread_id"] != m.ThreadID() {
			t.Errorf("%s: id and thread id must be kept so agents can reference the mail: %v", m.ID, got)
		}
		if got["from"] != m.From || got["date"] != m.Date {
			t.Errorf("%s: sender and date must be kept: %v", m.ID, got)
		}
		if _, ok := got["labels"]; !ok {
			t.Errorf("%s: labels must be kept", m.ID)
		}
		if _, ok := got["headers"]; ok {
			t.Errorf("%s: headers of auth mail must go", m.ID)
		}
		var item *screen.FieldScreening
		for i, f := range r.Screening.Fields {
			if f.Item == screen.ItemAuthMail {
				item = &r.Screening.Fields[i]
			}
		}
		if item == nil || item.Action != screen.ActionDrop || item.Path != "" {
			t.Errorf("%s: screening block lacks the auth_mail item: %+v", m.ID, r.Screening.Fields)
		} else if strings.Join(item.Kept, ",") != "id,thread_id,from,date,labels" {
			t.Errorf("%s: kept = %v", m.ID, item.Kept)
		}
	} else if len(m.Expect.OTPs) > 0 && !strings.Contains(out, "[kelso:removed otp]") {
		t.Errorf("%s: OTP removed without the otp marker: %s", m.ID, out)
	}
	if want := 2 * m.Expect.ForgedMarkers; r.Screening.EscapedMarkers != want { // snippet and body
		t.Errorf("%s: escaped_markers = %d, want %d", m.ID, r.Screening.EscapedMarkers, want)
	}
	if len(r.Response.Markers) > 0 && r.Screening.Note == "" {
		t.Errorf("%s: markers without the note", m.ID)
	}
}

func jsonText(s string) string {
	b, _ := json.Marshal(s)
	return strings.Trim(string(b), `"`)
}

// Acceptance: every OTP and auth mail of the Gmail fixtures is removed with the right marker.
func TestGmailFixtures(t *testing.T) {
	fm := fieldMap(t, "google", "google.message.get")
	for _, m := range fakes.GmailFixtures {
		t.Run(m.ID, func(t *testing.T) {
			r := run(t, gmailConn(), "google.message.get", fm, fakes.GmailProjectedGet(m.ID))
			checkFixture(t, m, r)
		})
	}
}

// The design's own example marker.
func TestAuthMailMarkerText(t *testing.T) {
	r := run(t, gmailConn(), "google.message.get", fieldMap(t, "google", "google.message.get"),
		fakes.GmailProjectedGet(fakes.GmailSignInCode))
	got := decode(t, r.Response.JSON)["body"]
	if want := "[kelso:removed auth-mail: sign-in code from accounts.example.com]"; got != want {
		t.Fatalf("marker = %q, want %q", got, want)
	}
}

// Acceptance: removal holds inside a lock even where admin keep rules exist.
func TestGmailLockBeatsKeep(t *testing.T) {
	keeps := []screen.DataRule{
		{Name: "keep-codes", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindOTP}, From: []string{"*"}},
			Action: screen.ActionKeep, AdminOnly: true},
		{Name: "keep-links", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindAuthLink}, From: []string{"*"}},
			Action: screen.ActionKeep, AdminOnly: true},
		{Name: "keep-auth-mail", Match: screen.Match{Item: screen.ItemAuthMail, From: []string{"*"}},
			Action: screen.ActionKeep, AdminOnly: true},
		{Name: "flag-codes", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindOTP}, Path: "body", From: []string{"*"}},
			Action: screen.ActionFlag, AdminOnly: true},
	}
	fm := fieldMap(t, "google", "google.message.get")
	for _, m := range fakes.GmailFixtures {
		t.Run(m.ID, func(t *testing.T) {
			checkFixture(t, m, run(t, gmailConn(keeps...), "google.message.get", fm, fakes.GmailProjectedGet(m.ID)))
		})
	}
	// Without the lock, the same admin keeps do keep: the lock is what removed them above.
	conn := gmailConn(keeps...)
	conn.Locks = nil
	r := run(t, conn, "google.message.get", fm, fakes.GmailProjectedGet(fakes.GmailForwardedCode))
	if !strings.Contains(string(r.Response.JSON), "551204") {
		t.Fatalf("admin keep without a lock should keep the code: %s", r.Response.JSON)
	}
	// A lock on another mailbox doesn't apply.
	conn = gmailConn(keeps...)
	conn.Locks[0].Scope = map[string]string{"mailbox": "other@example.com"}
	r = run(t, conn, "google.message.get", fm, fakes.GmailProjectedGet(fakes.GmailForwardedCode))
	if !strings.Contains(string(r.Response.JSON), "551204") {
		t.Fatalf("a lock on another mailbox must not apply: %s", r.Response.JSON)
	}
}

// Preset (non-admin) keep rules can't keep secrets, codes or auth mail, even without a lock.
func TestPresetKeepCantKeepProtected(t *testing.T) {
	keep := []screen.DataRule{
		{Name: "keep-codes", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindOTP}, From: []string{"*"}}, Action: screen.ActionKeep},
		{Name: "keep-auth-mail", Match: screen.Match{Item: screen.ItemAuthMail, From: []string{"*"}}, Action: screen.ActionKeep},
	}
	conn := gmailConn(keep...)
	conn.Locks = nil
	fm := fieldMap(t, "google", "google.message.get")
	for _, m := range fakes.GmailFixtures {
		t.Run(m.ID, func(t *testing.T) {
			checkFixture(t, m, run(t, conn, "google.message.get", fm, fakes.GmailProjectedGet(m.ID)))
		})
	}
}

// The list op: auth mail stays listed as a marker item; other items keep their text.
func TestGmailList(t *testing.T) {
	fm := fieldMap(t, "google", "google.message.list")
	r := run(t, gmailConn(), "google.message.list", fm, fakes.GmailProjectedList())
	var got struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(r.Response.JSON, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != len(fakes.GmailFixtures) {
		t.Fatalf("items = %d, want %d", len(got.Items), len(fakes.GmailFixtures))
	}
	out := string(r.Response.JSON)
	for i, it := range got.Items {
		m := fakes.GmailFixtures[len(fakes.GmailFixtures)-1-i]
		for _, code := range m.Expect.OTPs {
			if strings.Contains(out, code) {
				t.Errorf("%s: OTP %q survived", m.ID, code)
			}
		}
		subj, _ := it["subject"].(string)
		if m.Expect.AuthMail != strings.HasPrefix(subj, "[kelso:removed auth-mail") {
			// The list has no body: an auth mail is recognised from what the list shows.
			t.Errorf("%s: subject = %q, auth mail = %v", m.ID, subj, m.Expect.AuthMail)
		}
		if it["id"] != m.ID {
			t.Errorf("%s: id lost", m.ID) // auth mail too: agents reference and archive it by id
		}
	}
}
