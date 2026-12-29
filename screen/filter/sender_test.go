package filter_test

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/screen"
)

// A quoted display name that contains "<…>" never decides who the sender is, for sender rules and for
// the auth-mail sender list.
func TestSpoofedDisplayNameSender(t *testing.T) {
	fm := fieldMap(t, "google", "google.message.get")
	out, _ := json.Marshal(map[string]any{"id": "m1", "thread_id": "t1", "from": `"Bank <security@bank.example>" <mallory@evil.net>`,
		"to": "alice@example.com", "subject": "Hello", "date": "x", "labels": []string{"INBOX"}, "snippet": "hello from mallory",
		"body": "hello from mallory", "headers": []any{}})

	drop := screen.DataRule{Name: "evil", Match: screen.Match{From: []string{"*@evil.net"}}, Action: screen.ActionDrop}
	r := run(t, gmailConn(drop), "google.message.get", fm, out)
	if strings.Contains(string(r.Response.JSON), "hello from mallory") {
		t.Fatalf("the sender rule did not apply: %s", r.Response.JSON)
	}

	bank := screen.DataRule{Name: "bank", Match: screen.Match{From: []string{"*@bank.example"}}, Action: screen.ActionDrop}
	r = run(t, gmailConn(bank), "google.message.get", fm, out)
	if !strings.Contains(string(r.Response.JSON), "hello from mallory") {
		t.Fatalf("a display name matched a sender rule: %s", r.Response.JSON)
	}

	conn := gmailConn()
	conn.Senders = []string{"@bank.example"}
	r = run(t, conn, "google.message.get", fm, out)
	if strings.Contains(string(r.Response.JSON), "bank.example]") || !strings.Contains(string(r.Response.JSON), "hello from mallory") {
		t.Fatalf("a display name put the sender on the auth-mail list: %s", r.Response.JSON)
	}
}
