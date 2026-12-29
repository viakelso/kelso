package filter_test

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// realGmailGet is the field map of google.message.get in api/manifests/google/v1.yaml (the test manifest of the
// fakes has no links or hidden_text).
func realGmailGet() screen.FieldMap {
	free := []string{"subject", "snippet", "body", "hidden_text", "links[*]", "from.name"}
	authors := map[string]string{}
	for _, f := range free {
		authors[f] = "from.address"
	}
	return screen.FieldMap{FreeText: free, Authors: authors, PII: map[string]string{"from.address": "email"},
		Scope: map[string]string{"labels": "labels"},
		Item: &manifest.ItemMap{Path: "", Sender: "from.address", Subject: "subject", Headers: "headers",
			Keep: []string{"from.address", "date", "labels"},
			Fields: map[string]string{"snippet": "snippet", "body": "body", "hidden_text": "hidden_text", "links": "links",
				"from_name": "from.name"}}}
}

// A Linear login mail sent as HTML. Its subject names no code, the body keeps only the
// button's words, and the magic link (address and token in the path) sits in links[]. The link classifies the
// mail: nothing of it but the kept fields goes out.
func TestLinearLoginMailHTMLWithheld(t *testing.T) {
	const token = "qzvkmwtrhxpbnfdlsgjcyeoa"
	link := "https://linear.app/auth/email/alice%40example.com/" + token
	out, _ := json.Marshal(map[string]any{
		"id": "m1", "subject": "Login for Linear",
		"from":    map[string]any{"name": "Linear", "address": "no-reply@linear.app"},
		"snippet": "Log in to Linear Click the button below to log in to Linear. This link expires in 10 minutes.",
		"body":    "Log in to Linear\n\nClick the button below to log in to Linear.\n\nLog in to Linear\n\nThis link expires in 10 minutes.",
		"links":   []string{link, "https://linear.app/privacy"},
		"labels":  []string{"INBOX"},
	})
	r := run(t, gmailConn(), "google.message.get", realGmailGet(), out)
	for _, sink := range []string{string(r.Response.JSON), string(r.Log)} {
		if strings.Contains(sink, token) || strings.Contains(sink, "Click the button") {
			t.Fatalf("the login mail went out: %s", sink)
		}
	}
	if !strings.Contains(string(r.Response.JSON), "[kelso:removed auth-mail: sign-in link from linear.app]") {
		t.Fatalf("no auth-mail marker: %s", r.Response.JSON)
	}
}

// An auth link found in one field of a mail (here by its label in the body) is removed where it recurs in the
// others: bare in links[], and cut off at the end of the snippet. An admin keep on auth mail, outside any lock,
// keeps the item, so the spans are what goes.
func TestAuthLinkEchoedAcrossFields(t *testing.T) {
	const link = "https://email.mail.example.net/c/eJxNkM1OwzAQhJ8mvhWt1skPvgQCvT"
	snippet := "Enter this code to sign in or use the link " + link[:len(link)-12]
	out, _ := json.Marshal(map[string]any{
		"id": "m2", "subject": "Hello",
		"from":    map[string]any{"name": "Example", "address": "hello@example.net"},
		"snippet": snippet,
		"body":    "Sign in with Magic Link: " + link + "\n\nThanks",
		"links":   []string{link},
	})
	keep := screen.DataRule{Name: "keep-auth-mail", Match: screen.Match{Item: screen.ItemAuthMail, From: []string{"*"}},
		Action: screen.ActionKeep, AdminOnly: true}
	conn := gmailConn(keep)
	conn.Locks = nil
	r := run(t, conn, "google.message.get", realGmailGet(), out)
	got := decode(t, r.Response.JSON)
	if !strings.Contains(got["body"].(string), "Thanks") {
		t.Fatalf("the kept mail lost its body: %s", r.Response.JSON)
	}
	for _, sink := range []string{string(r.Response.JSON), string(r.Log)} {
		if strings.Contains(sink, "eJxNkM1Ow") {
			t.Fatalf("the auth link went out: %s", sink)
		}
	}
	if s := got["snippet"].(string); !strings.HasPrefix(s, "Enter this code to sign in") || !strings.Contains(s, "[kelso:removed auth-link]") {
		t.Fatalf("snippet = %q", s)
	}
}

// Ordinary notification mail is not auth mail: a GitHub notification carries List-Id and ends with an
// ".../notifications/unsubscribe-auth/<token>" link, a LinkedIn digest a midToken in every link. Neither link is a
// sign-in link, and the unsubscribe link is no signal at all, so the mail goes out (its tokens still screened).
// A LinkedIn digest's List-Id and its weak links are one signal, not two.
func TestNotificationMailNotWithheld(t *testing.T) {
	for _, c := range []struct {
		name, from, body string
		headers          []any
	}{
		{"github", "notifications@github.com", "Merged #42 into main.\n\nReply to this email directly, view it on GitHub " +
			"<https://github.com/acme/app/pull/42#event-1234>, or unsubscribe " +
			"<https://github.com/notifications/unsubscribe-auth/AABCDEFGH2IJKLMNOPQRSTUVWXYZ3MNANCNFSM6AAAAAAX>.",
			[]any{map[string]any{"name": "List-Id", "value": "<app.acme.github.com>"}}},
		{"linkedin", "jobs-noreply@linkedin.com", "New jobs for you: Staff Engineer " +
			"https://www.linkedin.com/comm/jobs/view/3791234567/?trackingId=Xk3pQ9zL2mN8vB4cAbCdEf%3D%3D&midToken=AQHkL8wN2xR6tV&midSig=1abc", []any{}},
		{"linkedin list", "jobs-noreply@linkedin.com", "New jobs for you: Staff Engineer " +
			"https://www.linkedin.com/comm/jobs/view/3791234567/?trackingId=Xk3pQ9zL2mN8vB4cAbCdEf%3D%3D&midToken=AQHkL8wN2xR6tV&midSig=1abc",
			[]any{map[string]any{"name": "List-Id", "value": "<jobs.linkedin.com>"}}},
	} {
		out, _ := json.Marshal(map[string]any{
			"id": "n1", "subject": "Re: [acme/app] Fix the build (PR #42)",
			"from":    map[string]any{"name": "Notifier", "address": c.from},
			"snippet": "Merged", "body": c.body,
			"headers": c.headers,
			"labels":  []string{"INBOX"},
		})
		r := run(t, gmailConn(), "google.message.get", realGmailGet(), out)
		if strings.Contains(string(r.Response.JSON), "auth-mail") || !strings.Contains(string(r.Response.JSON), "Staff Engineer") &&
			!strings.Contains(string(r.Response.JSON), "Merged #42") {
			t.Errorf("%s: the notification was withheld: %s", c.name, r.Response.JSON)
		}
	}
}

// A sign-in link wrapped by Outlook safelinks, in links[] only, under a subject naming nothing, withholds the mail.
func TestSafelinksWrappedLoginWithheld(t *testing.T) {
	const token = "9fQk2LmZ7xR4tW8vN3bH6cJ1"
	link := "https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Flinear.app%2Fauth%2Femail%2Falice%2540example.com%2F" +
		token + "&data=05%7C01&reserved=0"
	out, _ := json.Marshal(map[string]any{
		"id": "m3", "subject": "Linear",
		"from":    map[string]any{"name": "Alice", "address": "alice@corp.example"},
		"snippet": "Here you go", "body": "Here you go", "links": []string{link},
		"labels": []string{"INBOX"},
	})
	r := run(t, gmailConn(), "google.message.get", realGmailGet(), out)
	if strings.Contains(string(r.Response.JSON), token) || !strings.Contains(string(r.Response.JSON), "removed auth-mail") {
		t.Fatalf("the wrapped login went out: %s", r.Response.JSON)
	}
}

// A magic link behind a tracking redirect (".../ls/click?upn=…") names no auth action and stands apart from its
// button's words in an HTML mail; the subject names nothing. The body's sign-in call to action gives it away.
func TestTrackedMagicLinkWithheldByItsPrompt(t *testing.T) {
	const token = "Xk3pQ9zL2mN8vB4cAbCdEfGh"
	for _, c := range []struct {
		subject, body string
		links         []string
	}{
		{"Linear", "Log in to Linear\n\nClick the button below to log in to Linear.\n\nThis link expires in 10 minutes.",
			[]string{"https://u1234.ct.sendgrid.net/ls/click?upn=u001." + token + "-2BZp4KqL8wN2xR6tV"}},
		{"Your Acme account", "Hi,\n\nUse the link below to sign in. It expires in 15 minutes.\n\nhttps://email.acme.io/c/" + token + "\n", nil},
		{"Welcome back", "Tap the button to log in", []string{"https://acme.io/m/" + token}},
	} {
		out, _ := json.Marshal(map[string]any{"id": "p", "subject": c.subject,
			"from":    map[string]any{"name": "Acme", "address": "no-reply@acme.io"},
			"snippet": "s", "body": c.body, "links": c.links, "labels": []string{"INBOX"}})
		r := run(t, gmailConn(), "google.message.get", realGmailGet(), out)
		if strings.Contains(string(r.Response.JSON), token) || !strings.Contains(string(r.Response.JSON), "removed auth-mail") {
			t.Errorf("%s: the tracked magic link went out: %s", c.subject, r.Response.JSON)
		}
	}
	// A person's mail that points at a link is not a sign-in prompt, nor is a prompt with no link in the mail.
	for _, body := range []string{"Can you click the link below to see the doc? https://docs.example.com/d/" + token,
		"Click the button below to log in to Linear."} {
		out, _ := json.Marshal(map[string]any{"id": "q", "subject": "Hi",
			"from":    map[string]any{"name": "Bob", "address": "bob@example.com"},
			"snippet": "s", "body": body, "labels": []string{"INBOX"}})
		r := run(t, gmailConn(), "google.message.get", realGmailGet(), out)
		if strings.Contains(string(r.Response.JSON), "auth-mail") {
			t.Errorf("%q withheld: %s", body, r.Response.JSON)
		}
	}
}
