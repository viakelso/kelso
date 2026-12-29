package filter_test

import (
	"context"
	"encoding/json"
	"fmt"
	"mime/quotedprintable"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
	"viakelso.com/kelso/screen/internal/cputime"
)

// mail returns a google.message.get output with the given sender, subject and body.
func mail(from, subject, body string) []byte {
	b, _ := json.Marshal(map[string]any{"id": "m-review", "thread_id": "t-review", "from": from, "to": "me@example.com",
		"subject": subject, "date": "Thu, 15 Jan 2026 09:30:00 +0000", "labels": []string{"INBOX"},
		"snippet": strings.ToValidUTF8(body[:min(len(body), 100)], ""), "body": body, "headers": []any{}})
	return b
}

const googleStyleHTML = `<html><body><table width="100%"><tr><td align="center"><img src="logo.png" alt="Google"></td></tr>
<tr><td style="font-size:24px">Verify your email</td></tr>
<tr><td><p>Google received a request to use <b>me@example.com</b> as a recovery email.</p>
<p>Use this code to finish setting up this recovery email:</p></td></tr>
<tr><td style="font-size:36px;letter-spacing:4px"><b>G-482913</b></td></tr>
<tr><td><p>This code will expire in 24 hours.</p></td></tr></table></body></html>`

// A Google-style verification mail never leaks under the Gmail lock, whoever sent it.
func TestGoogleStyleVerificationMail(t *testing.T) {
	fm := fieldMap(t, "google", "google.message.get")
	for name, out := range map[string][]byte{
		"from google":   mail("Google <no-reply@accounts.google.com>", "Email verification code: G-482913", googleStyleHTML),
		"forwarded":     mail("Alice <alice@example.com>", "Fwd: see below", "FYI\n\n"+googleStyleHTML),
		"plain spacing": mail("Alice <alice@example.com>", "hi", "Your verification code\n\n\n\n482913\n\nIt expires soon."),
		"table cells":   mail("Alice <alice@example.com>", "hi", "<table><tr><td>Verification code</td><td>&nbsp;</td><td>482913</td></tr></table>"),
	} {
		t.Run(name, func(t *testing.T) {
			r := run(t, gmailConn(), "google.message.get", fm, out)
			for _, b := range [][]byte{r.Response.JSON, r.Log} {
				if strings.Contains(string(b), "482913") {
					t.Fatalf("code survived: %s", b)
				}
			}
			got := decode(t, r.Response.JSON)
			if got["id"] != "m-review" || got["thread_id"] != "t-review" {
				t.Errorf("ids must stay: %v", got)
			}
		})
	}
}

// A Slack-style ABC-DEF confirmation code is removed.
func TestSlackStyleConfirmationCode(t *testing.T) {
	fm := fieldMap(t, "google", "google.message.get")
	for name, out := range map[string][]byte{
		"from slack": mail("Slack <no-reply@slack.com>", "Slack confirmation code: ABC-DEF",
			"<p>Confirm your email address</p><p>Your confirmation code is below — enter it in your open browser window.</p><div>ABC-DEF</div>"),
		"forwarded": mail("Bob <bob@example.com>", "Fwd", "here you go\n\nconfirmation code\n\nABC-DEF\n\nthanks"),
	} {
		t.Run(name, func(t *testing.T) {
			r := run(t, gmailConn(), "google.message.get", fm, out)
			for _, b := range [][]byte{r.Response.JSON, r.Log} {
				if strings.Contains(string(b), "ABC-DEF") {
					t.Fatalf("code survived: %s", b)
				}
			}
		})
	}
}

// A nested keep path keeps only that path; ids are always kept; everything else of the dropped item
// goes, and the marker lands at the nested subject and body paths.
func TestNestedKeepPaths(t *testing.T) {
	fm := screen.FieldMap{
		FreeText: []string{"items[*].meta.subject", "items[*].content.body"},
		Item: &manifest.ItemMap{Path: "items[*]", Sender: "meta.from", Subject: "meta.subject",
			Keep:   []string{"meta.from", "meta.date", "labels[*].name", "parts[kind=summary].title"},
			Fields: map[string]string{"body": "content.body"}},
	}
	out, _ := json.Marshal(map[string]any{"items": []any{map[string]any{
		"id": "i1", "threadId": "t1",
		"meta":        map[string]any{"from": "no-reply@accounts.example.com", "to": "me@example.com", "date": "2026-01-15", "subject": "Your sign-in code"},
		"content":     map[string]any{"body": "Your sign-in code is 482913.", "html": "<b>482913</b>"},
		"labels":      []any{map[string]any{"name": "INBOX", "note": "secret note"}, map[string]any{"name": "UNREAD", "note": "x"}},
		"parts":       []any{map[string]any{"kind": "body", "title": "full text 482913"}, map[string]any{"kind": "summary", "title": "Sign-in", "extra": "482913"}},
		"attachments": []any{"code.txt"},
	}}})
	r := runOp(t, conn(), agentOp, fm, out)
	var got struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(r.Response.JSON, &got); err != nil {
		t.Fatal(err)
	}
	it := got.Items[0]
	want := `{"id":"i1","threadId":"t1",` +
		`"content":{"body":"[kelso:removed auth-mail: sign-in code from accounts.example.com]"},` +
		`"labels":[{"name":"INBOX"},{"name":"UNREAD"}],` +
		`"meta":{"date":"2026-01-15","from":"no-reply@accounts.example.com","subject":"[kelso:removed auth-mail: sign-in code from accounts.example.com]"},` +
		`"parts":[{"title":"Sign-in"}]}`
	var w map[string]any
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	if a, b := jsonString(it), jsonString(w); a != b {
		t.Fatalf("item\n got %s\nwant %s", a, b)
	}
	if strings.Contains(string(r.Log), "482913") || strings.Contains(string(r.Log), "secret note") {
		t.Fatalf("log keeps dropped content: %s", r.Log)
	}
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Property: the log never reveals a value the response removes, whatever the sinks of the rules.
func TestLogNeverRevealsWhatResponseRemoves(t *testing.T) {
	fm := screen.FieldMap{FreeText: []string{"items[*].body"}, Authors: map[string]string{"items[*].body": "items[*].author"}}
	values := []string{"alice@example.com", "bob@example.org", "4111 1111 1111 1111", "+1 415 555 0134", "482913"}
	actions := []screen.Action{screen.ActionDrop, screen.ActionMask, screen.ActionWithhold, screen.ActionKeep, screen.ActionFlag}
	kinds := []string{screen.KindEmail, screen.KindCard, screen.KindPhone}
	sinks := [][]string{nil, {"log"}, {"response"}, {"log", "response"}}
	rapid.Check(t, func(t *rapid.T) {
		var rules []screen.DataRule
		for i := range rapid.IntRange(0, 5).Draw(t, "rules") {
			r := screen.DataRule{Name: fmt.Sprintf("r%d", i), Action: rapid.SampledFrom(actions).Draw(t, "action"),
				Match: screen.Match{Detector: &screen.DetectorMatch{Kind: rapid.SampledFrom(kinds).Draw(t, "kind")}},
				Sinks: rapid.SampledFrom(sinks).Draw(t, "sinks")}
			if rapid.Bool().Draw(t, "narrow") {
				r.Match.From = []string{"a*"}
			}
			rules = append(rules, r)
		}
		var items []map[string]any
		for range rapid.IntRange(1, 3).Draw(t, "items") {
			var parts []string
			for range rapid.IntRange(1, 4).Draw(t, "parts") {
				parts = append(parts, rapid.SampledFrom(values).Draw(t, "value"))
			}
			items = append(items, map[string]any{"body": "note: " + strings.Join(parts, " and "),
				"author": rapid.SampledFrom([]string{"alice", "bob"}).Draw(t, "author")})
		}
		out, _ := json.Marshal(map[string]any{"items": items})
		c := screen.Connection{ID: "c", Label: "c", Rules: rules}
		r := filter.New().Run(context.Background(), c, screen.Op{ID: "x.y", PrincipalKind: "agent"}, fm, out)
		for _, v := range values {
			if !strings.Contains(string(r.Response.JSON), v) && strings.Contains(string(r.Log), v) {
				t.Fatalf("log reveals %q that the response removes\nresponse %s\nlog %s", v, r.Response.JSON, r.Log)
			}
		}
	})
}

// Property: a code planted next to a keyword in plain text, HTML or a quoted-printable
// MIME part, with random layout, never survives the filter.
func TestPlantedCodeIsRemoved(t *testing.T) {
	keywords := []string{"verification code", "Your sign-in code", "security code", "одноразовый код", "Bestätigungscode",
		"código de verificación", "code de vérification", "one-time password", "OTP", "2FA code"}
	gaps := []string{" ", ": ", "\n\n", "\n\n\n", " is ", ":\n\n", "\t"}
	fm := screen.FieldMap{FreeText: []string{"body"}}
	rapid.Check(t, func(t *rapid.T) {
		code := fmt.Sprintf("%06d", rapid.IntRange(100000, 999999).Draw(t, "code"))
		kw := rapid.SampledFrom(keywords).Draw(t, "keyword")
		gap := rapid.SampledFrom(gaps).Draw(t, "gap")
		text := kw + gap + code
		if rapid.Bool().Draw(t, "after") {
			text = code + gap + "is your " + kw
		}
		var body string
		switch rapid.IntRange(0, 3).Draw(t, "layout") {
		case 0:
			body = "Hello,\n\n" + text + "\n\nThanks"
		case 1:
			body = "<html><body><p>Hello</p><table><tr><td>" + strings.ReplaceAll(text, code, "</td></tr><tr><td><b>"+code+"</b>") +
				"</td></tr></table></body></html>"
		case 2:
			body = "<div>" + strings.ReplaceAll(text, "\n", "<br>") + "</div>"
		default:
			var qp strings.Builder
			w := quotedprintable.NewWriter(&qp)
			_, _ = w.Write([]byte("<p>Hello</p><p>" + text + "</p>"))
			_ = w.Close()
			body = "MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" + qp.String()
		}
		out, _ := json.Marshal(map[string]any{"body": body})
		r := filter.New().Run(context.Background(), screen.Connection{ID: "c", Label: "c"}, screen.Op{ID: "x.y"}, fm, out)
		var got map[string]string
		_ = json.Unmarshal(r.Response.JSON, &got)
		if strings.Contains(got["body"], code) {
			t.Fatalf("code %s survived in %q", code, got["body"])
		}
	})
}

// A token in a short structured string is removed too.
func TestSecretInShortField(t *testing.T) {
	tok := "ghp_" + strings.Repeat("aB3dE5", 6)
	out, _ := json.Marshal(map[string]any{"items": []any{map[string]any{"id": 1, "title": "t", "body": "b", "repo": "acme/api",
		"user": map[string]any{"login": "octo"}, "deploy_key": tok}}})
	r := runOp(t, conn(), agentOp, issueFM, out)
	if strings.Contains(string(r.Response.JSON), tok) || strings.Contains(string(r.Log), tok) {
		t.Fatalf("token survived: %s", r.Response.JSON)
	}
}

// Hostile 1 MiB bodies stay within a per-KB budget of CPU time (scaled under -race). CPU time, not wall
// time: a loaded host delays the run but does not add work, while quadratic behaviour would exceed it many times.
func TestHostileBodiesAreLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	const msPerKB = 4
	for name, unit := range map[string]string{
		"api_key":  "api_key=",
		"token":    "token ",
		"password": "password: ",
		"otp":      "otp 1234 ",
		"code":     "code: 4829 ",
		"urls":     "https://a.example/login?code=482913&token=x ",
		"markers":  "[kelso:removed otp] ",
		"dots":     "aaaaaaaaaaaaaaaaaaaaaaaaa.bbbbbb.",
	} {
		t.Run(name, func(t *testing.T) {
			body := strings.Repeat(unit, (filter.DefaultMaxFieldBytes-64)/len(unit))
			out, _ := json.Marshal(map[string]any{"body": body})
			start := cputime.Now(t)
			r := filter.New().Run(context.Background(), screen.Connection{ID: "c"}, screen.Op{ID: "x"},
				screen.FieldMap{FreeText: []string{"body"}}, out)
			d := cputime.Since(t, start)
			if len(r.Screening.Unscreened) != 0 {
				t.Fatalf("not screened: %v", r.Screening.Unscreened)
			}
			if limit := time.Duration(msPerKB*raceSlowdown*len(body)/1024) * time.Millisecond; d > limit {
				t.Fatalf("%v of CPU for %d KB (limit %v)", d, len(body)/1024, limit)
			}
			t.Logf("%v of CPU for %d KB", d, len(body)/1024)
		})
	}
}
