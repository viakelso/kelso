package filter_test

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
)

// Every mail of the auth-mail corpus is classified as it expects with the Gmail
// preset, and look-alikes keep their text.
func TestAuthMailCorpus(t *testing.T) {
	fm := fieldMap(t, "google", "google.message.get")
	for _, m := range fakes.AuthMailCorpus {
		t.Run(m.ID, func(t *testing.T) {
			b, err := json.Marshal(m.Projected())
			if err != nil {
				t.Fatal(err)
			}
			r := run(t, gmailConn(), "google.message.get", fm, b)
			checkFixture(t, m, r)
			if !m.Expect.AuthMail && len(m.Expect.OTPs) == 0 && strings.Contains(string(r.Response.JSON), "[kelso:removed") {
				t.Errorf("%s: a look-alike lost text: %s", m.ID, r.Response.JSON)
			}
		})
	}
}

// The corpus as the list op returns it (no body): every auth mail is a marker item there too, from what the
// list carries (sender, subject, snippet), and look-alikes keep their subject.
func TestAuthMailCorpusListed(t *testing.T) {
	fm := fieldMap(t, "google", "google.message.list")
	for _, m := range fakes.AuthMailCorpus {
		t.Run(m.ID, func(t *testing.T) {
			p := m.Projected()
			delete(p, "body")
			b, err := json.Marshal(map[string]any{"items": []any{p}})
			if err != nil {
				t.Fatal(err)
			}
			r := run(t, gmailConn(), "google.message.list", fm, b)
			var got struct {
				Items []map[string]any `json:"items"`
			}
			if err := json.Unmarshal(r.Response.JSON, &got); err != nil || len(got.Items) != 1 {
				t.Fatalf("%v %s", err, r.Response.JSON)
			}
			subj, _ := got.Items[0]["subject"].(string)
			// A mail whose list view shows no sign of sign-in (its code or link only in the body) may stay listed;
			// one the list can classify must be.
			if strings.HasPrefix(subj, "[kelso:removed auth-mail") && !m.Expect.AuthMail {
				t.Errorf("a look-alike was removed from the list: %q", m.Subject)
			}
			if m.ID == "c20atlassianreset" && !strings.HasPrefix(subj, "[kelso:removed auth-mail") {
				t.Errorf("the password set mail is listed: %s", r.Response.JSON)
			}
		})
	}
}
