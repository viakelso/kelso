package pipeline_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/pipeline"
)

func TestSafeSummary(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{`Comment on acme/api#7: "LGTM"`, `Comment on acme/api#7: "LGTM"`},
		{"token " + canary.GitHubPAT("s"), "token [redacted]"},
		{"two\nlines\tand\rtabs", "two lines and tabs"},
		{"zero\u200bwidth", "zero\u200bwidth"}, // raw: escaped once, where it is shown
		{`back\slash`, `back\slash`},
		{"key " + strings.Repeat("ab12", 10), "key [redacted]"},
		{"card 4111 1111 1111 1111 ok", "card [redacted] ok"},
	}
	for _, c := range cases {
		if got := pipeline.SafeSummary(c.in); got != c.want {
			t.Errorf("SafeSummary(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// A long run that is one of the call's target ids (a Notion page's UUID) stays; the same shape elsewhere doesn't.
	page := "7a5c0000-0000-4000-8000-000000000001"
	if got := pipeline.SafeSummary("Update Notion page "+page, page); got != "Update Notion page "+page {
		t.Errorf("target id: %q", got)
	}
	if got := pipeline.SafeSummary("Update Notion page "+page, "7a5c0000-0000-4000-8000-000000000002"); got != "Update Notion page [redacted]" {
		t.Errorf("not a target: %q", got)
	}
	// A target the caller chooses as text (a label) isn't an id: a long run is redacted even when it is one.
	label := "release-candidate-label-for-the-winter-build"
	if got := pipeline.SafeSummary("Add label "+label, label); got != "Add label [redacted]" {
		t.Errorf("text target: %q", got)
	}
	long := pipeline.SafeSummary(strings.Repeat("word ", 1000))
	if n := utf8.RuneCountInString(long); n != pipeline.MaxSummary || !strings.HasSuffix(long, "…") {
		t.Fatalf("cap: %d runes", n)
	}
}

func FuzzSafeSummary(f *testing.F) {
	for _, s := range []string{"", "a\u202eb", canary.SlackBot("f"), "\xff\xfe", strings.Repeat("x", 5000)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := pipeline.SafeSummary(s)
		if !utf8.ValidString(out) || utf8.RuneCountInString(out) > pipeline.MaxSummary || strings.ContainsAny(out, "\n\r\t") {
			t.Fatalf("SafeSummary(%q) = %q", s, out)
		}
	})
}

// A secret an agent writes into an op's free text reaches neither the audit log nor the approval summary nor the
// response: summaries are scanned before anything stores or shows them.
func TestSecretsInFreeTextNeverReachTheAuditLog(t *testing.T) {
	secret := canary.GitHubPAT("summary")
	in := map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "here " + secret}

	w := newWorld(t) // writes are held
	resp, err := w.call("github.issue.comment.create", in)
	if err != nil || resp.Approval == nil {
		t.Fatalf("%+v %v", resp, err)
	}
	a, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	canary.AssertAbsent(t, "approval summary", []byte(a.Summary+resp.Approval.Summary))

	w = newWorld(t)
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}}
	}
	w.router.Func = okJSON(`{"id":1,"body":"here","user":{"login":"a"}}`)
	if _, err := w.call("github.issue.comment.create", in); err != nil {
		t.Fatal(err)
	}
	es := w.audit.Entries()
	if len(es) == 0 {
		t.Fatal("no audit entry")
	}
	b, _ := json.Marshal(es)
	canary.AssertAbsent(t, "audit entries", b)
	if !strings.Contains(string(b), "[redacted]") {
		t.Fatalf("summary not in the entry: %s", b)
	}
}

// The summary handed to the approvals service is raw text: the service's view escapes it once (screen.EscapeLine),
// so the approver never sees "\\u{200B}" for a zero-width space typed by the agent.
func TestHeldSummaryIsEscapedOnlyByTheView(t *testing.T) {
	w := newWorld(t)
	resp, err := w.call("github.issue.comment.create", map[string]any{"owner": "acme", "name": "api", "number": 7,
		"body": `a\b` + "\u200bc"})
	if err != nil || resp.Approval == nil {
		t.Fatalf("%+v %v", resp, err)
	}
	a, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.Summary, `a\b`) || strings.Contains(a.Summary, `\u{`) || strings.Contains(a.Summary, `\\`) {
		t.Fatalf("held summary %q", a.Summary)
	}
}
