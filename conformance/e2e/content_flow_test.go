package e2e

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
)

// TestContentFlow runs the content flow (10 Data rules), against the real gateway, broker and CLI: a configured value
// rule, a lock and a withhold change what an agent reads, and one withheld item is released once, by approval.
func TestContentFlow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	step := func(s string) { t.Logf("=== %s", s) }

	step("install with the owner's passkey; a broker, GitHub, and an agent that may ask for withheld values")
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	gh := w.addGitHubAtBroker(b, h, "github")
	cli := w.newCLI("owner-cli")
	cli.login(b, "--scope", "ops:read ops:write catalog:read approvals:wait content:release")
	ag, _ := cli.newAgent("content-agent", "--connections", gh.Label, "--ttl", "1h", "--resource", "api",
		"--scope", "ops:read ops:write catalog:read approvals:wait content:release")
	admin := w.newCLI("admin-cli")
	admin.login(b)
	admin.loginAdmin(b)
	get := func(number int) string {
		t.Helper()
		r := ag.op(gh.Label, "github.issue.get", map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo, "number": number})
		if r.status != http.StatusOK {
			t.Fatalf("issue %d: %d %s", number, r.status, r.body)
		}
		return string(r.body)
	}

	step("an issue that carries a one-time code (written by the agent, approved)")
	const code = "482913"
	r := ag.op(gh.Label, "github.issue.create", map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo,
		"title": "Deploy blocked", "body": "Deploy blocked. Your verification code is " + code})
	if r.status != http.StatusAccepted {
		t.Fatalf("issue create: %d %s, want 202", r.status, r.body)
	}
	var held heldCall
	r.decode(t, &held)
	b.approve(held.Approval.ID, "github.issue.create")
	done := ag.wait(held.Approval.ID)
	m := regexp.MustCompile(`number:(\d+)`).FindStringSubmatch(fmt.Sprint(done["result"]))
	if status(done) != "executed" || m == nil {
		t.Fatalf("the issue with the code: %v", done)
	}
	var otpIssue int
	fmt.Sscan(m[1], &otpIssue) //nolint:errcheck // the regexp matched digits

	step("an admin's keep rule lets the code through; a lock on the repository takes it out again")
	admin.applyPolicy(b, func(doc map[string]any) {
		masking(doc)["rules"] = append(list(masking(doc)["rules"]), map[string]any{"name": "keep-codes",
			// Narrower than the default rule for codes (a keep applies only from a narrower match): the body only.
			"match": map[string]any{"connection": gh.Label, "path": "body", "detector": "otp"}, "action": "keep"})
	})
	if out := get(otpIssue); !strings.Contains(out, code) {
		t.Fatalf("with the keep rule the code doesn't reach the agent: %s", out)
	}
	admin.applyPolicy(nil, func(doc map[string]any) {
		masking(doc)["locks"] = append(list(masking(doc)["locks"]), map[string]any{"connection": gh.Label,
			"scope": map[string]any{"repo": "*"}, "never_pass": []string{"otp"}})
	})
	if out := get(otpIssue); strings.Contains(out, code) || !strings.Contains(out, "[kelso:removed") {
		t.Fatalf("under the lock the code reaches the agent, or no marker says it was removed: %s", out)
	}

	step("a value rule removes a field; a withhold keeps one back with a marker")
	admin.applyPolicy(nil, func(doc map[string]any) {
		masking(doc)["rules"] = append(list(masking(doc)["rules"]),
			map[string]any{"name": "panic-reports", "match": map[string]any{"connection": gh.Label, "path": "body",
				"value": map[string]any{"glob": "*panic*"}}, "action": "drop", "unit": "field"},
			map[string]any{"name": "retry-notes", "match": map[string]any{"connection": gh.Label, "path": "body",
				"value": map[string]any{"glob": "Retries*"}}, "action": "withhold", "unit": "field"})
	})
	if out := get(fakes.GitHubIssuePlain); strings.Contains(out, "Actual: panic.") || !strings.Contains(out, "[kelso:removed rule:panic-reports]") {
		t.Fatalf("the value rule: %s", out)
	}
	out := get(fakes.GitHubPull)
	wm := regexp.MustCompile(`\[kelso:withheld retry-notes (w_[a-z2-7]+)\]`).FindStringSubmatch(out)
	if wm == nil || strings.Contains(out, "Retries uploads") {
		t.Fatalf("the withhold: %s", out)
	}

	step("the agent asks for the withheld value; the owner approves; it is released once")
	rel := callWith(w, ag.c, "POST", "/v1/content/releases", map[string]any{"withheld_id": wm[1]}, nil)
	if rel.status != http.StatusAccepted {
		t.Fatalf("release request: %d %s, want 202", rel.status, rel.body)
	}
	var release heldCall
	rel.decode(t, &release)
	b.approve(release.Approval.ID, "kelso.content.release")
	done = ag.wait(release.Approval.ID)
	if status(done) != "executed" || !strings.Contains(fmt.Sprint(done), "Retries uploads three times with backoff.") {
		t.Fatalf("the released value: %v", done)
	}
	if again := callWith(w, ag.c, "POST", "/v1/content/releases", map[string]any{"withheld_id": wm[1]}, nil); again.status/100 == 2 {
		t.Fatalf("the released value was asked for again: %d %s", again.status, again.body)
	}
}

// masking returns doc's masking section, creating it.
func masking(doc map[string]any) map[string]any {
	m, _ := doc["masking"].(map[string]any)
	if m == nil {
		m = map[string]any{}
		doc["masking"] = m
	}
	return m
}

// list is v as a JSON array (nil when absent).
func list(v any) []any {
	l, _ := v.([]any)
	return l
}
