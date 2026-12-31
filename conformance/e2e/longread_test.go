package e2e

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

// TestLongReadFollowsCoveredReads: through the real gateway, over REST and MCP, a long read that is itself allowed is
// refused where a rule denies one of the reads whose content it returns, and held where one asks; nothing is sent and
// nothing of the content comes out until a person has approved, and then the next page needs nobody (39 Rules, filters,
// taint and approvals). Each rule holds for a repository of its own.
func TestLongReadFollowsCoveredReads(t *testing.T) {
	t.Parallel()
	const read = "github.repo.activity.list"
	covered := []string{"github.issue.list", "github.issue.get", "github.pull.list", "github.pull.get", "github.issue.comment.list",
		"github.pull.review.list"}
	repoOf := func(outcome, op string) string { return outcome + "-" + strings.ReplaceAll(op, ".", "-") }

	w := newWorld(t)
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	gh := w.createAtGateway(b, "github", "github", "full-access")
	w.sealCredential(b, gh.ID, h.sas, fakes.GitHubToken)
	cj, _ := json.Marshal(readWriteCeiling())
	h.cmd(string(cj), "ceiling", "apply", "--connection", gh.ID)
	w.waitConnection(b, gh.ID, "read_write", func(c connection) bool {
		return c.StoredCeiling != nil && c.StoredCeiling.Access == "read_write"
	})

	const text = "xxxxxxxxxxxxxxxxxxxx"
	written := time.Now().Add(-time.Hour)
	fill := func(name string) {
		repo := w.fakes.GitHub.Activity(name)
		repo.Write(fakes.GitHubWriteIssue, 0, written, len(text))
		pull := repo.Write(fakes.GitHubWritePull, 0, written, len(text))
		repo.Write(fakes.GitHubWriteReview, pull, written, len(text))
		repo.Write(fakes.GitHubWriteComment, 0, written, len(text))
	}
	cli := w.newCLI("cli")
	cli.login(b)
	cli.loginAdmin(b)
	cli.applyPolicy(b, func(doc map[string]any) {
		rules, _ := doc["rules"].([]any)
		rules = append(rules, map[string]any{"id": "read-activity", "outcome": "allow",
			"match": map[string]any{"op": map[string]any{"id": []string{read}}}})
		for _, op := range covered {
			for _, outcome := range []string{"deny", "ask"} {
				name := repoOf(outcome, op)
				rules = append(rules, map[string]any{"id": name, "outcome": outcome, "match": map[string]any{
					"op": map[string]any{"id": []string{op}}, "targets": map[string]any{"repo": []string{fakes.GitHubOrg + "/" + name}}}})
			}
		}
		doc["rules"] = rules
	})
	ag, _ := cli.newAgent("rest", "--connections", "github", "--ttl", "1h", "--resource", "api")
	_, dir := cli.newAgent("mcp", "--connections", "github", "--ttl", "1h", "--resource", "mcp")
	mc := w.mcp(dir)
	mc.request("server/discover", nil)
	input := func(name string) map[string]any {
		return map[string]any{"owner": fakes.GitHubOrg, "name": name, "since": written.Add(-time.Hour).UTC().Format(time.RFC3339), "limit": 2}
	}
	sent := func(name string) int {
		n := 0
		for _, r := range w.fakes.Requests(fakes.HostGitHubAPI) {
			if strings.HasPrefix(r.Path, "/repos/"+fakes.GitHubOrg+"/"+name+"/") {
				n++
			}
		}
		return n
	}

	fill("free")
	if r := ag.op("github", read, input("free")); r.status != http.StatusOK || !strings.Contains(string(r.body), text) {
		t.Fatalf("a repository no rule names: %d %s", r.status, r.body)
	}
	if m := mc.op(read, "read", "github", input("free")); m.isError || !strings.Contains(m.raw, text) {
		t.Fatalf("over MCP: %v", m)
	}
	for _, op := range covered {
		denied, asks := repoOf("deny", op), repoOf("ask", op)
		fill(denied)
		fill(asks)
		r, m := ag.op("github", read, input(denied)), mc.op(read, "read", "github", input(denied))
		if r.status != http.StatusForbidden || !strings.Contains(string(r.body), denied+", decided as "+op) ||
			!m.isError || !strings.Contains(m.raw, denied+", decided as "+op) {
			t.Errorf("with a deny of %s: REST %d %s, MCP %v", op, r.status, r.body, m)
		}
		held, over := ag.op("github", read, input(asks)), mc.op(read, "read", "github", input(asks))
		if held.status != http.StatusAccepted || over.sc["status"] != "approval_required" {
			t.Errorf("with a rule that asks for %s: REST %d %s, MCP %v", op, held.status, held.body, over)
		}
		for _, answer := range []string{string(r.body), m.raw, string(held.body), over.raw} {
			if strings.Contains(answer, text) {
				t.Errorf("%s: content came out: %s", op, answer)
			}
		}
		if n := sent(denied) + sent(asks); n != 0 {
			t.Errorf("%s: %d requests were sent", op, n)
		}
		if op != "github.issue.comment.list" || held.status != http.StatusAccepted {
			continue
		}
		var call heldCall
		held.decode(t, &call)
		b.approve(call.Approval.ID, read)
		first := ag.wait(call.Approval.ID)
		fj, _ := json.Marshal(first)
		next := findString(first, "next")
		if !strings.Contains(string(fj), text) || next == "" {
			t.Fatalf("the approved page: %s", fj)
		}
		in := input(asks)
		in["cursor"] = next
		if r := ag.op("github", read, in); r.status != http.StatusOK || !strings.Contains(string(r.body), text) {
			t.Errorf("the page after the approved one: %d %s", r.status, r.body)
		}
	}
}

// findString returns the first string under key in v, at any depth.
func findString(v any, key string) string {
	switch v := v.(type) {
	case map[string]any:
		if s, ok := v[key].(string); ok {
			return s
		}
		for _, x := range v {
			if s := findString(x, key); s != "" {
				return s
			}
		}
	case []any:
		for _, x := range v {
			if s := findString(x, key); s != "" {
				return s
			}
		}
	}
	return ""
}
