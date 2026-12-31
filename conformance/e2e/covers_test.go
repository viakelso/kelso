package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
)

// TestRulesFollowCovers: through the real gateway, over REST and MCP, a rule that denies an operation also refuses one
// that covers it, for a write (nothing reaches the service) and a read; the refusal names the operation whose rule
// decided, and so does the approval of a call that such a rule holds, to the person who decides it. A write that covers
// it for some calls is refused for those alone. It catches a gateway whose policies are compiled without the covers of
// its connectors.
//
// A write that answers with an item nobody may read runs, and its answer says what was done, what it leaves out and by
// which rule, the same over both.
func TestRulesFollowCovers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/workspace-settings", stepUp: true,
		body: map[string]any{"shared_person_accounts": true}})
	slack := w.createAtGateway(b, "slack", "slack", "full-access")
	w.sealCredential(b, slack.ID, h.sas, fakes.SlackUserViewToken)
	gh := w.createAtGateway(b, "github", "github", "full-access")
	w.sealCredential(b, gh.ID, h.sas, fakes.GitHubToken)
	for _, id := range []string{slack.ID, gh.ID} {
		cj, _ := json.Marshal(readWriteCeiling())
		h.cmd(string(cj), "ceiling", "apply", "--connection", id)
		w.waitConnection(b, id, "read_write", func(c connection) bool {
			return c.StoredCeiling != nil && c.StoredCeiling.Access == "read_write"
		})
	}
	cli := w.newCLI("cli")
	cli.login(b)
	cli.loginAdmin(b)
	cli.addRule(nil, map[string]any{"id": "no-post", "outcome": "deny",
		"match": map[string]any{"op": map[string]any{"id": []string{"slack.message.post"}}}})
	cli.addRule(nil, map[string]any{"id": "no-pulls", "outcome": "deny",
		"match": map[string]any{"op": map[string]any{"id": []string{"github.pull.list"}}}})
	cli.addRule(b, map[string]any{"id": "ask-messages", "outcome": "ask",
		"match": map[string]any{"op": map[string]any{"id": []string{"slack.message.list"}}}})
	cli.addRule(nil, map[string]any{"id": "no-old-question", "outcome": "deny", "when": fmt.Sprintf("has(args.number) && args.number == %d", fakes.GitHubIssueClosed),
		"match": map[string]any{"op": map[string]any{"id": []string{"github.issue.get"}}}})
	cli.addRule(nil, map[string]any{"id": "no-close", "outcome": "deny", "when": fmt.Sprintf("!has(args.number) || args.number != %d", fakes.GitHubIssueClosed),
		"match": map[string]any{"op": map[string]any{"id": []string{"github.issue.close"}}}})
	ag, _ := cli.newAgent("rest", "--connections", "slack,github", "--ttl", "1h", "--resource", "api")
	_, dir := cli.newAgent("mcp", "--connections", "slack,github", "--ttl", "1h", "--resource", "mcp")
	mc := w.mcp(dir)
	mc.request("server/discover", nil)

	repo := map[string]any{"owner": "kelso-test", "name": "widgets"}
	for _, c := range []struct {
		op, class, con, rule, as string
		in                       map[string]any
		route                    string
	}{
		{"slack.message.post", "write", "slack", "no-post", "", map[string]any{"channel": fakes.SlackDM, "text": "to the channel"}, "/api/chat.postMessage"},
		{"slack.dm.message.post", "write", "slack", "no-post", "slack.message.post", map[string]any{"user": fakes.SlackOutsiderID, "text": "to the user"}, "/api/chat.postMessage"},
		{"github.pull.list", "read", "github", "no-pulls", "", repo, "/repos/kelso-test/widgets/pulls"},
		{"github.issue.list", "read", "github", "no-pulls", "github.pull.list", repo, "/repos/kelso-test/widgets/issues"},
	} {
		want := c.rule
		if c.as != "" {
			want += ", decided as " + c.as
		}
		r := ag.op(c.con, c.op, c.in)
		if r.status != http.StatusForbidden || !strings.Contains(string(r.body), `"policy_denied"`) || !strings.Contains(string(r.body), `"`+want+`"`) {
			t.Errorf("REST %s: %d %s, want %q", c.op, r.status, r.body, want)
		}
		if m := mc.op(c.op, c.class, c.con, c.in); !m.isError || !strings.Contains(string(m.raw), want) {
			t.Errorf("MCP %s: error %v %s, want %q", c.op, m.isError, m.raw, want)
		}
		host, method := fakes.HostGitHubAPI, http.MethodGet
		if c.con == "slack" {
			host, method = fakes.HostSlack, http.MethodPost
		}
		if n := w.countRequests(host, method, c.route); n != 0 {
			t.Errorf("%s: %d requests reached %s", c.op, n, c.route)
		}
	}

	closing := map[string]any{"owner": "kelso-test", "name": "widgets", "number": fakes.GitHubIssueClosed}
	rest := ag.op("github", "github.issue.close", closing)
	over := mc.op("github.issue.close", "write", "github", closing)
	if rest.status != http.StatusOK || over.isError {
		t.Errorf("closing an issue that may not be read: %d %s; MCP %s", rest.status, rest.body, over.raw)
	}
	for by, answer := range map[string]string{"REST": string(rest.body), "MCP": string(over.raw)} {
		for _, want := range []string{"kelso:withheld read-not-allowed", "read_not_allowed", "no-old-question", "closed"} {
			if !strings.Contains(answer, want) {
				t.Errorf("%s: the answer lacks %q: %s", by, want, answer)
			}
		}
		if strings.Contains(answer, "Old question") || strings.Contains(answer, "Resolved.") {
			t.Errorf("%s: the answer shows the issue: %s", by, answer)
		}
	}
	if n := w.countRequests(fakes.HostGitHubAPI, http.MethodPatch, fmt.Sprintf("/repos/kelso-test/widgets/issues/%d", fakes.GitHubIssueClosed)); n != 2 {
		t.Errorf("%d requests closed the issue, want 2", n)
	}

	r := ag.op("slack", "slack.thread.get", map[string]any{"channel": fakes.SlackDM, "ts": "1700000000.000100"})
	if r.status != http.StatusAccepted {
		t.Fatalf("a thread, with a rule that asks for messages: %d %s, want 202", r.status, r.body)
	}
	var held heldCall
	r.decode(t, &held)
	var shown struct {
		Rules     []string `json:"rules"`
		DecidedAs []string `json:"decided_as"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/approvals/{approval}",
		params: map[string]string{"approval": held.Approval.ID}}).decode(t, &shown)
	if !slices.Contains(shown.Rules, "ask-messages") || !slices.Equal(shown.DecidedAs, []string{"slack.message.list"}) {
		t.Errorf("the approval names %v as %v, want ask-messages as slack.message.list", shown.Rules, shown.DecidedAs)
	}

	// A field update is refused as a close only when it sets the state; one of the title reaches GitHub. Another agent
	// reads the item's version, so that nothing the callers read is part of the decision.
	reader, _ := cli.newAgent("reader", "--connections", "github", "--ttl", "1h", "--resource", "api")
	issue := fmt.Sprintf("/repos/kelso-test/widgets/issues/%d", fakes.GitHubIssuePlain)
	update := func(fields map[string]any) map[string]any {
		r := reader.op("github", "github.issue.get", map[string]any{"owner": "kelso-test", "name": "widgets", "number": fakes.GitHubIssuePlain, "fields": "full"})
		m := regexp.MustCompile(`"updated_at":\s*"([^"]+)"`).FindSubmatch(r.body)
		if r.status != http.StatusOK || m == nil {
			t.Fatalf("read the issue: %d %s", r.status, r.body)
		}
		return map[string]any{"owner": "kelso-test", "name": "widgets", "number": fakes.GitHubIssuePlain, "if_updated_at": string(m[1]), "fields": fields}
	}
	const refused = "no-close, decided as github.issue.close"
	byUpdate := map[string]any{"title": "Closed by an update", "state": "closed"}
	if r := ag.op("github", "github.issue.update", update(byUpdate)); r.status != http.StatusForbidden || !strings.Contains(string(r.body), refused) {
		t.Errorf("REST update that closes: %d %s", r.status, r.body)
	}
	if m := mc.op("github.issue.update", "write", "github", update(byUpdate)); !m.isError || !strings.Contains(string(m.raw), refused) {
		t.Errorf("MCP update that closes: error %v %s", m.isError, m.raw)
	}
	if n := w.countRequests(fakes.HostGitHubAPI, http.MethodPatch, issue); n != 0 {
		t.Errorf("%d refused updates reached GitHub", n)
	}
	if r := ag.op("github", "github.issue.update", update(map[string]any{"title": "Named over REST"})); r.status != http.StatusOK {
		t.Errorf("REST update of the title: %d %s", r.status, r.body)
	}
	if m := mc.op("github.issue.update", "write", "github", update(map[string]any{"title": "Named over MCP"})); m.isError {
		t.Errorf("MCP update of the title: %s", m.raw)
	}
	if n := w.countRequests(fakes.HostGitHubAPI, http.MethodPatch, issue); n != 2 {
		t.Errorf("%d updates of the title reached GitHub, want 2", n)
	}
}
