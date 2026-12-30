package e2e

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
)

// TestRulesFollowCovers: through the real gateway, over REST and MCP, a rule that denies an operation also refuses one
// that covers it, for a write (nothing reaches the service) and a read; the refusal names the operation whose rule
// decided. It catches a gateway whose policies are compiled without the covers of its connectors.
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
}
