package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	kelso "viakelso.com/kelso/sdk/go"
)

// TestCoreFlow runs the core path for one person against the real binaries: install, enrol a
// passkey, join a broker, connect GitHub on the broker host with OAuth and adopt it, connect Slack and Gmail from the
// admin, give an agent a narrowed one-hour token, read with content filtering, hold a write for approval and approve
// it once, lose a write's answer (at most once, outcome unknown), verify the audit log and the approval from the CLI,
// restart the broker and the gateway, and refuse a sibling connection for an account another connection pinned.
//
// "Two repositories" is a workspace policy rule for agents (limitAgentRepos), not a property of the agent's token:
// token constraints name connections, ops, a ttl and addresses, and finer limits are policy (05 Constraints). The
// token itself carries the one-hour ttl and the two connections.
func TestCoreFlow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	step := func(s string) { t.Logf("=== %s", s) }

	step("install: kelso-gateway init and serve; enrol the owner's passkey")
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	me := b.enrol(w.enrol)
	if roles := fmt.Sprint(me["roles"]); !strings.Contains(roles, "owner") {
		t.Fatalf("enrolled principal %v is not the owner", me)
	}
	// The code is single use.
	if r := newBrowser(t, w).call(request{method: "POST", route: "/v1/auth/enrol/options",
		body: map[string]any{"enrol_code": w.enrol}}); r.status == http.StatusOK {
		t.Fatal("the enrol code worked twice")
	}
	b.signIn() // a fresh page: a new DPoP key, sign-in with the passkey
	w.owner = b

	step("join a broker: SAS v2 over the gateway identity, approved by the owner")
	h := w.joinBroker(b, "broker-a")

	step("GitHub on the broker host: local app secret, local OAuth against the fake, read_write ceiling, adopt")
	gh := w.addGitHubAtBroker(b, h, "github")
	if gh.Origin != "local" || gh.Status != "active" {
		t.Fatalf("github connection %+v", gh)
	}

	step("CLI: device sign-in pinned to the gateway identity")
	cli := w.newCLI("owner-cli")
	cli.login(b)
	var who map[string]any
	if err := json.Unmarshal([]byte(cli.must("", "whoami", "--json")), &who); err != nil || who["kind"] != "device" {
		t.Fatalf("whoami: %v %v", who, err)
	}

	step("MCP for a person: after kelso login, kelso mcp exchanges the /v1 login for a /mcp token by itself")
	pm := w.mcp(filepath.Join(cli.dir, "config"))
	if tools := pm.listTools(); tools["kelso_approval_wait"] == nil {
		t.Fatalf("the owner's kelso mcp: tools/list has no kelso_approval_wait: %v\nstderr: %s", keysOf(tools), pm.stderr.String())
	}
	pm.close()
	// A standard MCP client of a revision with the initialize handshake (2025-06-18, as most clients still speak):
	// the version is negotiated once, at initialize, and no later request carries _meta.
	for _, version := range []string{"2025-06-18", "2025-11-25", mcpRevision} {
		sm := w.mcp(filepath.Join(cli.dir, "config"))
		init := sm.plainRequest("initialize", map[string]any{"protocolVersion": version, "capabilities": map[string]any{},
			"clientInfo": map[string]any{"name": "standard-client", "version": "1"}})
		res, _ := init["result"].(map[string]any)
		if res == nil || res["protocolVersion"] == nil {
			t.Fatalf("initialize %s: %v\nstderr: %s", version, init, sm.stderr.String())
		}
		sm.notify("notifications/initialized")
		list := sm.plainRequest("tools/list", nil)
		if lr, _ := list["result"].(map[string]any); lr == nil || len(lr["tools"].([]any)) == 0 {
			t.Fatalf("tools/list without _meta after initialize %s (negotiated %v): %v\nstderr: %s", version,
				res["protocolVersion"], list, sm.stderr.String())
		}
		info := sm.plainRequest("tools/call", map[string]any{"name": "kelso_session_info", "arguments": map[string]any{}})
		if ir, _ := info["result"].(map[string]any); ir == nil || ir["isError"] == true {
			t.Fatalf("tools/call without _meta after initialize %s: %v", version, info)
		}
		sm.close()
	}
	// The same client writing its handshake and first request at once, without waiting for the initialize answer
	// (a piped session): kelso mcp holds tools/list until the version is negotiated.
	pipe := w.mcp(filepath.Join(cli.dir, "config"))
	if _, err := io.WriteString(pipe.in, `{"jsonrpc":"2.0","id":101,"method":"initialize","params":{"protocolVersion":"2025-06-18",`+
		`"capabilities":{},"clientInfo":{"name":"piped-client","version":"1"}}}`+"\n"+
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	pipe.id = 101 // the next request is id 102, written before 101's answer is read
	if list := pipe.plainRequest("tools/list", nil); list["result"] == nil {
		t.Fatalf("piped tools/list: %v\nstderr: %s", list, pipe.stderr.String())
	}
	pipe.close()
	if _, stderr, err := cli.run("", "whoami"); err != nil { // the login itself is untouched
		t.Fatalf("whoami after kelso mcp: %v %s", err, stderr)
	}

	step("Slack from the admin: the bot token sealed to the broker after the SAS check")
	slack := w.createAtGateway(b, "slack", "slack", "read-only")
	if acct := w.sealCredential(b, slack.ID, h.sas, fakes.SlackBotToken); acct != fakes.SlackTeamID+":"+fakes.SlackBotUserID {
		t.Fatalf("slack account %q", acct)
	}
	var channels map[string]any
	if err := json.Unmarshal([]byte(cli.must("", "call", "slack.channel.list", "--account", "slack", "--input", "{}", "--json")), &channels); err != nil {
		t.Fatalf("slack channels: %v", err)
	}
	if !strings.Contains(fmt.Sprint(channels), "general") {
		t.Fatalf("slack channels %v", channels)
	}

	step("a generated command without an account goes through POST /v1/ops; the gateway chooses the only one")
	var env struct {
		Data    any            `json:"data"`
		Account map[string]any `json:"account"`
	}
	if err := json.Unmarshal([]byte(cli.must("", "slack", "channel", "list", "--envelope")), &env); err != nil {
		t.Fatalf("slack channel list --envelope: %v", err)
	}
	if env.Account["chosen_by"] != "only" || env.Account["id"] != slack.ID || !strings.Contains(fmt.Sprint(env.Data), "general") {
		t.Fatalf("envelope account %v data %v", env.Account, env.Data)
	}
	// The catalog through the real gateway: read twice, the second time revalidated by its ETag.
	for range 2 {
		if out := cli.must("", "catalog", "slack"); !strings.Contains(out, "slack channel list") {
			t.Fatalf("kelso catalog slack:\n%s", out)
		}
	}

	step("Gmail from the admin: the OAuth app secret on the broker host, OAuth begun in the admin")
	gmail := w.createAtGateway(b, "google", "gmail", "read-only")
	h.cmd(fakes.GoogleClient.Secret, "credential", "set", "--connection", gmail.ID, "--slot", "app", "--kind", "app",
		"--client-id", fakes.GoogleClient.ID)
	var begun struct {
		AuthorizeURL string `json:"authorize_url"`
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/oauth",
		params: map[string]string{"connection": gmail.ID}, stepUp: true, body: map[string]any{}}).decode(t, &begun)
	if !strings.HasPrefix(begun.AuthorizeURL, "https://accounts.google.com/o/oauth2/v2/auth?") {
		t.Fatalf("authorize URL %s is not the real manifest's", begun.AuthorizeURL)
	}
	w.followOAuth(b, begun.AuthorizeURL)

	step("policy from the CLI: kelso login --admin, then kelso policy apply limits agents to two repositories")
	cli.loginAdmin(b)

	step("OAuth from the CLI: kelso connections oauth signs Gmail in again; the browser may be on any device, the answer goes to the gateway")
	{ // kelso connections oauth
		out, answer, err := cli.signInWithOAuth(b, nil, gmail.ID, "--no-browser", "--json")
		if loc := answer.header.Get("Location"); err != nil || !strings.HasSuffix(loc, "&result=connected") || !strings.Contains(out, `"result": "connected"`) ||
			!strings.Contains(out, `"flow": "oaf_`) {
			t.Fatalf("kelso connections oauth: %v, callback %s\n%s", err, loc, out)
		}
		// The same account on another connection: the broker refuses it, and the CLI says why and what to run.
		gmail2 := w.createAtGateway(b, "google", "gmail-2", "read-only")
		h.cmd(fakes.GoogleClient.Secret, "credential", "set", "--connection", gmail2.ID, "--slot", "app", "--kind", "app",
			"--client-id", fakes.GoogleClient.ID)
		out, answer, err = cli.signInWithOAuth(b, nil, gmail2.ID, "--no-browser", "--json")
		if loc := answer.header.Get("Location"); err == nil || !strings.HasSuffix(loc, "reason=account_pinned_elsewhere&result=refused") ||
			!strings.Contains(out, `"code":"account_pinned_elsewhere"`) || !strings.Contains(out, "kelso-broker connection set "+gmail2.ID+" --allow-shared-account=true") {
			t.Fatalf("a pinned account from the CLI: %v, callback %s\n%s", err, loc, out)
		}
	}
	narrowed, previous := cli.limitAgentRepos("kelso-test/widgets", "kelso-test/site")

	step("policy rollback from the CLI: a widening activation is confirmed with the passkey on the /step-up page")
	if out, stepped := cli.runWithStepUp(b, "policy", "activate", fmt.Sprint(previous), "--no-browser"); !stepped {
		t.Fatalf("rolling back to version %d (it removes a deny rule) asked for no passkey:\n%s", previous, out)
	}
	if v := cli.activePolicy(); v.Version != previous {
		t.Fatalf("active policy version %d after the rollback, want %d", v.Version, previous)
	}
	if out, stepped := cli.runWithStepUp(b, "policy", "activate", fmt.Sprint(narrowed), "--no-browser"); stepped {
		t.Fatalf("re-activating the narrower version %d asked for a passkey:\n%s", narrowed, out)
	}

	step("agent from the CLI: kelso agent token --lent registers an agent with its own key and a one-hour token for GitHub and Gmail")
	ag, _ := cli.newAgent("e2e-agent", "--connections", "github,gmail", "--ttl", "1h", "--resource", "api")
	w.checkOneHourFamily(b, ag.id)
	if r := ag.op("slack", "slack.channel.list", nil); r.status < 400 {
		t.Fatalf("the agent's token is limited to github and gmail, slack answered %d %s", r.status, r.body)
	}
	if r := ag.op("github", "github.issue.list", map[string]any{"owner": "kelso-test", "name": "private"}); r.status < 400 {
		t.Fatalf("a third repository answered %d %s", r.status, r.body)
	}

	step("agent from the CLI with a login of its own: the person confirms it once, and it isn't lent from the CLI's")
	ownDir := filepath.Join(w.dir, "agent-own")
	made, confirmed := cli.runWithStepUp(b, "agent", "token", "e2e-own", "--connections", "github", "--ttl", "48h", "--resource", "api",
		"--out", ownDir, "--no-browser")
	if !confirmed {
		t.Fatalf("a login of its own without a confirmation:\n%s", made)
	}
	key, toks := w.readAgentDir(ownDir)
	store := kelso.NewMemoryTokenStore(toks)
	own := &agent{w: w, c: w.sdkClientOn(key, store), tokens: store}
	if r := own.op("github", "github.issue.list", map[string]any{"owner": "kelso-test", "name": "widgets"}); r.status != http.StatusOK {
		t.Fatalf("the agent with a login of its own: %d %s", r.status, r.body)
	}
	if r := own.op("slack", "slack.channel.list", nil); r.status < 400 {
		t.Fatalf("its login is limited to github, slack answered %d %s", r.status, r.body)
	}

	step("a new key for that agent: the old one stops at once, and kelso agent key gives its machine a new one with the code")
	var devices struct {
		Items []struct{ ID, Name string } `json:"items"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/me/devices"}).decode(t, &devices)
	ownID := ""
	for _, d := range devices.Items {
		if d.Name == "e2e-own" {
			ownID = d.ID
		}
	}
	var given struct {
		Code string `json:"code"`
	}
	token := own.accessToken()
	if r := own.getWith(token, "/v1/me"); r.status != http.StatusOK {
		t.Fatalf("before the reset: %d %s", r.status, r.body)
	}
	b.must(http.StatusCreated, request{method: "POST", route: "/v1/agents/{agent}/reset", params: map[string]string{"agent": ownID}, stepUp: true}).
		decode(t, &given)
	if r := own.getWith(token, "/v1/me"); r.status != http.StatusUnauthorized {
		t.Fatalf("the old key after the reset: %d %s", r.status, r.body)
	}
	cli.must(given.Code+"\n", "agent", "key", ownID, "--out", ownDir)
	key, toks = w.readAgentDir(ownDir)
	own = &agent{w: w, c: w.sdkClientOn(key, kelso.NewMemoryTokenStore(toks))}
	if r := own.op("github", "github.issue.list", map[string]any{"owner": "kelso-test", "name": "widgets"}); r.status != http.StatusOK {
		t.Fatalf("the agent with its new key: %d %s", r.status, r.body)
	}
	if r := own.op("slack", "slack.channel.list", nil); r.status < 400 {
		t.Fatalf("with the new key it isn't limited to github, slack answered %d %s", r.status, r.body)
	}
	cli.must("", "agent", "remove", "e2e-own")

	step("reads with content filtering: auth mail and OTPs withheld with markers (the google connector's field map)")
	w.checkGmailFiltered(ag)
	r := ag.op("github", "github.issue.list", map[string]any{"owner": "kelso-test", "name": "widgets"})
	if r.status != http.StatusOK || !strings.Contains(string(r.body), "Crash on start") {
		t.Fatalf("issue list: %d %s", r.status, r.body)
	}

	step("an agent's work session: kelso agent token starts one, events reads work, an untrusted read raises its taint")
	w.checkAgentWorkSession(b)

	step("a write held for approval, approved once")
	issuesPath := "/repos/kelso-test/widgets/issues"
	before := w.countRequests(fakes.HostGitHubAPI, "POST", issuesPath)
	r = ag.op("github", "github.issue.create", map[string]any{"owner": "kelso-test", "name": "widgets",
		"title": "Held for approval", "body": "from the e2e agent"})
	if r.status != http.StatusAccepted {
		t.Fatalf("issue create: %d %s, want 202", r.status, r.body)
	}
	var held heldCall
	r.decode(t, &held)
	if n := w.countRequests(fakes.HostGitHubAPI, "POST", issuesPath); n != before {
		t.Fatal("the held write reached GitHub before the approval")
	}
	b.approve(held.Approval.ID, "github.issue.create")
	done := ag.wait(held.Approval.ID)
	if st := status(done); st != "executed" || !strings.Contains(fmt.Sprint(done["result"]), "Held for approval") {
		t.Fatalf("approved write: %v", done)
	}
	// Approved once: a second decision is refused and nothing runs again.
	if r := b.call(request{method: "POST", route: "/v1/approvals/statements",
		body: map[string]any{"approvals": []string{held.Approval.ID}}}); r.status == http.StatusOK {
		t.Fatalf("a decided approval got a new statement: %s", r.body)
	}
	if n := w.countRequests(fakes.HostGitHubAPI, "POST", issuesPath); n != before+1 {
		t.Fatalf("the approved write reached GitHub %d times, want once", n-before)
	}

	step("a merge held with a preview of the pull request, approved, executed: reads are declared reads")
	pullPath := fmt.Sprintf("/repos/%s/%s/pulls/%d", fakes.GitHubOrg, fakes.GitHubRepo, fakes.GitHubPull)
	gets, puts := w.countRequests(fakes.HostGitHubAPI, "GET", pullPath), w.countRequests(fakes.HostGitHubAPI, "PUT", pullPath+"/merge")
	r = ag.op("github", "github.pull.merge", map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo,
		"number": fakes.GitHubPull, "base": "main", "sha": "1111111111111111111111111111111111111111"})
	if r.status != http.StatusAccepted {
		t.Fatalf("pull merge: %d %s, want 202", r.status, r.body)
	}
	var merge heldCall
	r.decode(t, &merge)
	if w.countRequests(fakes.HostGitHubAPI, "PUT", pullPath+"/merge") != puts {
		t.Fatal("the held merge reached GitHub before the approval")
	}
	if n := w.countRequests(fakes.HostGitHubAPI, "GET", pullPath); n <= gets {
		t.Fatal("the merge was held without reading the pull request for its preview")
	}
	b.approve(merge.Approval.ID, "github.pull.merge")
	done = ag.wait(merge.Approval.ID)
	if st := status(done); st != "executed" || !strings.Contains(fmt.Sprint(done["result"]), "merged:true") {
		t.Fatalf("approved merge: %v", done)
	}
	if n := w.countRequests(fakes.HostGitHubAPI, "PUT", pullPath+"/merge"); n != puts+1 {
		t.Fatalf("the approved merge reached GitHub %d times, want once", n-puts)
	}

	step("the owner's CLI: approvals wait returns the approved write's result, one JSON document on stdout")
	stdout, stderr, err := cli.run("", "call", "github.issue.create", "--account", "github", "--json", "--input",
		`{"owner":"kelso-test","name":"widgets","title":"Held then approved","body":"from the owner's CLI"}`)
	if exitCode(err) != 5 {
		t.Fatalf("kelso call of a write: exit %d, want 5 (approval pending)\n%s\n%s", exitCode(err), stdout, stderr)
	}
	heldApr := regexp.MustCompile(`apr_[a-z2-7]{26}`).FindString(stdout + stderr)
	b.approve(heldApr, "github.issue.create")
	stdout, stderr, err = cli.run("", "approvals", "wait", heldApr, "--timeout", "60s", "--json")
	var waited map[string]any
	dec := json.NewDecoder(strings.NewReader(stdout))
	if exitCode(err) != 0 || dec.Decode(&waited) != nil || dec.More() {
		t.Fatalf("kelso approvals wait of an approved write: exit %d, want 0 and one JSON document\n%s\n%s", exitCode(err), stdout, stderr)
	}
	if res, _ := waited["result"].(map[string]any); res == nil || res["data"] == nil {
		t.Fatalf("kelso approvals wait of an approved write has no result: %s\n%s", stdout, stderr)
	}
	// A second wait, by the same caller, still finds it: reading the result doesn't use it up.
	if stdout, stderr, err = cli.run("", "approvals", "wait", heldApr, "--json"); exitCode(err) != 0 || !strings.Contains(stdout, `"result"`) {
		t.Fatalf("a second wait: exit %d\n%s\n%s", exitCode(err), stdout, stderr)
	}

	step("at most once, from the CLI: the answer to an approved write is lost; the outcome is unknown, never retried")
	before = w.countRequests(fakes.HostGitHubAPI, "POST", issuesPath)
	stdout, stderr, err = cli.run("", "call", "github.issue.create", "--account", "github", "--json", "--input",
		`{"owner":"kelso-test","name":"widgets","title":"Answer lost","body":"from the owner's CLI"}`)
	if exitCode(err) != 5 {
		t.Fatalf("kelso call of a write: exit %d, want 5 (approval pending)\n%s\n%s", exitCode(err), stdout, stderr)
	}
	apr := regexp.MustCompile(`apr_[a-z2-7]{26}`).FindString(stdout + stderr)
	if apr == "" {
		t.Fatalf("no approval id in %s %s", stdout, stderr)
	}
	w.front.DropNext("POST", fakes.HostGitHubAPI, issuesPath)
	b.approve(apr, "github.issue.create")
	stdout, stderr, err = cli.run("", "approvals", "wait", apr, "--timeout", "60s", "--json")
	if exitCode(err) != 6 {
		t.Fatalf("kelso approvals wait after a lost answer: exit %d, want 6 (unknown outcome)\n%s\n%s", exitCode(err), stdout, stderr)
	}
	time.Sleep(2 * time.Second) // a retry, if any, would come now
	if n := w.countRequests(fakes.HostGitHubAPI, "POST", issuesPath); n != before+1 {
		t.Fatalf("the write with the lost answer reached GitHub %d times, want exactly once", n-before)
	}

	step("MCP: an agent's kelso mcp against the real gateway; tool calls through the filters, policy and an approval")
	_, mcpDir := cli.newAgent("e2e-mcp-agent", "--connections", "github,gmail", "--ttl", "1h", "--resource", "mcp")
	mc := w.mcp(mcpDir)
	if r := mc.request("server/discover", nil); r["result"] == nil {
		t.Fatalf("server/discover: %v\nstderr: %s", r, mc.stderr.String())
	}
	tools := mc.listTools()
	if tools["kelso_approval_wait"] == nil {
		t.Fatalf("tools/list has no kelso_approval_wait: %v", keysOf(tools))
	}
	for _, m := range fakes.GmailFixtures {
		if len(m.Expect.OTPs) == 0 {
			continue
		}
		r := mc.op("google.message.get", "read", "gmail", map[string]any{"id": m.ID})
		if r.isError || !reMarker.MatchString(r.raw) {
			t.Fatalf("MCP read of %s: no removal marker: %v", m.ID, r)
		}
		for _, otp := range m.Expect.OTPs {
			if strings.Contains(r.raw, otp) {
				t.Fatalf("MCP read of %s: the OTP %q reached the client", m.ID, otp)
			}
		}
	}
	// The workspace rule limits agents to two repositories; MCP calls go through the same policy.
	if r := mc.op("github.issue.list", "read", "github", map[string]any{"owner": "kelso-test", "name": "private"}); !r.isError {
		t.Fatalf("an MCP read of a third repository: %v", r)
	}
	if r := mc.op("github.issue.list", "read", "github", map[string]any{"owner": "kelso-test", "name": "widgets"}); r.isError ||
		!strings.Contains(r.raw, "Crash on start") {
		t.Fatalf("an MCP read of an allowed repository: %v", r)
	}
	before = w.countRequests(fakes.HostGitHubAPI, "POST", issuesPath)
	mr := mc.op("github.issue.create", "write", "github", map[string]any{"owner": "kelso-test", "name": "widgets",
		"title": "From MCP", "body": "through kelso mcp"})
	mcpApr, _ := mr.sc["approval_id"].(string)
	if mr.isError || mr.sc["status"] != "approval_required" || mcpApr == "" {
		t.Fatalf("MCP write: %v, want approval_required", mr)
	}
	if n := w.countRequests(fakes.HostGitHubAPI, "POST", issuesPath); n != before {
		t.Fatal("the held MCP write reached GitHub before the approval")
	}
	b.approve(mcpApr, "github.issue.create")
	mr = mc.callTool("kelso_approval_wait", map[string]any{"approval_id": mcpApr, "timeout_s": 30})
	if mr.isError || mr.sc["status"] != "ok" || !strings.Contains(mr.raw, "From MCP") {
		t.Fatalf("kelso_approval_wait: %v", mr)
	}
	if n := w.countRequests(fakes.HostGitHubAPI, "POST", issuesPath); n != before+1 {
		t.Fatalf("the approved MCP write reached GitHub %d times, want once", n-before)
	}
	mc.close()

	step("broker restart")
	h.restart()
	waitFor(t, "the broker to reconnect", 30*time.Second, func() bool { return w.brokerConnected(b, h.id) })
	if r := ag.op("github", "github.issue.get", map[string]any{"owner": "kelso-test", "name": "widgets", "number": 1}); r.status != http.StatusOK {
		t.Fatalf("read after the broker restart: %d %s", r.status, r.body)
	}

	step("gateway restart: sessions, tokens and the audit log survive; the broker reconnects")
	w.restartGateway()
	waitFor(t, "the broker to reconnect", 60*time.Second, func() bool { return w.brokerConnected(b, h.id) })
	if r := ag.op("gmail", "google.message.list", nil); r.status != http.StatusOK {
		t.Fatalf("read after the gateway restart: %d %s", r.status, r.body)
	}

	step("a CLI sign-in across a gateway restart: the instance that receives the answer records it, the CLI reads it")
	{
		out, answer, err := cli.signInWithOAuth(b, func() {
			w.restartGateway() // the sign-in's state is gone from the gateway's memory; its row and the broker's state stay
			waitFor(t, "the broker to reconnect", 60*time.Second, func() bool { return w.brokerConnected(b, h.id) })
		}, gmail.ID, "--no-browser", "--json")
		if loc := answer.header.Get("Location"); err != nil || !strings.HasSuffix(loc, "&result=connected") ||
			!strings.Contains(out, `"result": "connected"`) || strings.Contains(out, "best_effort") {
			t.Fatalf("kelso connections oauth across a restart: %v, callback %s\n%s", err, loc, out)
		}
	}

	step("verify the approval from the CLI: checkpoint, inclusion, statement and passkey assertion")
	w.waitCheckpointed(b, ag, apr)
	expect := w.auditKeys(b)
	out := cli.must("", append([]string{"audit", "verify-approval", apr, "--json"}, expect...)...)
	var verified struct {
		OK        bool `json:"ok"`
		Decisions []struct {
			Op string `json:"op"`
		} `json:"decisions"`
	}
	if err := json.Unmarshal([]byte(out), &verified); err != nil || !verified.OK || len(verified.Decisions) != 1 ||
		!strings.HasPrefix(verified.Decisions[0].Op, "github.issue.create") {
		t.Fatalf("verify-approval: %v %s", err, tail(out, 2000))
	}

	step("verify the whole audit log with the open verifier (the owner's admin:audit session)")
	size := w.verifyAuditLog(b)
	if size == 0 {
		t.Fatal("no checkpoint covers the log")
	}

	step("verify the whole audit log from the CLI: the owner's device reads the workspace log with audit:read")
	var full struct {
		OK         bool   `json:"ok"`
		Mode       string `json:"mode"`
		Checkpoint uint64 `json:"checkpoint"`
		Report     struct {
			From    uint64 `json:"from"`
			Entries uint64 `json:"entries"`
			Covered uint64 `json:"covered"`
		} `json:"report"`
	}
	out = cli.must("", append([]string{"audit", "verify", "--full", "--json"}, expect...)...)
	if err := json.Unmarshal([]byte(out), &full); err != nil || !full.OK || full.Mode != "full" || full.Report.From != 1 ||
		full.Checkpoint < size || full.Report.Covered != full.Checkpoint || full.Report.Entries != full.Checkpoint {
		t.Fatalf("kelso audit verify --full: %v %s", err, tail(out, 2000))
	}
	step("a changed, missing, reordered or truncated log, a changed checkpoint or another key fails verification")
	w.checkAuditTamperDetected(b)

	step("reconcile: a compromised gateway runs a call and drops its audit entry; the broker's receipts show it")
	w.checkReconcile(b, ag, cli, h)

	step("compromised-gateway defence: a sibling connection for the pinned GitHub account is refused by the broker")
	sib := w.createAtGateway(b, "github", "github-sibling", "read-only")
	// Its OAuth app is set the web admin's way: client id and secret sealed together to the broker, so the broker
	// exchanges the code with it.
	if id := w.sealApp(b, sib.ID, h.sas, fakes.GitHubClient.ID, fakes.GitHubClient.Secret); id != fakes.GitHubClient.ID {
		t.Fatalf("the sealed OAuth app: broker stored client id %q", id)
	}
	if c, _ := w.getConnection(b, sib.ID); c.AppClientID == nil || *c.AppClientID != fakes.GitHubClient.ID {
		t.Fatalf("the connection doesn't show the sealed app's client id: %v", c.AppClientID)
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/oauth",
		params: map[string]string{"connection": sib.ID}, stepUp: true, body: map[string]any{}}).decode(t, &begun)
	cb := w.oauthCallbackAnswer(b, begun.AuthorizeURL)
	if loc := cb.header.Get("Location"); cb.status != http.StatusSeeOther ||
		loc != "/oauth-done?connection="+sib.ID+"&reason=account_pinned_elsewhere&result=refused" {
		t.Fatalf("sibling connection for the same account: %d %s, want the refused page with account_pinned_elsewhere", cb.status, loc)
	}
	if c, _ := w.getConnection(b, sib.ID); c.AccountID != nil {
		t.Fatalf("the sibling connection pinned account %s", *c.AccountID)
	}

	step("kelso login --admin --audit: the consent page shows the request and allows it with a passkey step-up")
	consent := cli.loginAdmin(b, "--audit")
	if consent["level"] != "top" || !strings.Contains(fmt.Sprint(consent["scopes"]), "admin:audit") || consent["error"] != nil {
		t.Fatalf("the consent page showed %v", consent)
	}
	var top struct {
		Kind   string   `json:"kind"`
		Level  string   `json:"level"`
		Scopes []string `json:"scopes"`
	}
	if err := json.Unmarshal([]byte(cli.must("", "whoami", "--admin", "--json")), &top); err != nil || top.Level != "top" ||
		!slices.Contains(top.Scopes, "admin:audit") || !slices.Contains(top.Scopes, "admin:policy") {
		t.Fatalf("whoami --admin after kelso login --admin --audit: %+v %v", top, err)
	}
	// The top token doesn't shadow the device's: ordinary calls stay the device's.
	if err := json.Unmarshal([]byte(cli.must("", "whoami", "--json")), &top); err != nil || top.Kind != "device" || top.Level != "standard" {
		t.Fatalf("whoami after kelso login --admin: %+v %v", top, err)
	}

	step("kelso login --admin --remote: the browser on another machine lands on the copy-the-code page; the pasted line signs in at the top level")
	if consent := cli.loginAdmin(b, "--remote"); consent["level"] != "top" || consent["error"] != nil {
		t.Fatalf("the consent page showed %v", consent)
	}
	if err := json.Unmarshal([]byte(cli.must("", "whoami", "--admin", "--json")), &top); err != nil || top.Level != "top" {
		t.Fatalf("whoami --admin after kelso login --admin --remote: %+v %v", top, err)
	}

	step("CLI admin commands with a passkey step-up from the top level: brokers join-token, connections adopt, credential")
	out = cli.withStepUp(b, "", "brokers", "join-token", w.brokerGroup(b), "--ttl", "10m", "--json")
	if !strings.Contains(out, `"token"`) || !strings.Contains(out, "The broker will pin gateway identity "+w.gid) {
		t.Fatalf("kelso brokers join-token:\n%s", out)
	}
	var local struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(h.cmd("", "connection", "add", "--connector", "slack", "--label", "slack-local",
		"--preset", "read-only")), &local); err != nil || local.ID == "" {
		t.Fatalf("connection add on the broker host: %v", err)
	}
	w.waitConnection(b, local.ID, "the broker's record", func(c connection) bool { return c.StoredCeiling != nil })
	cli.withStepUp(b, "", "connections", "adopt", local.ID, "--label", "slack-cli", "--scope", "shared", "--shortcut", "read-only")
	if c, _ := w.getConnection(b, local.ID); c.AdoptedAt == nil || c.Label != "slack-cli" {
		t.Fatalf("adopted from the CLI: %+v", c)
	}
	cli.withStepUp(b, fakes.SlackBotToken, "connections", "credential", "slack", "--rotate", "--sas", h.sas)
	if c, _ := w.getConnection(b, slack.ID); c.AccountID == nil || *c.AccountID != fakes.SlackTeamID+":"+fakes.SlackBotUserID {
		t.Fatalf("slack after the CLI's credential rotation: %+v", c)
	}
}

func status(m map[string]any) string {
	if a, ok := m["approval"].(map[string]any); ok {
		s, _ := a["status"].(string)
		return s
	}
	return ""
}

// countRequests counts the requests a fake received for a method and path.
func (w *world) countRequests(host, method, path string) int {
	n := 0
	for _, r := range w.fakes.Requests(host) {
		if r.Method == method && r.Path == path {
			n++
		}
	}
	return n
}

var reMarker = regexp.MustCompile(`\[kelso:removed [^\]]+\]`)

// checkGmailFiltered reads every Gmail fixture through the agent: no OTP or auth link of the fixtures reaches it,
// auth mail is replaced by markers, and the text that must stay does.
func (w *world) checkGmailFiltered(ag *agent) {
	w.t.Helper()
	list := ag.op("gmail", "google.message.list", nil)
	if list.status != http.StatusOK {
		w.t.Fatalf("message list: %d %s", list.status, list.body)
	}
	if !reMarker.Match(list.body) {
		w.t.Fatalf("the list carries no removal marker: %s", tail(string(list.body), 2000))
	}
	for _, m := range fakes.GmailFixtures {
		r := ag.op("gmail", "google.message.get", map[string]any{"id": m.ID})
		if r.status != http.StatusOK {
			w.t.Fatalf("message %s: %d %s", m.ID, r.status, r.body)
		}
		for _, secret := range append(append([]string{}, m.Expect.OTPs...), m.Expect.AuthLinks...) {
			for _, body := range [][]byte{r.body, list.body} {
				if strings.Contains(string(body), secret) {
					w.t.Errorf("message %s: %q reached the agent", m.ID, secret)
				}
			}
		}
		if (m.Expect.AuthMail || len(m.Expect.OTPs) > 0) && !reMarker.Match(r.body) {
			w.t.Errorf("message %s: no removal marker in %s", m.ID, r.body)
		}
		for _, keep := range m.Expect.MustKeep {
			if !strings.Contains(string(r.body), keep) {
				w.t.Errorf("message %s: %q was removed", m.ID, keep)
			}
		}
	}
}

var reVKey = regexp.MustCompile(`[A-Za-z0-9.:/_-]+\+[0-9a-f]{8}\+[A-Za-z0-9+/]+=*`)

// exitCode is a CLI run's exit status (0 when it succeeded, -1 when it didn't run).
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// waitCheckpointed waits until a signed checkpoint covers every audit entry of an approval's decision (checkpoints
// come every CheckpointInterval on the next append: 60 s by default, stack.CheckpointInterval in this world's
// gateway), keeping the log growing with agent reads.
func (w *world) waitCheckpointed(b *browser, ag *agent, apr string) {
	w.t.Helper()
	var ev struct {
		Decisions []struct {
			Seq int `json:"seq"`
		} `json:"decisions"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/audit/approvals/{approval}",
		params: map[string]string{"approval": apr}}).decode(w.t, &ev)
	last := 0
	for _, d := range ev.Decisions {
		last = max(last, d.Seq)
	}
	if last == 0 {
		w.t.Fatalf("approval %s has no decision in the audit log", apr)
	}
	waitFor(w.t, "a checkpoint covering the approval", 120*time.Second, func() bool {
		var c struct {
			TreeSize int `json:"tree_size"`
		}
		if r := b.call(request{method: "GET", route: "/v1/audit/checkpoints/latest"}); r.status == http.StatusOK {
			r.decode(w.t, &c)
			if c.TreeSize >= last {
				return true
			}
		}
		ag.op("github", "github.issue.get", map[string]any{"owner": "kelso-test", "name": "widgets", "number": 1})
		time.Sleep(2 * time.Second)
		return false
	})
}

// checkOneHourFamily checks the agent's token family as its user sees it in the web admin (GET /v1/tokens): it
// ends one hour after it began (the ttl constraint), whatever the device's own family allows, and its access
// tokens end no later.
func (w *world) checkOneHourFamily(b *browser, agentID string) {
	w.t.Helper()
	var page struct {
		Items []struct {
			Principal   string         `json:"principal"`
			Constraints map[string]any `json:"constraints"`
			CreatedAt   time.Time      `json:"created_at"`
			ExpiresAt   time.Time      `json:"expires_at"`
		} `json:"items"`
	}
	r := b.must(http.StatusOK, request{method: "GET", route: "/v1/tokens", query: url.Values{"limit": {"200"}}})
	r.decode(w.t, &page)
	found := false
	for _, f := range page.Items {
		if f.Principal != agentID {
			continue
		}
		found = true
		if life := f.ExpiresAt.Sub(f.CreatedAt); life > time.Hour+time.Second || life < time.Hour-time.Minute {
			w.t.Fatalf("the agent's family lives %s (created %s, expires %s), want one hour", life, f.CreatedAt, f.ExpiresAt)
		}
	}
	if !found {
		w.t.Fatalf("no token family for agent %s in %s", agentID, r.body)
	}
}
