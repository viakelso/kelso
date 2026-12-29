package agentiface

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
)

// TestOneAccountPerService is design 24's example 1: one login, one account per service, no names anywhere. The
// profile needs no configuration: every call names nothing and every result names its account (chosen_by only);
// a write is held for the user (exit 5) and waited for; the skill is installed for an agent host; kelso mcp starts
// in discovery mode and a pin makes an op a direct tool.
func TestOneAccountPerService(t *testing.T) {
	t.Parallel()
	e := shared(t, "single")
	u := e.newUser(t)
	u.login("")
	project := u.dir("src/api")

	t.Log("kelso status: the only profile, its two accounts, no defaults needed; GitHub, added on the broker host, " +
		"names its account")
	var st struct {
		Profile  string `json:"profile"`
		Rule     string `json:"rule"`
		SignedIn bool   `json:"signed_in"`
		Folder   any    `json:"folder"`
		Accounts []struct {
			Service, Ref, ID, Identity string
		} `json:"accounts"`
	}
	u.must(project, "status", "--json").json(t, &st)
	if st.Profile != "default" || st.Rule != "only_profile" || !st.SignedIn || st.Folder != nil {
		t.Fatalf("kelso status: %+v", st)
	}
	services := []string{}
	for _, a := range st.Accounts {
		services = append(services, a.Service)
		if a.Service == "github" && a.Identity != fakes.GitHubLogin {
			t.Fatalf("the github account's identity: %+v\n%s", a, u.must(project, "status", "--json").stdout)
		}
	}
	if slices.Sort(services); !slices.Equal(services, []string{"atlassian", "github"}) {
		t.Fatalf("kelso status accounts: %+v", st.Accounts)
	}

	t.Log("a generated command and kelso call: no account named, the only one chosen, no via line")
	r := u.must(project, append([]string{"github", "issue", "get"}, issueArgs...)...)
	if !strings.Contains(r.stdout, "Crash on start") || strings.Contains(r.stderr, "via ") {
		t.Fatalf("kelso github issue get: %s", r)
	}
	var env struct {
		Status  string `json:"status"`
		Account struct {
			Ref      string `json:"ref"`
			ChosenBy string `json:"chosen_by"`
		} `json:"account"`
	}
	u.must(project, append([]string{"call", "github.issue.get", "--envelope"}, issueArgs...)...).json(t, &env)
	if env.Status != "ok" || env.Account.ChosenBy != "only" || !strings.HasPrefix(env.Account.Ref, "github@") {
		t.Fatalf("kelso call --envelope: %+v", env)
	}

	t.Log("a Jira comment is held for the user: exit 5 with the approval id, then kelso approvals wait")
	comments := e.jiraComments()
	r = u.want(5, project, "atlassian", "jira", "issue", "comment", "create", "project="+fakes.JiraProjectKel, "issue="+fakes.JiraIssuePlain,
		"body=Looked at it from the CLI.")
	apr := reApproval.FindString(r.stdout + r.stderr)
	if apr == "" || !strings.Contains(r.stderr, "kelso approvals wait "+apr) {
		t.Fatalf("held write: no approval id or wait hint: %s", r)
	}
	if n := e.jiraComments(); n != comments {
		t.Fatal("the held comment reached Jira before the approval")
	}
	e.approve(t, apr, "atlassian.jira.issue.comment.create")
	u.must(project, "approvals", "wait", apr, "--timeout", "60s")
	if n := e.jiraComments(); n != comments+1 {
		t.Fatalf("the approved comment reached Jira %d times, want once", n-comments)
	}

	t.Log("the skill: written into the host's skills directory, with this profile's catalog on request")
	skills := filepath.Join(u.home, ".claude", "skills")
	r = u.must(project, "skill", "install", "--dir", skills, "--with-catalog")
	if strings.TrimSpace(r.stdout) != filepath.Join(skills, "kelso", "SKILL.md") {
		t.Fatalf("kelso skill install: %s", r)
	}
	skill, err := os.ReadFile(filepath.Join(skills, "kelso", "SKILL.md"))
	if err != nil || !strings.Contains(string(skill), "kelso call") || !strings.Contains(string(skill), "exit") {
		t.Fatalf("SKILL.md: %v\n%s", err, skill)
	}
	catalog, err := os.ReadFile(filepath.Join(skills, "kelso", "references", "catalog.md"))
	if err != nil || !strings.Contains(string(catalog), "github issue get") || !strings.Contains(string(catalog), "jira issue comment create") {
		t.Fatalf("references/catalog.md: %v\n%s", err, catalog)
	}

	t.Log("kelso mcp: discovery mode, the profile in the notice, the only account chosen")
	ag := u.mcp(project)
	if ins := ag.instructions(); !strings.HasPrefix(ins, "kelso mcp: no folder entry matched") || !strings.Contains(ins, "default") {
		t.Fatalf("instructions: %q", ins)
	}
	tools := ag.tools()
	for _, n := range []string{"kelso_ops_search", "kelso_op_describe", "kelso_op_read", "kelso_op_write", "kelso_approval_wait", "kelso_session_info"} {
		if tools[n] == nil {
			t.Fatalf("discovery mode has no %s: %v", n, keys(tools))
		}
	}
	if tools["github_issue_get"] != nil {
		t.Fatal("github_issue_get is a direct tool before any pin")
	}
	if en := enum(tools["kelso_op_read"], "account"); len(en) != 0 {
		t.Fatalf("one account per service, yet the read tool's account is an enum: %v", en)
	}
	res := ag.call("kelso_ops_search", map[string]any{"query": "comment on a jira issue"})
	if res.isErr || !strings.Contains(res.text, "atlassian.jira.issue.comment.create") {
		t.Fatalf("kelso_ops_search: %s", res)
	}
	res = ag.call("kelso_op_read", map[string]any{"op": "github.issue.get", "input": issueInput()})
	if res.isErr || str(res.sc, "status") != "ok" || str(res.sc, "account", "chosen_by") != "only" ||
		!strings.Contains(res.text, "Crash on start") {
		t.Fatalf("kelso_op_read: %s", res)
	}
	res = ag.call("kelso_op_write", map[string]any{"op": "atlassian.jira.issue.comment.create",
		"input": map[string]any{"project": fakes.JiraProjectKel, "issue": fakes.JiraIssuePlain, "body": "Looked at it over MCP."}})
	apr = str(res.sc, "approval_id")
	if res.isErr || str(res.sc, "status") != "approval_required" || apr == "" {
		t.Fatalf("kelso_op_write of a comment: %s", res)
	}
	e.approve(t, apr, "atlassian.jira.issue.comment.create")
	res = ag.call("kelso_approval_wait", map[string]any{"approval_id": apr, "timeout_s": 30})
	if res.isErr || str(res.sc, "status") != "ok" {
		t.Fatalf("kelso_approval_wait: %s", res)
	}
	if n := e.jiraComments(); n != comments+2 {
		t.Fatalf("Jira has %d new comments, want 2", n-comments)
	}

	t.Log("a pin in config.toml: github.issue.get becomes a direct tool beside the discovery tools")
	u.editConfig(func(s string) string {
		return strings.Replace(s, "[profile.default]\n", "[profile.default]\npin = [\"github.issue.get\"]\n", 1)
	})
	ag = u.mcp(project)
	tools = ag.tools()
	if tools["github_issue_get"] == nil || tools["kelso_op_read"] == nil {
		t.Fatalf("after the pin: %v", keys(tools))
	}
	res = ag.call("github_issue_get", issueInput())
	if res.isErr || str(res.sc, "account", "chosen_by") != "only" || !strings.Contains(res.text, "Crash on start") {
		t.Fatalf("github_issue_get: %s", res)
	}
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
