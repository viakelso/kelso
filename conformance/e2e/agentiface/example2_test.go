package agentiface

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// TestTwoAccountsInOneFolder is design 24's example 2: two GitHub accounts (kelso-octo behind the alias work,
// kelso-other behind oss) and a folder entry with a note and no default. A call that names no account is refused
// with the choices and the commands that resolve it, never sent to the most recently used account; an explicit
// account runs there and says so (the via line); a held write names its account; the folder's default then
// chooses. Over MCP the account is an enum of the aliases, required until the default applies.
func TestTwoAccountsInOneFolder(t *testing.T) {
	t.Parallel()
	e := shared(t, "double")
	e.exclusiveGitHub(t)
	u := e.newUser(t)
	u.login("dev")
	work, oss := e.Conns["github-work"].ID, e.Conns["github-oss"].ID
	u.must("", "account", "alias", "github", "work", work)
	u.must("", "account", "alias", "github", "oss", oss)
	project := u.dir("src/api")
	u.must("", "folder", "add", "~/src/api", "--profile", "dev", "--note", "The API service; issues live in kelso-test/widgets.")

	t.Log("kelso status in the folder: the folder entry with its note, both accounts under their aliases, no default")
	var st struct {
		Profile, Rule string
		Folder        struct{ Path, Note string }
		Accounts      []struct {
			Ref, Alias, Identity string
			Default              bool
		}
	}
	u.must(project, "status", "--json").json(t, &st)
	if st.Profile != "dev" || st.Rule != "folder_only" || st.Folder.Path != "~/src/api" || !strings.Contains(st.Folder.Note, "widgets") {
		t.Fatalf("kelso status: %+v", st)
	}
	got := []string{}
	for _, a := range st.Accounts {
		if strings.HasPrefix(a.Ref, "github@") {
			got = append(got, a.Ref+" "+a.Identity)
			if a.Default {
				t.Fatalf("a default before any was set: %+v", a)
			}
		}
	}
	slices.Sort(got)
	if want := []string{"github@oss " + fakes.GitHubOtherLogin, "github@work " + fakes.GitHubLogin}; !slices.Equal(got, want) {
		t.Fatalf("kelso status accounts: %v, want %v", got, want)
	}

	t.Log("no account named: account_ambiguous (exit 2) with the choices and the next commands; nothing reached GitHub")
	before := len(e.S.Fakes.Requests(fakes.HostGitHubAPI))
	// Off a terminal the refusal is JSON on stderr (on one, the lines of 24 Examples).
	// Each form's next commands are in its own form: the generated command, or kelso call with --account.
	for args, retry := range map[string]string{
		"github issue get":      "kelso github@work issue get " + strings.Join(issueArgs, " "),
		"call github.issue.get": "kelso call github.issue.get --account github@work " + strings.Join(issueArgs, " "),
	} {
		args := strings.Fields(args)
		r := u.want(2, project, append(args, issueArgs...)...)
		var refusal struct {
			Error struct {
				Code    string `json:"code"`
				Choices []struct {
					Ref, Identity string
				} `json:"choices"`
				Next [][]string `json:"next"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(r.stderr), &refusal); err != nil {
			t.Fatalf("kelso %s: the refusal isn't JSON: %v\n%s", args[0], err, r)
		}
		choices := []string{}
		for _, c := range refusal.Error.Choices {
			choices = append(choices, c.Ref+" "+c.Identity)
		}
		slices.Sort(choices)
		next := []string{}
		for _, n := range refusal.Error.Next {
			next = append(next, strings.Join(n, " "))
		}
		if refusal.Error.Code != "account_ambiguous" ||
			!slices.Equal(choices, []string{"github@oss " + fakes.GitHubOtherLogin, "github@work " + fakes.GitHubLogin}) ||
			!slices.Contains(next, retry) ||
			!slices.ContainsFunc(next, func(n string) bool { return strings.HasPrefix(n, "kelso account default github ") }) {
			t.Fatalf("kelso %s refusal: %+v\n%s", args[0], refusal, r)
		}
	}
	if n := len(e.S.Fakes.Requests(fakes.HostGitHubAPI)); n != before {
		t.Fatalf("an ambiguous call reached GitHub (%d requests)", n-before)
	}

	t.Log("an explicit account: the call runs as that account and the via line names it")
	r := u.must(project, append([]string{"github@work", "issue", "get"}, issueArgs...)...)
	if !strings.Contains(r.stdout, "Crash on start") || !strings.Contains(r.stderr, "via github@work ("+fakes.GitHubLogin+")") {
		t.Fatalf("kelso github@work issue get: %s", r)
	}
	// kelso-other can't see the private repository: the same call as oss is GitHub's not found, as that account.
	asOss := e.githubRequestsAs(fakes.GitHubOtherToken, issuePath)
	r = u.run(project, false, append([]string{"call", "github.issue.get", "--account", "github@oss"}, issueArgs...)...)
	if r.code == 0 || problemCode(r.stderr) != "not_found" || e.githubRequestsAs(fakes.GitHubOtherToken, issuePath) != asOss+1 {
		t.Fatalf("kelso call --account github@oss of a repository oss can't see: want GitHub's not_found as kelso-other, got %s", r)
	}

	t.Log("a held write names its account; kelso call --wait returns once the user approves")
	comments := e.githubComments()
	p, err := stack.StartProc("kelso call --wait", u.env, nil, nil, bins.CLI, append([]string{"call", "github.issue.comment.create",
		"--account", "github@work", "--wait", "--timeout", "90s", "body=From the work account."}, issueArgs...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Stop(5 * time.Second) })
	if _, err := p.WaitOutput(reHeldOn, 30*time.Second); err != nil {
		t.Fatalf("kelso call --wait: %v\n%s", err, p.Out.String())
	}
	m := reHeldOn.FindStringSubmatch(p.Out.String())
	if m[2] != "github@work" || m[3] != fakes.GitHubLogin {
		t.Fatalf("the held line names %s (%s), want github@work (%s): %s", m[2], m[3], fakes.GitHubLogin, m[0])
	}
	apr := m[1]
	// The approver sees the account too: the summary ends with it, and the statement binds the connection.
	if a := e.approval(t, apr); a["connection"] != work || !strings.HasSuffix(str(a, "summary"), "on github@github-work ("+fakes.GitHubLogin+")") {
		t.Fatalf("the approval names connection %v, summary %q; want %s, on github@github-work (%s)", a["connection"], a["summary"], work, fakes.GitHubLogin)
	}
	e.approve(t, apr, "github.issue.comment.create")
	select {
	case <-p.Done:
	case <-time.After(time.Minute):
		t.Fatalf("kelso call --wait didn't return after the approval:\n%s", p.Out.String())
	}
	if p.Err != nil || !strings.Contains(p.Out.String(), "From the work account.") {
		t.Fatalf("kelso call --wait: %v\n%s", p.Err, p.Out.String())
	}
	if after := e.githubComments(); after[fakes.GitHubLogin] != comments[fakes.GitHubLogin]+1 || after[fakes.GitHubOtherLogin] != comments[fakes.GitHubOtherLogin] {
		t.Fatalf("comments by account: before %v, after %v; want one more by %s", comments, after, fakes.GitHubLogin)
	}

	t.Log("kelso mcp in the folder: the account is an enum, required; a call without one is refused with the choices")
	// Aliases stay in the CLI (24 Accounts): kelso mcp names the accounts by the profile's aliases and sends the
	// gateway connection ids, so the agent sees github@work where the gateway says github@github-work.
	workRef, ossRef := "github@work", "github@oss"
	u.editConfig(func(s string) string {
		return strings.Replace(s, "[profile.dev]\n", "[profile.dev]\npin = [\"github.issue.get\"]\n", 1)
	})
	ag := u.mcp(project, "--services", "github")
	if ins := ag.instructions(); !strings.HasPrefix(ins, "kelso mcp: profile dev (the folder entry's only profile, folder ~/src/api).") ||
		!strings.Contains(ins, workRef+" ("+fakes.GitHubLogin+")") || !strings.Contains(ins, ossRef+" ("+fakes.GitHubOtherLogin+")") {
		t.Fatalf("instructions: %q", ins)
	}
	tools := ag.tools()
	get := tools["github_issue_get"]
	if get == nil || tools["kelso_op_read"] == nil {
		t.Fatalf("the pinned github_issue_get and the discovery tools: %v", keys(tools))
	}
	if en := enum(get, "account"); !slices.Equal(sorted(en), []string{ossRef, workRef}) || !required(get, "account") {
		t.Fatalf("github_issue_get's account: enum %v, required %v", en, required(get, "account"))
	}
	res := ag.call("kelso_op_read", map[string]any{"op": "github.issue.get", "input": issueInput()})
	if !res.isErr || !strings.Contains(res.text, "account_ambiguous") || !strings.Contains(res.text, workRef) ||
		strings.Contains(res.text, "github@github-") {
		t.Fatalf("an MCP read without an account: %s", res)
	}
	asOss = e.githubRequestsAs(fakes.GitHubOtherToken, issuePath)
	res = ag.call("github_issue_get", mapWith(issueInput(), "account", ossRef))
	if !res.isErr || str(res.sc, "problem", "code") != "not_found" || e.githubRequestsAs(fakes.GitHubOtherToken, issuePath) != asOss+1 {
		t.Fatalf("github_issue_get as %s of a repository it can't see: want GitHub's not_found as %s, got %s", ossRef, fakes.GitHubOtherLogin, res)
	}
	res = ag.call("kelso_op_read", map[string]any{"op": "github.issue.get", "account": workRef, "input": issueInput()})
	if res.isErr || str(res.sc, "account", "id") != work || str(res.sc, "account", "ref") != workRef ||
		str(res.sc, "account", "chosen_by") != "explicit" ||
		!strings.Contains(res.text, "Crash on start") {
		t.Fatalf("an MCP read as %s: %s", workRef, res)
	}
	res = ag.call("kelso_op_write", map[string]any{"op": "github.issue.comment.create", "account": ossRef,
		"input": map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubPublicRepo, "number": 1, "body": "From oss."}})
	if res.isErr || str(res.sc, "status") != "approval_required" || str(res.sc, "account", "id") != oss {
		t.Fatalf("an MCP write as %s: %s", ossRef, res)
	}
	if a := e.approval(t, str(res.sc, "approval_id")); a["connection"] != oss || !strings.HasSuffix(str(a, "summary"), "on github@github-oss ("+fakes.GitHubOtherLogin+")") {
		t.Fatalf("the MCP write's approval: connection %v, summary %q; want %s on github@github-oss", a["connection"], a["summary"], oss)
	}

	t.Log("the folder's default: calls without an account go to work, and say so")
	u.must(project, "account", "default", "github", "work", "--folder", ".")
	var env struct {
		Account struct {
			Ref      string `json:"ref"`
			ChosenBy string `json:"chosen_by"`
		} `json:"account"`
	}
	r = u.must(project, append([]string{"github", "issue", "get", "--envelope"}, issueArgs...)...)
	r.json(t, &env)
	if env.Account.ChosenBy != "folder" || !strings.Contains(r.stderr, "via github@work ("+fakes.GitHubLogin+")") {
		t.Fatalf("a call under the folder's default: %+v\n%s", env, r)
	}
	// Outside the folder no entry matches: the profile has no default there, and the call is ambiguous again.
	u.want(2, u.dir("elsewhere"), append([]string{"github", "issue", "get"}, issueArgs...)...)
	ag = u.mcp(project, "--services", "github")
	if get := ag.tools()["github_issue_get"]; get == nil || required(get, "account") {
		t.Fatal("github_issue_get still requires an account under the folder's default")
	}
	res = ag.call("github_issue_get", issueInput())
	if res.isErr || str(res.sc, "account", "chosen_by") != "folder" || str(res.sc, "account", "ref") != workRef || !strings.Contains(res.text, "Crash on start") {
		t.Fatalf("an MCP read under the folder's default: %s", res)
	}
}

func sorted(l []string) []string {
	l = slices.Clone(l)
	slices.Sort(l)
	return l
}
