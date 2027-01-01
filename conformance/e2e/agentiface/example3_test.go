package agentiface

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// childProfile is design 24's [profile.acme-ro]: a child of acme limited to one connection and to reads, its
// tool list large enough for MCP's direct mode.
const childProfile = `
[profile.acme-ro]
kind = "child"
parent = "acme"
connections = ["github-work"]
ops = ["*.get", "*.list", "*.search"]
ttl = "8h"
budget = 20000
`

// TestChildProfileInFolder is design 24's example 3: a login profile acme and its child acme-ro, both allowed in
// ~/work/acme with the child as the default. The child's limit is the gateway's, not a convention: a write is
// not_found there, while the parent, named explicitly, may still ask for it. A profile the folder doesn't allow is
// refused (profile_not_allowed), and where no default applies a command guesses nothing (profile_ambiguous); kelso
// mcp there serves the child, which stands in for its parent for agents (34).
func TestChildProfileInFolder(t *testing.T) {
	t.Parallel()
	e := shared(t, "double")
	e.exclusiveGitHub(t)
	u := e.newUser(t)
	u.login("acme")
	u.login("home")
	u.editConfig(func(s string) string { return s + childProfile })
	acme, old := u.dir("work/acme"), u.dir("work/acme-old")
	u.must("", "folder", "add", "~/work/acme", "--profile", "acme-ro,acme", "--default", "acme-ro", "--note", "ACME client work.")
	u.must("", "folder", "add", "~/work/acme-old", "--profile", "acme-ro,acme")

	t.Log("kelso profile init: a person at a terminal mints the child, pinned to its connection")
	if r := u.run(acme, false, "profile", "init", "acme-ro"); r.code == 0 || !strings.Contains(r.stderr, "terminal") {
		t.Fatalf("kelso profile init without a terminal: %s", r)
	}
	r := u.run(acme, true, "profile", "init", "acme-ro", "--lent", "--json")
	var minted struct {
		Profile     string            `json:"profile"`
		Parent      string            `json:"parent"`
		Connections map[string]string `json:"connections"`
		Session     string            `json:"session"`
	}
	r.json(t, &minted)
	if r.code != 0 || minted.Parent != "acme" || minted.Session == "" || !slices.Contains(mapValues(minted.Connections), e.Conns["github-work"].ID) {
		t.Fatalf("kelso profile init acme-ro: %+v\n%s", minted, r)
	}

	t.Log("kelso status in the folder: the child, by the folder's default")
	var st struct {
		Profile, Kind, Rule, Parent string
		Folder                      struct{ Default, Note string }
		Accounts                    []struct{ ID string }
	}
	u.must(acme, "status", "--json").json(t, &st)
	if st.Profile != "acme-ro" || st.Kind != "child" || st.Rule != "folder_default" || st.Parent != "acme" ||
		st.Folder.Default != "acme-ro" || st.Folder.Note != "ACME client work." ||
		len(st.Accounts) != 1 || st.Accounts[0].ID != e.Conns["github-work"].ID {
		t.Fatalf("kelso status: %+v", st)
	}

	t.Log("the child reads; a write is not_found at the gateway, and never reaches GitHub")
	r = u.must(acme, append([]string{"github", "issue", "get"}, issueArgs...)...)
	if !strings.Contains(r.stdout, "Crash on start") {
		t.Fatalf("a read as acme-ro: %s", r)
	}
	comments := e.githubComments()
	r = u.run(acme, false, append([]string{"call", "github.issue.comment.create", "body=From the read-only child."}, issueArgs...)...)
	if r.code == 0 || problemCode(r.stderr) != "not_found" {
		t.Fatalf("a write as acme-ro: want not_found, got %s", r)
	}
	if after := e.githubComments(); !mapsEqual(after, comments) {
		t.Fatalf("the child's write reached GitHub: %v → %v", comments, after)
	}
	// The parent, named on the command line, may: the folder allows it; the write is held for the user.
	r = u.want(5, acme, append([]string{"--profile", "acme", "call", "github.issue.comment.create", "--account", "github@github-work",
		"body=From the parent."}, issueArgs...)...)
	if reApproval.FindString(r.stdout+r.stderr) == "" {
		t.Fatalf("the parent's write: no approval: %s", r)
	}

	t.Log("a profile the folder doesn't allow: profile_not_allowed with the folder's profiles")
	r = u.run(acme, false, "--profile", "home", "status")
	if r.code == 0 || problemCode(r.stderr) != "profile_not_allowed" || !strings.Contains(r.stderr, "acme-ro") {
		t.Fatalf("--profile home in ~/work/acme: %s", r)
	}

	t.Log("no default in the folder: profile_ambiguous with the choices; nothing is guessed")
	r = u.run(old, false, append([]string{"github", "issue", "get"}, issueArgs...)...)
	if r.code == 0 || problemCode(r.stderr) != "profile_ambiguous" || !strings.Contains(r.stderr, "acme-ro") ||
		!strings.Contains(r.stderr, `"acme"`) {
		t.Fatalf("a call in ~/work/acme-old: %s", r)
	}

	t.Log("kelso mcp in ~/work/acme: the child, its reads as direct tools, no write tool")
	ag := u.mcp(acme)
	if ins := ag.instructions(); !strings.HasPrefix(ins, "kelso mcp: profile acme-ro (the folder entry's default, folder ~/work/acme).") {
		t.Fatalf("instructions: %q", ins)
	}
	tools := ag.tools()
	if tools["github_issue_get"] == nil || tools["kelso_ops_search"] == nil {
		t.Fatalf("direct mode: %v", keys(tools))
	}
	for name := range tools {
		if strings.Contains(name, "create") || name == "kelso_op_write" || name == "kelso_op_critical" {
			t.Fatalf("the child's tool list has %s: %v", name, keys(tools))
		}
	}
	res := ag.call("github_issue_get", issueInput())
	if res.isErr || str(res.sc, "account", "id") != e.Conns["github-work"].ID || !strings.Contains(res.text, "Crash on start") {
		t.Fatalf("github_issue_get as acme-ro: %s", res)
	}
	res = ag.call("kelso_session_info", nil)
	if res.isErr || str(res.sc, "local", "profile") != "acme-ro" || str(res.sc, "local", "rule") != "folder_default" {
		t.Fatalf("kelso_session_info: %s", res)
	}

	t.Log("kelso mcp in ~/work/acme-old: no default, and the child stands in for its parent (34)")
	ag = u.mcp(old)
	if ins := ag.instructions(); !strings.HasPrefix(ins, "kelso mcp: profile acme-ro (the folder entry's child profile, served in place of its parent") {
		t.Fatalf("instructions: %q", ins)
	}
	tools = ag.tools()
	if tools["github_issue_get"] == nil {
		t.Fatalf("the child's tools: %v", keys(tools))
	}
	for name := range tools {
		if strings.Contains(name, "create") || name == "kelso_op_write" || name == "kelso_op_critical" {
			t.Fatalf("the child's tool list has %s: %v", name, keys(tools))
		}
	}
	res = ag.call("kelso_session_info", nil)
	if res.isErr || str(res.sc, "local", "profile") != "acme-ro" || str(res.sc, "local", "rule") != "folder_child" {
		t.Fatalf("kelso_session_info in ~/work/acme-old: %s", res)
	}
}

// problemCode is the code of the JSON error kelso writes to stderr off a terminal.
func problemCode(stderr string) string {
	var p struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal([]byte(stderr), &p)
	return p.Error.Code
}

func mapValues(m map[string]string) []string {
	out := []string{}
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func mapsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
