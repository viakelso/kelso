package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// Making an agent of the workspace asks for exactly what was typed, with each connection by its id, stores its login where --out says, and changes nothing of the
// person's own sign-in.
func TestWorkspaceAgentAdd(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.Team.AgentRules = []gen.AgentRule{{Rule: "guests", Outcome: "deny", Connections: []string{"github", "jira"}, Agents: []string{}},
		{Rule: "emails", Outcome: "mask", Data: true, Connections: []string{"jira"}, Agents: []string{}},
		{Rule: "members", Outcome: "allow", Connections: []string{"github"}, Agents: []string{}}}
	github, jira := "con_"+strings.Repeat("g", 26), "con_"+strings.Repeat("j", 26)
	h.g.Connections = []gen.Connection{{Id: github, Label: "github"}, {Id: jira, Label: "jira"}}
	h.g.Team.LeavesOut = []string{jira}
	out := filepath.Join(t.TempDir(), "nightly")
	r := h.run("team", "agent", "add", "--name", "nightly", "--connections", "github, jira", "--read-only", "jira", "--until-ended", "--out", out)
	if r.code != 0 || len(h.g.Team.AgentsDid) != 1 {
		t.Fatalf("%d %s, did %v", r.code, r.err, h.g.Team.AgentsDid)
	}
	for _, want := range []string{`"name":"nightly"`, `"connections":["` + github + `","` + jira + `"]`, `"may":{"` + jira + `":["read"]}`, `"until_ended":true`} {
		if !strings.Contains(h.g.Team.AgentsDid[0], want) {
			t.Errorf("without %s: %s", want, h.g.Team.AgentsDid[0])
		}
	}
	if strings.Contains(h.g.Team.AgentsDid[0], "every_shared") || !strings.Contains(r.err, "goes on when people leave") {
		t.Errorf("%s\n%s", h.g.Team.AgentsDid[0], r.err)
	}
	for _, want := range []string{"rule guests: deny on github, jira", "data rule emails: mask on jira"} { // they will stop it, so they are named first
		if i := strings.Index(r.err, want); i < 0 || i > strings.Index(r.err, "belongs to the workspace and can sign in") {
			t.Errorf("without %q before it is made: %s", want, r.err)
		}
	}
	for _, want := range []string{"they open nothing for it:\n", "rule members: allow on github", "It can't use jira yet", "brings it back", "claude mcp add", "codex mcp add"} {
		if !strings.Contains(r.err, want) {
			t.Errorf("without %q: %s", want, r.err)
		}
	}
	if strings.Contains(r.err, "can't use github") {
		t.Errorf("says too much: %s", r.err)
	}
	if files, err := os.ReadDir(out); err != nil || len(files) < 2 {
		t.Errorf("its directory: %v, %v", files, err)
	}
	if r := h.run("team", "agent", "add", "--name", "other", "--connections", "github", "--out", out); r.code == 0 || len(h.g.Team.AgentsDid) != 1 {
		t.Errorf("into the directory of another one: %d, did %v", r.code, h.g.Team.AgentsDid)
	}
}

// A choice that is missing or says two things is refused before anything is sent, and only all-shared gives every connection.
func TestWorkspaceAgentChoice(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	const id = "agt_wwwwwwwwwwwwwwwwwwwwwwwwww"
	h.g.Team.Agents = []gen.WorkspaceAgent{{Id: id, Name: "nightly", CreatedAt: at, EveryShared: true, Connections: []gen.GivenConnection{}, Scopes: []string{}}}
	for name, flags := range map[string][]string{
		"none": nil, "empty": {"--connections", " ,"}, "all with a limit": {"--connections", "all-shared", "--read-only", "jira"},
		"a limit on another": {"--connections", "con_" + strings.Repeat("g", 26), "--read-only", "jira"},
	} {
		if r := h.run(append([]string{"team", "agent", "connections", "nightly"}, flags...)...); r.code != 2 || len(h.g.Team.AgentsDid) != 0 {
			t.Errorf("%s: %d %s, did %v", name, r.code, r.err, h.g.Team.AgentsDid)
		}
	}
	h.g.Team.Agents[0].EveryShared = false
	for _, args := range [][]string{{"connections", "nightly", "--connections", "all-shared"}, {"key", "nightly"}, {"end", id}} {
		if r := h.run(append([]string{"team", "agent"}, args...)...); r.code != 0 {
			t.Errorf("%v: %d %s", args, r.code, r.err)
		}
	}
	want := []string{"PUT /v1/admin/agents/{agent}/connections " + id + ` {"every_shared":true}`, "POST /v1/admin/agents/{agent}/reset " + id + " ",
		"DELETE /v1/admin/agents/{agent} " + id + " "}
	if got := h.g.Team.AgentsDid; strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("did\n%q\nwant\n%q", got, want)
	}
	if got := h.g.Team.SteppedUp; len(got) != 2 || got["/v1/admin/agents/{agent}"] != 0 {
		t.Errorf("confirmed %v: only what gives more is", got)
	}
	if r := h.run("team", "agent", "end", "nobody"); r.code == 0 || len(h.g.Team.AgentsDid) != 3 {
		t.Errorf("an unknown one: %d, did %v", r.code, h.g.Team.AgentsDid)
	}
}

// Every shared connection still means only those that let the agent in, so making one and changing one name the others. Both go through.
func TestWhatLeavesOutAnAgentWithEverySharedConnection(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	jira := "con_" + strings.Repeat("j", 26)
	h.g.Connections = []gen.Connection{{Id: "con_" + strings.Repeat("g", 26), Label: "github"}, {Id: jira, Label: "jira"}}
	h.g.Team.LeavesOut = []string{jira}
	for _, args := range [][]string{{"add", "--name", "nightly", "--connections", "all-shared", "--out", filepath.Join(t.TempDir(), "nightly")},
		{"connections", "nightly", "--connections", "all-shared"}} {
		r := h.run(append([]string{"team", "agent"}, args...)...)
		if r.code != 0 || !strings.Contains(r.err, "It can't use jira yet: its list of who may use it doesn't name the agent.") || strings.Contains(r.err, "can't use github") {
			t.Errorf("%s: %d %s", args[0], r.code, r.err)
		}
	}
}

// Each side of a hand-over confirms exactly what it sends: the person their choice, and who accepts the offer that was listed, by its
// id, so that one which took its place isn't accepted. Words that contradict each other are refused before anything is sent.
func TestHandOverInTheCLI(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	const id = "agt_wwwwwwwwwwwwwwwwwwwwwwwwww"
	github := "con_" + strings.Repeat("g", 26)
	h.g.Connections = []gen.Connection{{Id: github, Label: "github"}}
	h.g.Team.Agents = []gen.WorkspaceAgent{{Id: id, Name: "nightly", EveryShared: true, Connections: []gen.GivenConnection{}, Scopes: []string{}}}
	h.g.Team.Offers = []gen.AgentOffer{{Id: "aof_listed", Agent: id, Name: "nightly", By: "usr_x", Scopes: []string{},
		Connections: []gen.OfferedConnection{{Id: github, Label: "github", Connector: "github"}}}}
	for _, args := range [][]string{{"agent", "offer", id}, {"agent", "offer", id, "--withdraw", "--connections", "github"},
		{"agent", "offer", id, "--connections", "github", "--name", "n"}, {"team", "agent", "accept", "nobody"}} {
		if r := h.run(args...); r.code != 2 || len(h.g.Team.AgentsDid) != 0 {
			t.Errorf("%v: %d %s, did %v", args, r.code, r.err, h.g.Team.AgentsDid)
		}
	}
	if r := h.run("team", "agent", "offers"); r.code != 0 || !strings.Contains(r.out, "github") || !strings.Contains(r.out, "usr_x") {
		t.Errorf("the offers: %d %s %s", r.code, r.out, r.err)
	}
	for _, args := range [][]string{{"agent", "offer", id, "--connections", "github", "--read-only", "github"}, {"agent", "offer", id, "--connections", "all-shared", "--accept", "--name", "n"},
		{"agent", "offer", id, "--withdraw"}, {"team", "agent", "accept", "nightly", "--name", "reports"}, {"team", "agent", "decline", id},
		{"team", "agent", "responsible", "nightly", "usr_y"}} {
		if r := h.run(args...); r.code != 0 {
			t.Errorf("%v: %d %s", args, r.code, r.err)
		}
	}
	want := []string{"POST /v1/agents/{agent}/offer " + id + ` {"connections":["` + github + `"],"may":{"` + github + `":["read"]}}`,
		"POST /v1/agents/{agent}/offer " + id + ` {"accept":true,"every_shared":true,"name":"n"}`,
		"DELETE /v1/agents/{agent}/offer " + id + " ",
		"POST /v1/admin/agent-offers/{agent}/accept " + id + ` {"name":"reports","offer":"aof_listed"}`,
		"POST /v1/admin/agent-offers/{agent}/decline " + id + ` {"offer":"aof_listed"}`,
		"PUT /v1/admin/agents/{agent}/responsible " + id + ` {"user":"usr_y"}`}
	if got := h.g.Team.AgentsDid; strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("did\n%q\nwant\n%q", got, want)
	}
}

// Whom to ask about an agent is named by the person's name as well as their id. A name that nobody active has, or two have, changes
// nothing, and the list says when the person named isn't here any more.
func TestWhoIsAskedAboutAnAgentInTheCLI(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	const id = "agt_wwwwwwwwwwwwwwwwwwwwwwwwww"
	h.g.Team.Users = []gen.TeamUser{{Id: "usr_a", DisplayName: "Ada", Status: gen.TeamUserStatusActive, Roles: []string{}},
		{Id: "usr_gone", DisplayName: "Cy", Status: gen.TeamUserStatusLeft, Roles: []string{}}, {Id: "usr_b1", DisplayName: "Bo", Status: gen.TeamUserStatusActive, Roles: []string{}},
		{Id: "usr_b2", DisplayName: "Bo", Status: gen.TeamUserStatusActive, Roles: []string{}}, {Id: "usr_cy", DisplayName: "Cy", Status: gen.TeamUserStatusActive, Roles: []string{}},
		{Id: "usr_unnamed", Status: gen.TeamUserStatusActive, Roles: []string{}}}
	gone := "usr_gone"
	h.g.Team.Agents = []gen.WorkspaceAgent{{Id: id, Name: "nightly", EveryShared: true, Connections: []gen.GivenConnection{}, Scopes: []string{},
		Responsible: &gone, ResponsibleName: new("Cy"), ResponsibleInactive: new(true)}}
	h.tty = true
	if r := h.run("team", "agent", "list"); r.code != 0 || !strings.Contains(r.out, "Cy (not active here any more)") {
		t.Errorf("the list: %d %s %s", r.code, r.out, r.err)
	}
	h.tty = false
	for _, name := range []string{"Bo", "Nobody"} {
		if r := h.run("team", "agent", "responsible", "nightly", name); r.code != 2 || !strings.Contains(r.err, "kelso team list") || len(h.g.Team.AgentsDid) != 0 {
			t.Errorf("%s: %d %s, did %v", name, r.code, r.err, h.g.Team.AgentsDid)
		}
	}
	if r := h.run("team", "agent", "responsible", "nightly", ""); r.code != 2 || len(h.g.Team.AgentsDid) != 0 {
		t.Errorf("an empty name picked somebody: %d %s, did %v", r.code, r.err, h.g.Team.AgentsDid)
	}
	if r := h.run("team", "agent", "responsible", "nightly", "Cy"); r.code != 0 || !strings.Contains(r.err, "gets no right by it") ||
		len(h.g.Team.AgentsDid) != 1 || !strings.HasSuffix(h.g.Team.AgentsDid[0], `{"user":"usr_cy"}`) {
		t.Errorf("by name: %d %s, did %v", r.code, r.err, h.g.Team.AgentsDid)
	}
}

// Both the offerer's combined decision and the administrator's acceptance explain personal policy changes before confirmation.
func TestHandOverPolicyWarningsInTheCLI(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	const id = "agt_wwwwwwwwwwwwwwwwwwwwwwwwww"
	con := "con_" + strings.Repeat("g", 26)
	warning := "Rule person-deny will no longer hold. To keep it, use of: workspace or a rule for agent " + id
	h.g.Connections = []gen.Connection{{Id: con, Label: "github"}}
	h.g.Team.Agents = []gen.WorkspaceAgent{{Id: id, Name: "nightly", EveryShared: true, Connections: []gen.GivenConnection{}, Scopes: []string{}}}
	h.g.Team.HandoverWarnings = []string{warning}
	h.g.Team.Offers = []gen.AgentOffer{{Id: "aof_listed", Agent: id, Name: "nightly", By: "usr_x", PolicyWarnings: &h.g.Team.HandoverWarnings, Connections: []gen.OfferedConnection{{Id: con, Label: "github"}}, Scopes: []string{}}}
	for _, args := range [][]string{{"agent", "offer", id, "--connections", "github", "--accept"}, {"team", "agent", "accept", "nightly"}} {
		r := h.run(args...)
		if r.code != 0 || !strings.Contains(r.out+r.err, warning) {
			t.Errorf("%v: status %d, warning missing", args, r.code)
		}
	}
}
