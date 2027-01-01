package app

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// What stands behind a connection reaches the gateway as its limit, for a login of the agent's own and a lent one. Lost on the
// way, the agent could write where its person said that it only reads.
func TestAgentTokenLimitsAConnection(t *testing.T) {
	h := bundleHarness(t)
	if r := h.run("bundle", "create", "work", "--connections", "github,slack"); r.code != 0 {
		t.Fatal(r.err)
	}
	read, write := []gen.ActionCategory{"read"}, []gen.ActionCategory{"read", "write"}
	github, slack := "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", "con_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, tc := range []struct {
		args        []string
		connections string
		may         gen.ConnectionRights
		says        string
	}{
		{[]string{"--connections", "slack:read,github"}, "slack github", gen.ConnectionRights{"slack": read}, ""},
		{[]string{"--connections", "slack : read + write, github: read"}, "slack github", gen.ConnectionRights{"slack": write, "github": read}, ""},
		// A limit beside a bundle holds for the bundle's connection, by the id that the list names.
		{[]string{"--bundle", "work", "--connections", "slack:read,linear:read+write"}, github + " " + slack + " linear",
			gen.ConnectionRights{slack: read, "linear": write}, "github, slack (only reads), linear (only reads, writes) (from work)"},
		{[]string{"--bundle", "work", "--connections", slack + ":read"}, github + " " + slack, gen.ConnectionRights{slack: read}, "slack (only reads)"},
	} {
		got, said := h.agentGets(t, tc.args...)
		var lent struct{ May gen.ConnectionRights }
		if err := json.Unmarshal([]byte(h.g.Exchanges[len(h.g.Exchanges)-1].Constraints), &lent); err != nil {
			t.Fatal(err)
		}
		own := h.g.Policy.Logins[len(h.g.Policy.Logins)-1].Body.May
		same := func(m gen.ConnectionRights) bool {
			return maps.EqualFunc(m, tc.may, func(a, b []gen.ActionCategory) bool { return slices.Equal(a, b) })
		}
		if got != tc.connections || own == nil || !same(*own) || !same(lent.May) || !strings.Contains(said, tc.says) {
			t.Errorf("%v: connections %s, own %v, lent %v, said %s", tc.args, got, own, lent.May, said)
		}
	}
}

// --read-only takes the right to change things away and nothing else, also with every connection.
func TestAgentTokenReadOnly(t *testing.T) {
	h := bundleHarness(t)
	h.agentGets(t, "--connections", "github", "--read-only")
	own, lent := h.g.Policy.Logins[0].Body.Scopes, h.g.Exchanges[0].Scope
	want := "ops:read catalog:read approvals:wait"
	if own == nil || strings.Join(*own, " ") != want || lent != want {
		t.Fatalf("own %v, lent %q", own, lent)
	}
	if r := h.run("agent", "token", "b", "--connections", "all", "--read-only", "--out", filepath.Join(t.TempDir(), "b")); r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if b := h.g.Policy.Logins[1].Body; b.Connections != nil || slices.Contains(*b.Scopes, "ops:write") {
		t.Fatalf("asked for %+v", b)
	}
}

// A limit that can't be meant is refused before an agent is made; one that the gateway doesn't know leaves no agent behind, and no
// login without the limit.
func TestAgentTokenRefusesALimitItCantKeep(t *testing.T) {
	h := bundleHarness(t)
	if r := h.run("bundle", "create", "work", "--connections", "slack"); r.code != 0 {
		t.Fatal(r.err)
	}
	for _, args := range [][]string{
		{"--connections", "all:read"}, {"--connections", "slack:"}, {"--connections", "slack:reads"}, {"--connections", "slack:read+"},
		{"--connections", ":read"}, {"--connections", "slack:read,slack"}, {"--connections", "slack,slack:read"},
		{"--bundle", "work", "--connections", "slack:read,con_bbbbbbbbbbbbbbbbbbbbbbbbbb"},
		{"--connections", "slack:write"}, {"--connections", "slack:read+write", "--read-only"},
		{"--connections", "slack", "--read-only", "--scope", "ops:read ops:write"},
	} {
		for _, lent := range [][]string{nil, {"--lent"}} {
			r := h.run(slices.Concat([]string{"agent", "token", "x", "--out", filepath.Join(t.TempDir(), "x")}, args, lent)...)
			if r.code != 2 || len(h.g.Policy.Agents) != 0 {
				t.Errorf("%v: %d %s, agents %v", args, r.code, r.err, h.g.Policy.Agents)
			}
		}
	}
	h.g.Policy.NoLimits = true
	out := filepath.Join(t.TempDir(), "x")
	r := h.run("agent", "token", "x", "--connections", "slack:read", "--out", out)
	if r.code == 0 || !strings.Contains(r.err, "doesn't know limits") || len(h.g.Policy.Agents) != 0 {
		t.Fatalf("%d %s, agents %v", r.code, r.err, h.g.Policy.Agents)
	}
	if r := (&harness{t: t, g: h.g, dir: out}).run("connections", "list"); r.code == 0 {
		t.Error("the login without the limit was saved")
	}
}

// What the flags don't name goes back as the gateway had it: left out, it would be lifted. Less needs no confirmation, more does.
func TestAgentLimitsChangesOnlyWhatItNames(t *testing.T) {
	h := bundleHarness(t)
	h.loginAdmin()
	agent := "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	slack, github := []string{"con_bbbbbbbbbbbbbbbbbbbbbbbbbb"}, "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	h.g.Policy.Limits = gen.AgentLimitsView{Connections: &slack, May: &gen.ConnectionRights{slack[0]: {"read", "write"}}}

	if r := h.run("agent", "limits", agent, "--json"); r.code != 0 || !strings.Contains(r.out, slack[0]) || len(h.g.Policy.LimitSets) != 0 {
		t.Fatalf("shown: %d %s %s", r.code, r.out, r.err)
	}
	asked := len(h.g.StepUpSummaries)
	if r := h.run("agent", "limits", agent, "--read-only"); r.code != 0 || len(h.g.StepUpSummaries) != asked {
		t.Fatalf("less: %d %s, %d confirmations", r.code, r.err, len(h.g.StepUpSummaries)-asked)
	}
	got := h.g.Policy.LimitSets[0]
	if !got.ReadOnly || got.Connections == nil || !slices.Equal(*got.Connections, slack) || got.May == nil || len((*got.May)[slack[0]]) != 2 {
		t.Fatalf("sent %+v", got)
	}
	if r := h.run("agent", "limits", agent, "--connections", "github:read,slack"); r.code != 0 {
		t.Fatal(r.err)
	}
	if got = h.g.Policy.LimitSets[1]; !got.ReadOnly || !slices.Equal(*got.Connections, []string{github, slack[0]}) || len(*got.May) != 1 ||
		len((*got.May)[github]) != 1 {
		t.Fatalf("sent %+v", got)
	}
	for _, list := range []string{"github,nowhere", "github:read," + github} { // a name of nothing; one connection under both, with a limit
		if r := h.run("agent", "limits", agent, "--connections", list); r.code == 0 || len(h.g.Policy.LimitSets) != 2 {
			t.Errorf("%s: %d %s", list, r.code, r.err)
		}
	}
	if r := h.run("agent", "limits", agent, "--connections", "all", "--read-write"); r.code != 0 || len(h.g.StepUpSummaries) != asked+1 {
		t.Fatalf("more: %d %s, %d confirmations", r.code, r.err, len(h.g.StepUpSummaries)-asked)
	}
	if got = h.g.Policy.LimitSets[2]; got.ReadOnly || got.Connections != nil || got.May != nil {
		t.Fatalf("sent %+v", got)
	}
	// Logins that differ are shown with what they may do together. Sent back for what wasn't named, that would be more for one of them.
	h.g.Policy.Limits = gen.AgentLimitsView{Connections: &slack, Differ: true}
	for _, args := range [][]string{{"--read-only"}, {"--read-write"}, {"--connections", "slack"}} {
		if r := h.run(append([]string{"agent", "limits", agent}, args...)...); r.code != 2 || !strings.Contains(r.err, "different limits") || len(h.g.Policy.LimitSets) != 3 {
			t.Errorf("%v for logins that differ: %d %s", args, r.code, r.err)
		}
	}
	if r := h.run("agent", "limits", agent, "--connections", "slack", "--read-only"); r.code != 0 || len(h.g.Policy.LimitSets) != 4 {
		t.Errorf("both named, for logins that differ: %d %s", r.code, r.err)
	}
	// From a login that follows a bundle connections can be taken; if only the right to change things is named, they go back as they came.
	h.g.Policy.Limits = gen.AgentLimitsView{Connections: &slack, Following: true, Follows: &[]gen.NamedRef{{Id: "bdl_aaaaaaaaaaaaaaaaaaaaaaaaaa", Name: "work"}}}
	if r := h.run("agent", "limits", agent, "--read-only"); r.code != 0 || len(h.g.Policy.LimitSets) != 5 || !slices.Equal(*h.g.Policy.LimitSets[4].Connections, slack) {
		t.Errorf("only reading for one that follows: %d %s", r.code, r.err)
	}
	h.g.Policy.Limits = gen.AgentLimitsView{Connections: &slack, Following: true, Differ: true}
	if r := h.run("agent", "limits", agent, "--read-write"); r.code != 0 || !strings.Contains(r.err, "--read-write changes nothing") || len(h.g.Policy.LimitSets) != 5 {
		t.Errorf("a right that one of them has, for logins that follow and differ: %d %s", r.code, r.err)
	}
	if r := h.run("agent", "limits", agent, "--connections", "slack"); r.code != 0 || len(h.g.Policy.LimitSets) != 6 || h.g.Policy.LimitSets[5].ReadOnly {
		t.Errorf("a list alone, for logins that follow and differ: %d %s", r.code, r.err)
	}
	sets := len(h.g.Policy.LimitSets)
	for _, args := range [][]string{{"--read-only", "--read-write"}, {"--connections", ""}, {"--connections", "all,slack"}, {"--connections", "slack:fly"},
		{"--connections", "slack:read+write", "--read-only"}} {
		if r := h.run(append([]string{"agent", "limits", agent}, args...)...); r.code != 2 || len(h.g.Policy.LimitSets) != sets {
			t.Errorf("%v: %d %s", args, r.code, r.err)
		}
	}
}
