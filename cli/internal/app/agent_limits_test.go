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
