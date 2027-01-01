package app

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

func bundleHarness(t *testing.T) *harness {
	h := newHarness(t)
	h.login()
	for id, label := range map[string]string{"con_aaaaaaaaaaaaaaaaaaaaaaaaaa": "github", "con_bbbbbbbbbbbbbbbbbbbbbbbbbb": "slack", "con_cccccccccccccccccccccccccc": "linear"} {
		h.g.Connections = append(h.g.Connections, gen.Connection{Id: id, Label: label, Connector: label, Status: "active", Scope: "shared"})
	}
	return h
}

// agentGets sets agents up with args, one with a login of its own and one with a lent one, and returns the connections that both ask
// for, and what the command said.
func (h *harness) agentGets(t *testing.T, args ...string) (connections, said string) {
	t.Helper()
	args = append([]string{"agent", "token", "a", "--resource", "api"}, args...)
	own := h.run(append(args, "--out", filepath.Join(t.TempDir(), "own"))...)
	lent := h.run(append(args, "--lent", "--out", filepath.Join(t.TempDir(), "lent"))...)
	if own.code != 0 || lent.code != 0 {
		t.Fatalf("%v: %d %s; lent: %d %s", args, own.code, own.err, lent.code, lent.err)
	}
	var asked struct{ Connections []string }
	if err := json.Unmarshal([]byte(h.g.Exchanges[len(h.g.Exchanges)-1].Constraints), &asked); err != nil {
		t.Fatal(err)
	}
	if got := h.g.Policy.Logins[len(h.g.Policy.Logins)-1].Body.Connections; got == nil || !slices.Equal(*got, asked.Connections) {
		t.Fatalf("%v: a login of its own gets %v, a lent one %v", args, got, asked.Connections)
	}
	return strings.Join(asked.Connections, " "), own.err
}

// The agent asks for the sum of its bundles and single connections, each once and those of a bundle by id: by name, a rename
// between reading the bundle and the login would choose another connection.
func TestAgentTokenFromBundles(t *testing.T) {
	h := bundleHarness(t)
	for _, args := range [][]string{{"work", "--connections", "github,slack"}, {"more", "--connections", "slack"}} {
		if r := h.run(append([]string{"bundle", "create"}, args...)...); r.code != 0 {
			t.Fatalf("create: %d %s", r.code, r.err)
		}
	}
	got, said := h.agentGets(t, "--bundle", "work", "--bundle", "more", "--connections", "github,linear")
	if want := "con_aaaaaaaaaaaaaaaaaaaaaaaaaa con_bbbbbbbbbbbbbbbbbbbbbbbbbb linear"; got != want {
		t.Fatalf("asked for %s, want %s", got, want)
	}
	if !strings.Contains(said, "The agent can use: github, slack, linear (from work, more).") {
		t.Fatalf("said %s", said)
	}
	if from := h.g.Policy.MadeFrom[h.g.Policy.Agents[0].Id]; !slices.Equal(from, []string{h.g.Policy.Bundles[0].Id, h.g.Policy.Bundles[1].Id}) {
		t.Fatalf("made from %v", from)
	}

	// What can't be used is named, and a bundle without anything left makes no agent: with no list it would get everything.
	h.g.Policy.Bundles[0].Entries[1].State = gen.AccessBundleEntryStateRemoved
	h.g.Policy.Bundles[1].Entries[0] = gen.AccessBundleEntry{Connection: "con_bbbbbbbbbbbbbbbbbbbbbbbbbb", State: gen.AccessBundleEntryStateUnavailable}
	if _, said = h.agentGets(t, "--bundle", "work"); !strings.Contains(said, "Left out of work: slack (removed).") ||
		!strings.Contains(said, "The agent can use: github (from work).") {
		t.Fatalf("with a removed connection: %s", said)
	}
	agents, logins, exchanges := len(h.g.Policy.Agents), len(h.g.Policy.Logins), len(h.g.Exchanges)
	for name, args := range map[string][]string{
		"nothing in the access bundle more can be used": {"--bundle", "more"},
		"you have no access bundle other":               {"--bundle", "other"},
		"give one or the other":                         {"--bundle", "work", "--connections", "all"},
	} {
		r := h.run(append([]string{"agent", "token", "x", "--out", filepath.Join(t.TempDir(), "x")}, args...)...)
		if r.code != 2 || !strings.Contains(r.err, name) {
			t.Errorf("%v: %d %s", args, r.code, r.err)
		}
	}
	if len(h.g.Policy.Agents) != agents || len(h.g.Policy.Logins) != logins || len(h.g.Exchanges) != exchanges {
		t.Error("a refused bundle left an agent or a login behind")
	}
}

// A bundle's name may be anything. Taken for another bundle's id, for two bundles or for a flag's word, it would give an agent other
// connections than the ones of the bundle that was named, or change and delete another one.
func TestABundleIsFoundAsItIsNamed(t *testing.T) {
	h := bundleHarness(t)
	create := func(name, connection string) string {
		t.Helper()
		if r := h.run("bundle", "create", name, "--connections", connection); r.code != 0 {
			t.Fatalf("create %s: %d %s", name, r.code, r.err)
		}
		return h.g.Policy.Bundles[len(h.g.Policy.Bundles)-1].Id
	}
	first := create("z", "github")
	posing := create(first, "slack") // its name is the id of the first
	all := h.g.Policy.Bundles
	h.g.Policy.Bundles = append(all[1:2:2], all[0]) // by name it is listed before
	create("read", "github")
	create("write", "slack")
	create("read,write", "linear")
	create("all", "github")
	github, slack, linear := "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", "con_bbbbbbbbbbbbbbbbbbbbbbbbbb", "con_cccccccccccccccccccccccccc"
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--bundle", first}, github},
		{[]string{"--bundle", posing}, slack},
		{[]string{"--bundle", "read,write"}, linear},
		{[]string{"--bundle", "read", "--bundle", "write"}, github + " " + slack},
		{[]string{"--bundle", "all"}, github},
		{[]string{"--bundle", "all", "--bundle", "write"}, github + " " + slack},
		{[]string{"--bundle", "all", "--connections", "linear"}, github + " linear"},
	} {
		if got, _ := h.agentGets(t, tc.args...); got != tc.want {
			t.Errorf("%v asked for %s, want %s", tc.args, got, tc.want)
		}
	}
	if r := h.run("bundle", "show", first); r.code != 0 || !strings.Contains(r.out, `"z"`) {
		t.Errorf("show: %d %s", r.code, r.out)
	}
	if r := h.run("bundle", "edit", first, "--name", "y"); r.code != 0 {
		t.Errorf("edit: %d %s", r.code, r.err)
	}
	if r := h.run("bundle", "delete", first); r.code != 0 {
		t.Errorf("delete: %d %s", r.code, r.err)
	}
	if left := h.g.Policy.Bundles; len(left) != 5 || left[0].Id != posing || left[0].Name != first {
		t.Errorf("left are %+v", left)
	}
}

// An edit keeps the other entries, those that can't be used included, and names the version it read.
func TestBundleEdit(t *testing.T) {
	h := bundleHarness(t)
	h.run("bundle", "create", "work", "--connections", "github,slack")
	h.g.Policy.Bundles[0].Entries = append(h.g.Policy.Bundles[0].Entries, gen.AccessBundleEntry{Connection: "con_dddddddddddddddddddddddddd", State: gen.AccessBundleEntryStateRemoved})
	r := h.run("bundle", "edit", "work", "--add", "linear", "--remove", "slack", "--name", "office")
	if r.code != 0 {
		t.Fatalf("edit: %d %s", r.code, r.err)
	}
	b := h.g.Policy.Bundles[0]
	var got []string
	for _, e := range b.Entries {
		got = append(got, e.Connection[4:5])
	}
	if b.Name != "office" || b.Version != 2 || strings.Join(got, "") != "adc" {
		t.Fatalf("%s v%d %v", b.Name, b.Version, got)
	}
	h.tty = true // the table, not JSON
	r = h.run("bundle", "list")
	h.tty = false
	if r.code != 0 || !strings.Contains(r.out, "github, con_dddddddddddddddddddddddddd (removed), linear") {
		t.Fatalf("list: %d %s %s", r.code, r.out, r.err)
	}
	for _, args := range [][]string{{"--remove", "slack"}, {}} {
		if r := h.run(append([]string{"bundle", "edit", "office"}, args...)...); r.code != 2 || h.g.Policy.Bundles[0].Version != 2 {
			t.Errorf("%v: %d %s", args, r.code, r.err)
		}
	}
	if r := h.run("bundle", "delete", "office"); r.code != 0 || len(h.g.Policy.Bundles) != 0 {
		t.Fatalf("delete: %d %s", r.code, r.err)
	}
}
