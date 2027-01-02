package app

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/sdk/go/api"
)

func refreshHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 2
	h.g.Confirm.After = 2
	h.g.Connections = []gen.Connection{{Id: conID, Label: "work", Connector: "atlassian", Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "default"}}
	from := "1.6.0"
	scopes := []string{"read:jira-work", "read:confluence-content.all"}
	h.g.Refresh.Plan = gen.ConnectionRefreshPlan{Label: "work", Connector: "atlassian", FromVersion: &from, ToVersion: "1.7.0",
		Fence: []string{"https://acme.atlassian.net/rest/api/2/", "https://acme.atlassian.net/wiki/rest/api/"},
		Added: []string{"https://acme.atlassian.net/wiki/rest/api/"}, Removed: []string{}, SlotsAdded: []string{"mcp"},
		SlotsRemoved: []string{"legacy"}, Scopes: &scopes, SignInAgain: true, Plan: "pln-1"}
	return h
}

// The plan shows what the credential will newly reach; --dry-run changes nothing, and the refresh takes a step-up
// whose summary names the added fence.
func TestRefreshConnection(t *testing.T) {
	h := refreshHarness(t)
	r := h.run("connections", "refresh", "work", "--dry-run")
	if r.code != 0 || len(h.g.Refresh.Done) != 0 || !strings.Contains(r.err, "+ sends the credential to https://acme.atlassian.net/wiki/rest/api/") ||
		!strings.Contains(r.err, "1.6.0 → 1.7.0") || !strings.Contains(r.out, "1.7.0") {
		t.Fatalf("dry run: %d %s %s", r.code, r.out, r.err)
	}
	for _, want := range []string{"+ credential slot mcp", "- credential slot legacy"} {
		if !strings.Contains(r.err, want) {
			t.Fatalf("dry run lacks %q: %s", want, r.err)
		}
	}
	// The step-up is bound to the plan shown: the fake gateway checks the body carries its digest.
	r = h.run("connections", "refresh", "work")
	if r.code != 0 || len(h.g.Refresh.Done) != 1 || h.g.Refresh.Done[0] != conID {
		t.Fatalf("refresh: %d %s %s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.err, h.g.URL()+"/step-up/cch_") || !strings.Contains(r.err, "kelso connections oauth work") {
		t.Fatalf("no step-up link or sign-in hint:\n%s", r.err)
	}
	if len(h.g.Refresh.Proofs) != 0 || h.g.Confirm.Opened != 0 {
		t.Fatal("a remote broker's refresh went through an owner confirmation")
	}
}

// An up-to-date connection's dry run says so, with no earlier version and no sign-in, even when the
// gateway recorded no version for it.
func TestRefreshUpToDate(t *testing.T) {
	h := refreshHarness(t)
	h.g.Refresh.Plan = gen.ConnectionRefreshPlan{Label: "work", Connector: "atlassian", ToVersion: "1.7.0",
		Fence: []string{"https://acme.atlassian.net/rest/api/2/"}, Added: []string{}, Removed: []string{}, SlotsAdded: []string{},
		SlotsRemoved: []string{}, UpToDate: true, Plan: "pln-2"}
	r := h.run("connections", "refresh", "work", "--dry-run")
	if r.code != 0 || !strings.Contains(r.err, "is up to date with atlassian 1.7.0") ||
		strings.Contains(r.err, "earlier") || strings.Contains(r.err, "sign in again") || strings.Contains(r.err, "→") {
		t.Fatalf("dry run: %d %s %s", r.code, r.out, r.err)
	}
}

// A confirmed broker's refresh is confirmed with a passkey through the browser over the statement the CLI checked.
func TestRefreshConnectionConfirmed(t *testing.T) {
	h := refreshHarness(t)
	h.g.Refresh.Plan.Confirmation = true
	r := h.run("connections", "refresh", "work", "--no-browser")
	if r.code != 0 || len(h.g.Refresh.Proofs) != 1 || len(h.g.Refresh.Done) != 1 || h.g.Confirm.Opened != 1 {
		t.Fatalf("refresh: %d %s %s", r.code, r.out, r.err)
	}
	for _, want := range []string{"https://acme.atlassian.net/wiki/rest/api/", fakegw.ConfirmBroker, "Check code"} {
		if !strings.Contains(r.err, want) {
			t.Errorf("the statement shown lacks %q:\n%s", want, r.err)
		}
	}

	for name, edit := range map[string]func(*brokerlocal.ConnectionStatement, *brokerlocal.ConnectionRecord){
		"label": func(s *brokerlocal.ConnectionStatement, _ *brokerlocal.ConnectionRecord) { s.Label = "other" },
		"connection": func(_ *brokerlocal.ConnectionStatement, r *brokerlocal.ConnectionRecord) {
			r.ID = "con_01jotherotherotherotherot1"
		},
		"fence": func(_ *brokerlocal.ConnectionStatement, r *brokerlocal.ConnectionRecord) {
			r.Fence["default"] = append(r.Fence["default"], brokerlocal.FenceEntry{Scheme: "https", Host: "evil.example.com", PathPrefix: "/"})
		},
		"expired": func(s *brokerlocal.ConnectionStatement, _ *brokerlocal.ConnectionRecord) { s.Iat, s.Exp = 1_000, 1_100 },
	} {
		t.Run(name, func(t *testing.T) {
			h := refreshHarness(t)
			h.g.Refresh.Plan.Confirmation = true
			h.g.Refresh.Edit = edit
			r := h.run("connections", "refresh", "work", "--no-browser")
			if r.code == 0 || !strings.Contains(r.err, "confirmation_invalid") || h.g.Confirm.Opened != 0 || len(h.g.Refresh.Done) != 0 {
				t.Fatalf("%d %s", r.code, r.err)
			}
		})
	}
}

// The scopes line quotes each scope as the service writes it (Linear's "read,write" is one) and says it concerns an
// OAuth sign-in only.
func TestRefreshScopesLine(t *testing.T) {
	scopes := []string{"read", "read,write"}
	lines := strings.Join(refreshLines(api.ConnectionRefreshPlan{Label: "linear", Connection: "con_x", Connector: "linear",
		ToVersion: "1.6.0", SignInAgain: true, Scopes: &scopes}), "\n")
	if !strings.Contains(lines, `"read", "read,write"`) || !strings.Contains(lines, "OAuth") {
		t.Fatalf("%s", lines)
	}
}

// A refresh that changes neither the fence nor the slots says it records the version only, and one that
// adds an entry lists it without that line.
func TestRefreshVersionOnlyLine(t *testing.T) {
	from := "1.6.0"
	pl := api.ConnectionRefreshPlan{Label: "github", Connection: "con_x", Connector: "github", FromVersion: &from,
		ToVersion: "1.7.0", Added: []string{}, Removed: []string{}, SlotsAdded: []string{}}
	lines := strings.Join(refreshLines(pl), "\n")
	if !strings.Contains(lines, "1.6.0 → 1.7.0") || !strings.Contains(lines, "records the version only") {
		t.Fatalf("%s", lines)
	}
	pl.Added = []string{"https://uploads.github.com/"}
	if lines = strings.Join(refreshLines(pl), "\n"); strings.Contains(lines, "version only") ||
		!strings.Contains(lines, "+ sends the credential to https://uploads.github.com/") {
		t.Fatalf("%s", lines)
	}
}

// A command that is also the first words of others names them in its help (kelso mcp --help).
func TestHelpNamesSubcommands(t *testing.T) {
	h := newHarness(t)
	r := h.run("mcp", "--help")
	for _, sub := range []string{"mcp tools", "mcp call", "mcp pin"} {
		if !strings.Contains(r.out, sub) {
			t.Fatalf("kelso mcp --help doesn't name %s:\n%s", sub, r.out)
		}
	}
}

// Words that begin commands and are none themselves list these commands, for every such group and without a sign-in.
// A wrong word after them points to that list.
func TestHelpOfAGroupListsItsCommands(t *testing.T) {
	h := newHarness(t)
	groups := map[string]bool{}
	for _, c := range commands {
		for words := strings.Fields(c.name); len(words) > 1; {
			words = words[:len(words)-1]
			name := strings.Join(words, " ")
			groups[name] = !slices.ContainsFunc(commands, func(c *command) bool { return c.name == name })
		}
	}
	if !groups["browser"] || !groups["browser profiles"] || !groups["agent"] {
		t.Fatalf("groups %v", groups)
	}
	for name, only := range groups {
		if !only {
			continue // a command with help of its own
		}
		for _, last := range []string{"--help", "-h", "help", ""} {
			args := strings.Fields(name + " " + last)
			r := h.run(args...)
			if r.code != 0 || !strings.Contains(r.out, "Commands under kelso "+name+":\n") {
				t.Errorf("kelso %s: exit %d, %q %s", strings.Join(args, " "), r.code, r.out, r.err)
			}
			for _, c := range commands {
				if strings.HasPrefix(c.name, name+" ") && !strings.Contains(r.out, "  "+c.name+" ") {
					t.Errorf("kelso %s doesn't name %s", strings.Join(args, " "), c.name)
				}
			}
		}
	}
	for _, args := range [][]string{{"browser", "--purpose", "x", "--", "true"}, {"browser", "--purpose", "x", "--", "true", "--help"}, {"browser", "--yes", "setup"},
		{"team", "--bogus"}, {"admin", "--propose"}, {"browser", "--json"}, {"--json", "browser"}} {
		if r := h.run(args...); r.code != 2 || r.out != "" || !strings.Contains(r.err, " --help` lists them") {
			t.Errorf("%v: a wrong command: exit %d, %q %s", args, r.code, r.out, r.err)
		}
	}
	if r := h.run("browser", "opne", "shop"); r.code != 2 || !strings.Contains(r.err, "kelso browser --help") {
		t.Errorf("a wrong word: %d %s", r.code, r.err)
	}
}
