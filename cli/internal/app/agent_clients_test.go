package app

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Registering either kind of agent must point each MCP client at that agent's saved login, as one argument even with spaces.
func TestAgentTokenPrintsMCPClientsWithTheAgentsOwnLogin(t *testing.T) {
	for _, lent := range []bool{false, true} {
		t.Run(map[bool]string{false: "own", true: "lent"}[lent], func(t *testing.T) {
			h := newHarness(t)
			h.login()
			out := filepath.Join(t.TempDir(), "agent with spaces")
			args := []string{"agent", "token", "triage", "--connections", "all", "--out", out}
			if lent {
				args = append(args, "--lent", "--ttl", "1h")
			}
			r := h.run(args...)
			if r.code != 0 {
				t.Fatalf("agent token failed with exit %d", r.code)
			}
			seen := map[string]bool{}
			for _, line := range strings.Split(r.err, "\n") {
				words := shellWords(line)
				if len(words) < 3 || (words[0] != "claude" && words[0] != "codex") || words[1] != "mcp" || words[2] != "add" {
					continue
				}
				want := []string{"codex", "mcp", "add", "kelso", "--env", "KELSO_CONFIG_DIR=" + out}
				if words[0] == "claude" {
					want = []string{"claude", "mcp", "add", "--scope", "user", "kelso", "--env", "KELSO_CONFIG_DIR=" + out, "--transport", "stdio"}
				}
				want = append(want, "--", "kelso", "mcp")
				if !slices.Equal(words, want) {
					t.Errorf("%s command has wrong arguments: %q", words[0], words)
				}
				seen[words[0]] = true
			}
			if !seen["claude"] || !seen["codex"] {
				t.Fatal("both MCP client commands must name the agent's own config directory")
			}
		})
	}
}

func TestAgentTokenForAPIOnlyDoesNotSuggestMCPClients(t *testing.T) {
	h := newHarness(t)
	h.login()
	r := h.run("agent", "token", "triage", "--connections", "all", "--resource", "api", "--out", filepath.Join(t.TempDir(), "agent"))
	if r.code != 0 {
		t.Fatalf("agent token failed with exit %d", r.code)
	}
	if strings.Contains(r.err, "claude mcp add") || strings.Contains(r.err, "codex mcp add") {
		t.Fatal("an API-only login cannot run an MCP server")
	}
}

func TestMCPHelpNamesTheAgentsDirectoryForBothClients(t *testing.T) {
	h := newHarness(t)
	r := h.run("mcp", "--help")
	if r.code != 0 {
		t.Fatalf("mcp help failed with exit %d", r.code)
	}
	for _, client := range []string{"claude", "codex"} {
		found := false
		for _, line := range strings.Split(r.out, "\n") {
			if strings.Contains(line, map[string]string{"claude": "claude mcp add --scope user kelso", "codex": "codex mcp add kelso"}[client]) && strings.Contains(line, "KELSO_CONFIG_DIR=") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s MCP example must select the agent's login", client)
		}
	}
}
