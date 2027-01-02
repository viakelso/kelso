package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/argv"
)

// fakeMCPClients answers as the clients do: Claude Code refuses to add a name that the scope has already and to remove one
// that it hasn't, codex replaces. entries has each client's entries by scope.
type fakeMCPClients struct {
	calls   [][]string
	entries map[string]string
	broken  bool
	full    bool // claude adds nothing any more
}

func (*fakeMCPClients) LookPath(name string) (string, error) {
	if name == "claude" || name == "codex" {
		return "/clients/" + name, nil
	}
	return "", errors.New("not installed")
}
func (f *fakeMCPClients) Run(_ context.Context, args []string) error {
	f.calls = append(f.calls, slices.Clone(args))
	if f.broken {
		return errors.New("the client is broken")
	}
	if f.entries == nil {
		f.entries = map[string]string{}
	}
	key, entry := filepath.Base(args[0]), strings.Join(args, " ")
	if key == "claude" {
		i := slices.Index(args, "--scope")
		if i < 0 {
			return errors.New("no scope: the entry would count in this folder alone")
		}
		key += " " + args[i+1]
		if _, there := f.entries[key]; there == (args[2] == "add") {
			return errors.New("already there, or not there")
		}
		if f.full && args[2] == "add" {
			return errors.New("the settings can't be written")
		}
	}
	if args[2] == "remove" {
		delete(f.entries, key)
	} else {
		f.entries[key] = entry
	}
	return nil
}

// Pairing reaches every folder of the person, and its entry is the one that counts: neither an earlier one for the person
// nor one for this folder alone stays beside it.
func TestPairingClientSetupLeavesOneEntry(t *testing.T) {
	for name, before := range map[string]map[string]string{
		"first":              {},
		"paired before":      {"claude user": "old", "codex": "old"},
		"in this folder":     {"claude local": "old"},
		"in both":            {"claude user": "old", "claude local": "old"},
		"the project's file": {"claude project": "theirs"},
	} {
		t.Run(name, func(t *testing.T) {
			machine := &fakeMCPClients{entries: before}
			var out bytes.Buffer
			inv := &invocation{env: Env{Stdin: strings.NewReader("yes\n"), Stderr: &out, StdinTTY: true, mcpClients: machine}, res: &argv.Result{}}
			inv.offerAgentMCPClients(t.Context(), "/agent")
			for _, key := range []string{"claude user", "codex"} {
				if !strings.Contains(machine.entries[key], "KELSO_CONFIG_DIR=/agent") {
					t.Errorf("%s: %q", key, machine.entries[key])
				}
			}
			if _, stale := machine.entries["claude local"]; stale {
				t.Error("the entry for this folder alone hides the new one")
			}
			if name == "the project's file" && machine.entries["claude project"] != "theirs" {
				t.Error("an entry that a project shares was touched")
			}
			for _, says := range []string{"every folder", "--scope local", ".codex/config.toml", "Added kelso to claude.", "claude mcp remove --scope local kelso"} {
				if !strings.Contains(out.String(), says) {
					t.Errorf("the output doesn't say %q:\n%s", says, out.String())
				}
			}
		})
	}
	machine := &fakeMCPClients{broken: true}
	var out bytes.Buffer
	inv := &invocation{env: Env{Stdin: strings.NewReader("yes\n"), Stderr: &out, StdinTTY: true, mcpClients: machine}, res: &argv.Result{}}
	inv.offerAgentMCPClients(t.Context(), "/agent")
	if strings.Contains(out.String(), "Added kelso") || strings.Count(out.String(), "did not finish") != 2 {
		t.Errorf("a failed setup:\n%s", out.String())
	}
}

// The earlier entry has to go before the new one is added. If that fails then, the person learns what is gone and how to
// get it back.
func TestPairingClientSetupSaysWhatItRemoved(t *testing.T) {
	for _, before := range []map[string]string{{"claude user": "old"}, {}} {
		machine := &fakeMCPClients{entries: before, full: true}
		had := len(before) > 0
		var out bytes.Buffer
		inv := &invocation{env: Env{Stdin: strings.NewReader("yes\n"), Stderr: &out, StdinTTY: true, mcpClients: machine}, res: &argv.Result{}}
		inv.offerAgentMCPClients(t.Context(), "/agent")
		if got := out.String(); strings.Contains(got, "Added kelso to claude") || strings.Contains(got, "It was removed to make room") != had ||
			strings.Contains(got, "To get the earlier entry back") != had || strings.Contains(got, "did not finish") == had {
			t.Errorf("an entry from before: %v\n%s", had, got)
		}
	}
}

// An entry that the folder's .mcp.json shares comes before the person's own there. It isn't the pairing's to change, but the
// person hears of it.
func TestPairingClientSetupNamesTheProjectsEntry(t *testing.T) {
	for content, want := range map[string]bool{
		`{"mcpServers": {"kelso": {"command": "kelso"}}}`: true, `{"mcpServers": {"other": {"command": "x"}}}`: false, "not JSON": false, "": false,
	} {
		t.Chdir(t.TempDir())
		if content != "" {
			if err := os.WriteFile(".mcp.json", []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		inv := &invocation{env: Env{Stdin: strings.NewReader("yes\n"), Stderr: &out, StdinTTY: true, mcpClients: &fakeMCPClients{}}, res: &argv.Result{}}
		inv.offerAgentMCPClients(t.Context(), "/agent")
		if got := strings.Contains(out.String(), ".mcp.json in this folder has an entry named kelso"); got != want {
			t.Errorf("with %q it is named: %v\n%s", content, got, out.String())
		}
	}
}

// Registering a client is optional and needs the shown commands plus explicit consent, including replacing a same-name entry.
func TestPairingClientSetupNeedsTheShownConsent(t *testing.T) {
	for _, tc := range []struct {
		name, answer        string
		terminal, noPrompts bool
		want                int
	}{{"yes", "yes\n", true, false, 2}, {"decline", "no\n", true, false, 0}, {"default", "\n", true, false, 0}, {"no terminal", "yes\n", false, false, 0}, {"no prompts", "yes\n", true, true, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			machine := &fakeMCPClients{}
			var out bytes.Buffer
			inv := &invocation{env: Env{Stdin: strings.NewReader(tc.answer), Stderr: &out, StdinTTY: tc.terminal, mcpClients: machine}, res: &argv.Result{Set: map[string]bool{"no_prompts": tc.noPrompts}, Values: map[string]any{"no_prompts": tc.noPrompts}}}
			dir := filepath.Join(t.TempDir(), "agent's own directory")
			inv.offerAgentMCPClients(t.Context(), dir)
			if len(machine.entries) != tc.want || tc.want == 0 && len(machine.calls) != 0 {
				t.Fatalf("ran %q without the expected consent", machine.calls)
			}
			for _, client := range []string{"claude", "codex"} {
				if !strings.Contains(out.String(), client+" mcp add ") || !strings.Contains(out.String(), "KELSO_CONFIG_DIR=") {
					t.Error("manual command is missing")
				}
			}
			if tc.terminal && !tc.noPrompts && !strings.Contains(out.String(), "replace an existing entry named kelso") {
				t.Fatal("same-name replacement was not part of the question")
			}
			for _, args := range machine.calls {
				if args[2] == "add" && !slices.Contains(args, "KELSO_CONFIG_DIR="+dir) || slices.Contains(args, "-c") {
					t.Fatal("the agent directory changed or a shell was used")
				}
			}
		})
	}
}
