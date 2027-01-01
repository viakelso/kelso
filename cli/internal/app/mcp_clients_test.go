package app

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/argv"
)

type fakeMCPClients struct{ calls [][]string }

func (*fakeMCPClients) LookPath(name string) (string, error) {
	if name == "claude" || name == "codex" {
		return "/clients/" + name, nil
	}
	return "", errors.New("not installed")
}
func (f *fakeMCPClients) Run(_ context.Context, args []string) error {
	f.calls = append(f.calls, slices.Clone(args))
	return nil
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
			if len(machine.calls) != tc.want {
				t.Fatalf("ran %d client commands without the expected consent", len(machine.calls))
			}
			for _, client := range []string{"claude", "codex"} {
				if !strings.Contains(out.String(), client+" mcp add kelso") || !strings.Contains(out.String(), "KELSO_CONFIG_DIR=") {
					t.Error("manual command is missing")
				}
			}
			if tc.terminal && !tc.noPrompts && !strings.Contains(out.String(), "replace an existing entry named kelso") {
				t.Fatal("same-name replacement was not part of the question")
			}
			for _, args := range machine.calls {
				if !slices.Contains(args, "KELSO_CONFIG_DIR="+dir) || slices.Contains(args, "-c") {
					t.Fatal("the agent directory changed or a shell was used")
				}
			}
		})
	}
}
