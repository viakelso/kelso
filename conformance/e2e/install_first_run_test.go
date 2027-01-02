package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestInstallerLocalDefaultsNeedNoConfigurationAnswers: a person who runs the local installer goes straight to
// the browser; it is there, with the account in view, that the person decides what a new connection may do.
func TestInstallerLocalDefaultsNeedNoConfigurationAnswers(t *testing.T) {
	fns := installerFunc(t, "choose_origin", "choose_changes")
	for _, noPrompts := range []string{"0", "1"} {
		t.Run(noPrompts, func(t *testing.T) {
			script := fns + `
installed_origin() { :; }
at_terminal() { return 0; }
ask_origin() { printf 'unexpected address question\n'; exit 92; }
ask() { printf 'unexpected changes question\n'; exit 93; }
say() { :; }
section() { :; }
note() { :; }
ORIGIN= DEFAULT_ORIGIN=https://localhost:8443 VERIFY_ONLY=0
HOST=localhost INTERACTIVE=0 NO_PROMPTS=$1
choose_origin
choose_changes
printf '%s\n%s\n' "$ORIGIN" "$ALLOW_CHANGES"
`
			cmd := exec.Command("sh", "-c", script, "sh", noPrompts) //nolint:gosec // G204: this repository's installer functions
			out, err := cmd.CombinedOutput()
			if err != nil || string(out) != "https://localhost:8443\n--allow-changes\n" {
				t.Fatalf("local configuration needs no answers: %v\n%s", err, out)
			}
		})
	}
}

// TestInstallerInteractiveChangesRemainAHostChoice: asking for interactive setup preserves the host's read-only
// default, and an existing installation keeps its address without asking another question.
func TestInstallerInteractiveChangesRemainAHostChoice(t *testing.T) {
	fns := installerFunc(t, "choose_origin", "choose_changes")
	for _, tc := range []struct{ answer, want string }{{"yes", "--allow-changes"}, {"no", ""}, {"", ""}} {
		t.Run(tc.answer, func(t *testing.T) {
			script := fns + `
installed_origin() { printf '%s' https://kept.example.org; }
at_terminal() { return 0; }
ask_origin() { exit 92; }
ask() { [ "$1" = _c ] || exit 93; _c=$ANSWER; }
say() { :; }
section() { :; }
note() { :; }
ORIGIN= DEFAULT_ORIGIN=https://localhost:8443 VERIFY_ONLY=0
HOST=localhost INTERACTIVE=1 NO_PROMPTS=0 ANSWER=$1
choose_origin
choose_changes
printf '%s\n%s\n' "$ORIGIN" "$ALLOW_CHANGES"
`
			cmd := exec.Command("sh", "-c", script, "sh", tc.answer) //nolint:gosec // G204: this repository's installer functions
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.HasPrefix(string(out), "https://kept.example.org\n") || strings.TrimPrefix(string(out), "https://kept.example.org\n") != tc.want+"\n" {
				t.Fatalf("interactive host choice: %v\n%s", err, out)
			}
		})
	}
}

// TestInstallerCompletesPendingLocalConfirmation: an interruption after join cannot start a broker with the wider
// local creation cap until the broker itself requires the owner's exact connection confirmation.
func TestInstallerCompletesPendingLocalConfirmation(t *testing.T) {
	fns := installerFunc(t, "complete_local_defaults")
	for _, tc := range []struct{ state, fail string }{{"pending", "0"}, {"pending", "1"}, {"confirmed", "0"}, {"", "0"}} {
		t.Run(tc.state+tc.fail, func(t *testing.T) {
			dir := t.TempDir()
			script := fns + `
state_get() { cat "$DIR/state"; }
state_set() { printf '%s' "$2" > "$DIR/state"; }
broker_host() { printf '%s\n' "$*" >> "$DIR/calls"; [ "$FAIL" = 0 ]; }
die() { printf '%s\n' "$*"; exit 1; }
note() { :; }
DIR=$1 FAIL=$2
printf '%s' "$3" > "$DIR/state"
complete_local_defaults
complete_local_defaults
`
			cmd := exec.Command("sh", "-c", script, "sh", dir, tc.fail, tc.state) //nolint:gosec // G204: this repository's installer function
			out, err := cmd.CombinedOutput()
			if tc.fail == "1" {
				if err == nil {
					t.Fatalf("failed broker configuration was accepted: %s", out)
				}
			} else if err != nil {
				t.Fatalf("complete local defaults: %v\n%s", err, out)
			}
			state, _ := os.ReadFile(filepath.Join(dir, "state"))
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			wantState, wantCalls := tc.state, ""
			if tc.state == "pending" {
				wantCalls = "manage set confirmed\n"
				if tc.fail == "0" {
					wantState = "confirmed"
				}
			}
			if string(state) != wantState || string(calls) != wantCalls {
				t.Fatalf("state %q calls %q; want %q and %q", state, calls, wantState, wantCalls)
			}
		})
	}
}

// TestInstallerLocalConfirmationRequiresPasskeys: upstream-only confirmations cannot authorize the broker's
// exact record, so this installer mode keeps the host's read-only creation limit.
func TestInstallerLocalConfirmationRequiresPasskeys(t *testing.T) {
	fns := installerFunc(t, "choose_changes")
	script := fns + `
at_terminal() { return 1; }; section() { :; }; note() { :; }
HOST=localhost INTERACTIVE=0 CONFIRM=upstream
choose_changes
[ -z "$ALLOW_CHANGES" ] && [ "$CONFIRM_NEW_CONNECTIONS" = 0 ]
`
	cmd := exec.Command("sh", "-c", script) //nolint:gosec // G204: this repository's installer function
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("upstream-only mode widened connection creation: %v\n%s", err, out)
	}
}

// TestInstallerDefaultFlow: no configuration answers are needed, CA commands are previewed without executing,
// and an interrupted setup cannot start its new broker before requiring confirmed connection records.
func TestInstallerDefaultFlow(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	home := t.TempDir()
	dir, log := filepath.Join(home, "kelso"), filepath.Join(home, "docker.log")
	env := append(installEnv(t, home, r, map[string]string{"docker": fakeDocker, "curl": "#!/bin/sh\n[ ! -e \"$FAKE_DOCKER_LOG.stopped\" ]\n"}),
		"FAKE_DOCKER_LOG="+log, "FAKE_GID="+fakeGID, "FAKE_ORIGIN=https://localhost:8443", "FAKE_JOINCMD=admin")
	args := []string{"--mode", "compose", "--dir", dir, "--answers-from-stdin"}
	out, err := runInstaller(t, append(append([]string{}, env...), "FAKE_MANAGE_FAILS=1"), "", args...)
	if err == nil || !strings.Contains(out, "broker confirmation setup did not finish") || !strings.Contains(out, "certutil") {
		t.Fatalf("failed broker configuration accepted: %v\n%s", err, out)
	}
	calls, _ := os.ReadFile(log)
	if strings.Contains(string(calls), " up -d broker") {
		t.Fatal("broker started before its confirmation requirement was stored")
	}
	out, err = runInstaller(t, env, "", args...)
	if err != nil || !strings.Contains(out, "Choose each connection's access on its first page") || !strings.Contains(out, "Done") {
		t.Fatalf("default install did not resume: %v\n%s", err, out)
	}
	calls, _ = os.ReadFile(log)
	manage, start := strings.LastIndex(string(calls), " broker manage set confirmed"), strings.Index(string(calls), " up -d broker")
	if manage < 0 || start <= manage || strings.Count(string(calls), " --allow-changes") != 2 {
		t.Fatalf("join/configure/start order or creation cap: %s", calls)
	}
	if strings.Contains(out, "Who will open kelso") || strings.Contains(out, "May connections you add") {
		t.Fatalf("unexpected configuration questions:\n%s", out)
	}
}
