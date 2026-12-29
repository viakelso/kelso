package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
)

func TestAdminApps(t *testing.T) {
	ctx := context.Background()
	p := core.Principal{Workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", ID: "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
	reg := &fakes.Apps{}
	run := func(stdin string, interactive bool, args ...string) (string, error) {
		var out, errb bytes.Buffer
		err := runApps(ctx, reg, p, args, strings.NewReader(stdin), interactive, os.ReadFile, &out, &errb)
		return out.String() + errb.String(), err
	}
	base := []string{"add", "--name", "Board", "--redirect-uri", "https://board.test/cb", "--jwks-url", "https://board.test/jwks",
		"--scope", "ops:read"}

	// automation is required, and the error says what it means.
	if out, err := run("", false, base...); err == nil || !strings.Contains(err.Error(), "interactive or automated") ||
		!strings.Contains(out, "never meet the taint") {
		t.Fatalf("without --automation: %v %s", err, out)
	}
	out, err := run("", false, append(base, "--automation", "interactive")...)
	if err != nil || !strings.Contains(out, "never meet the taint") || !strings.Contains(out, "automation                 interactive") {
		t.Fatalf("add: %v\n%s", err, out)
	}

	// agents:mint shows the floor and asks for it: refused without a terminal, prompted with one.
	mint := append(append([]string{}, base...), "--scope", "agents:mint", "--automation", "automated")
	if out, err := run("", false, mint...); err == nil || !strings.Contains(err.Error(), "--mint-taint-floor") {
		t.Fatalf("agents:mint without a floor: %v %s", err, out)
	}
	out, err = run("medium\nbase\n", true, mint...)
	if err != nil || !strings.Contains(out, "lowest taint an agent") || !strings.Contains(out, "mint_taint_floor           base") {
		t.Fatalf("prompted floor: %v\n%s", err, out)
	}
	if out, err := run("", true, mint...); err == nil {
		t.Fatalf("no answer at the prompt: %s", out)
	}
	out, err = run("", false, append(mint, "--mint-taint-floor", "high")...)
	if err != nil || !strings.Contains(out, "mint_taint_floor           high") {
		t.Fatalf("floor flag: %v\n%s", err, out)
	}

	// list, show and disable.
	out, err = run("", false, "list")
	if err != nil || strings.Count(out, "Board") != 3 {
		t.Fatalf("list: %v\n%s", err, out)
	}
	id := strings.Fields(strings.Split(out, "\n")[1])[0]
	if out, err := run("", false, "show", "--app", id); err != nil || !strings.Contains(out, id) {
		t.Fatalf("show: %v\n%s", err, out)
	}
	if out, err := run("", false, "disable", "--app", id); err != nil || !strings.Contains(out, "disabled") ||
		!strings.Contains(out, "subscriptions were deleted") {
		t.Fatalf("disable: %v\n%s", err, out)
	}
	// A registry without the event pipeline says what it did not clean up.
	var nb bytes.Buffer
	if err := runApps(ctx, noChains{reg}, p, []string{"disable", "--app", id}, strings.NewReader(""), false, os.ReadFile, &nb, &nb); err != nil ||
		!strings.Contains(nb.String(), "NOT cleaned up") || strings.Contains(nb.String(), "subscriptions were deleted") {
		t.Fatalf("disable without the pipeline: %v\n%s", err, nb.String())
	}
	if _, err := run("", false, "show", "--app", "x"); err == nil {
		t.Fatal("a malformed id")
	}
	if _, err := run("", false, "nope"); err == nil {
		t.Fatal("an unknown command")
	}
	// Client approvals (35): the setting and its freshness window at registration; approvals:decide needs it.
	signed := append(append([]string{}, base...), "--automation", "interactive", "--scope", "approvals:decide")
	if _, err := run("", false, signed...); err == nil {
		t.Fatal("approvals:decide without --signed-approval-decisions")
	}
	out, err = run("", false, append(signed, "--signed-approval-decisions", "--approval-max-age", "2m")...)
	if err != nil || !strings.Contains(out, "signed_approval_decisions  true") || !strings.Contains(out, "approval_max_age           2m0s") {
		t.Fatalf("signed approval decisions: %v\n%s", err, out)
	}
	if got := safeText("a\u202eb\x1b[31m"); got != `a\u{202E}b\u{001B}[31m` {
		t.Fatalf("safe text: %s", got)
	}
}

// noChains is a registry built without the watch and subscription ports.
type noChains struct{ *fakes.Apps }

func (noChains) CleansChains() bool { return false }
