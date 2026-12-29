package app

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/pkg/oauthscope"
)

// Every operation one of the CLI's commands calls with the top-level sign-in (it takes no scope a device holds) takes
// a scope `kelso login --admin` asks for, or admin:audit, which --audit adds.
func TestTopScopeCoversEveryAdminCommand(t *testing.T) {
	top, err := topScope()
	if err != nil {
		t.Fatal(err)
	}
	asked := strings.Fields(top)
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, o := range ops {
		names := slices.DeleteFunc(cliCommands(o.CLI), func(n string) bool { return !isCommand(n) })
		if len(names) == 0 || len(o.Scopes) == 0 || !slices.ContainsFunc(o.Scopes, oauthscope.SessionOnly) ||
			slices.ContainsFunc(o.Scopes, func(s string) bool { return slices.Contains(strings.Fields(defaultScope), s) }) {
			continue
		}
		checked++
		if !slices.ContainsFunc(o.Scopes, func(s string) bool { return slices.Contains(asked, s) || s == auditScope }) {
			t.Errorf("kelso %s (%s) takes one of %v; kelso login --admin asks for %v", names[0], o.ID, o.Scopes, asked)
		}
	}
	if checked < 20 {
		t.Fatalf("checked only %d admin operations; are x-kelso-cli and x-kelso-scopes still read?", checked)
	}
	// The team, its settings and the identity providers (admin:users) and the apps (admin:apps) are among them; the
	// device's scopes stay, and admin:audit waits for --audit.
	for _, s := range []string{"admin:users", "admin:apps", "admin:policy", "admin:connections", "admin:personal_connections",
		"admin:brokers", "approvals:decide", "ops:read", "admin:propose"} {
		if !slices.Contains(asked, s) {
			t.Errorf("kelso login --admin doesn't ask for %s: %v", s, asked)
		}
	}
	if slices.Contains(asked, auditScope) {
		t.Errorf("kelso login --admin asks for %s without --audit", auditScope)
	}
	for _, s := range asked {
		if strings.HasPrefix(s, "events:") {
			t.Errorf("kelso login --admin asks for %s, which a device holds", s)
		}
	}
}

func TestCLICommands(t *testing.T) {
	for in, want := range map[string][]string{
		"kelso team list":                                      {"team list"},
		"kelso team disable|enable":                            {"team disable", "team enable"},
		"kelso connections refresh (with --dry-run)":           {"connections refresh"},
		"kelso connections policy get":                         {"connections policy get"},
		"kelso <connection> <op>":                              nil,
		"none (browser page)":                                  nil,
		"used by every step-up command (browser hand-off)":     nil,
		"kelso approvals approve|deny --all":                   {"approvals approve", "approvals deny"},
		"none (host prints the code with kelso-gateway admin)": nil,
	} {
		if got := cliCommands(in); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
