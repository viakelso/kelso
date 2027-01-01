package policy

import (
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// Only restrictive rules that can lose this person's identity belong in a handover confirmation.
func TestHandoverPolicyWarnings(t *testing.T) {
	d := desc()
	for _, c := range []struct{ name, match, when, outcome, word string }{
		{"person deny", ", principal: { of: person }", "", "deny", "will"},
		{"person ask", ", principal: { of: person }", "", "ask", "will"},
		{"former person", "", fmt.Sprintf("principal.root == %q", d.Principal.Root()), "deny", "will"},
		{"chain", "", fmt.Sprintf("%q in principal.chain", d.Principal.Root()), "ask", "will"},
		{"unknown call", "", `principal.of == "person" || op.kind == "read"`, "deny", "may"},
		{"independent branch", "", `principal.of == "person" || principal.kind == "agent"`, "deny", ""},
		{"agent id", "", fmt.Sprintf("principal.id == %q", d.Principal.ID), "deny", ""},
		{"other person", "", `principal.root == "usr_elsewhere"`, "deny", ""},
		{"roles stay conservative", "", `!("admin" in principal.roles)`, "deny", ""},
		{"allow", ", principal: { of: person }", "", "allow", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			when := ""
			if c.when != "" {
				when = fmt.Sprintf(", when: '%s'", c.when)
			}
			p := mustPolicy(t, fmt.Sprintf("version: 1\nrules:\n  - { id: r, match: { connection: github-org%s }, outcome: %s%s }\n  - { id: elsewhere, match: { connection: slack, principal: { of: person } }, outcome: deny }\n", c.match, c.outcome, when))
			got := p.HandoverWarnings(d.Principal, []core.ConnectionRef{d.Connection}, 7)
			if c.word == "" {
				if len(got) != 0 {
					t.Fatalf("unaffected rule warned: %v", got)
				}
			} else if len(got) != 1 || !strings.Contains(got[0], "rule r (") || !strings.Contains(got[0], c.word+" no longer hold") ||
				!strings.Contains(got[0], "of: workspace") || !strings.Contains(got[0], string(d.Principal.ID)) || strings.Contains(got[0], "elsewhere") {
				t.Fatalf("warning: %v", got)
			}
		})
	}
}
