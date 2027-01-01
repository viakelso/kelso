package policy

import (
	"fmt"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// ofWorkspace makes the caller an agent of the workspace: the root of its own chain.
func ofWorkspace(d *core.Descriptor) {
	d.Principal.Chain = core.Chain{IDs: []core.PrincipalID{d.Principal.ID}}
}

// An agent of the workspace has no role. A rule about roles that refuses or asks holds for it, since the rule's author can't have
// meant to let it past, and one that allows doesn't. Both ways to write such a rule, the matcher and the condition, agree.
func TestRulesAboutRolesForAnAgentOfTheWorkspace(t *testing.T) {
	const allowed = "  - { id: base, match: { connection: github-org }, outcome: allow }\n"
	const doc = "version: 1\ndefaults: { unmatched: deny }\nrules:\n%s  - { id: r, match: { connection: github-org%s }, outcome: %s%s }\n"
	for _, c := range []struct {
		name, match, when   string
		restricts, mayAllow bool
	}{
		{"role matcher", ", principal: { roles: [member] }", "", true, false},
		{"role listed", "", `"member" in principal.roles`, true, false},
		{"role not listed", "", `!("admin" in principal.roles)`, true, false},
		{"no roles at all", "", `principal.roles.size() == 0`, true, false},
		{"any role", "", `principal.roles.exists(r, r == "member")`, true, false},
		{"decided without the roles", "", `principal.kind == "agent" || "member" in principal.roles`, true, true},
		{"ruled out without the roles", "", `principal.kind == "user" && "member" in principal.roles`, false, false},
		{"the caller as a whole counts as its roles", "", `[principal].exists(p, p.kind == "agent")`, true, false},
		{"of workspace", ", principal: { of: workspace }", "", true, true},
		{"of person", ", principal: { of: person }", "", false, false},
		{"of in a condition", "", `principal.of == "workspace"`, true, true},
		{"of workspace and a role", ", principal: { of: [workspace, person], roles: [member] }", "", true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			when := ""
			if c.when != "" {
				when = fmt.Sprintf(", when: '%s'", c.when)
			}
			for _, o := range []struct {
				base, without, outcome string
				holds                  bool
			}{{allowed, "allow", "deny", c.restricts}, {allowed, "allow", "ask", c.restricts}, {"", "deny", "allow", c.mayAllow}} {
				p := mustPolicy(t, fmt.Sprintf(doc, o.base, c.match, o.outcome, when))
				want := o.without
				if o.holds {
					want = o.outcome
				}
				if got := decide(p, desc(ofWorkspace)); string(got.Outcome) != want {
					t.Errorf("rule %s: outcome %s, want %s (%v)", o.outcome, got.Outcome, want, got.Reasons)
				}
			}
		})
	}
}

// The roles of a person are still compared as they are: the unknown value is for an agent of the workspace only.
func TestRulesAboutRolesForAPerson(t *testing.T) {
	p := mustPolicy(t, `version: 1
defaults: { unmatched: deny }
rules:
  - { id: r, match: { connection: github-org, principal: { of: person } }, outcome: allow, when: '!("admin" in principal.roles)' }
`)
	if got := decide(p, desc()); got.Outcome != core.OutcomeAllow {
		t.Errorf("a person without roles: %s", got.Outcome)
	}
	if got := decide(p, desc(func(d *core.Descriptor) { d.Principal.Roles = []string{"admin"} })); got.Outcome != core.OutcomeDeny {
		t.Errorf("an admin: %s", got.Outcome)
	}
}

func TestPrincipalOfTakesTwoValues(t *testing.T) {
	for _, src := range []string{
		"version: 1\nrules:\n  - { id: r, match: { connection: c, principal: { of: team } }, outcome: deny }\n",
		"version: 1\nmasking:\n  rules:\n    - { name: r, match: { principal: { of: team }, detector: email }, action: mask }\n",
	} {
		if _, _, err := parseNamed([]byte(src)); err == nil {
			t.Errorf("accepted:\n%s", src)
		}
	}
}

// A fixture that doesn't say whose the caller is means a person's, as the callers were before there were others: otherwise a rule
// that was limited to people looks as if it did nothing.
func TestFixtureCallerIsAPersonsUnlessItSaysOtherwise(t *testing.T) {
	p := mustPolicy(t, `version: 1
defaults: { unmatched: ask }
rules:
  - { id: r, match: { connection: github-org, principal: { of: person } }, outcome: deny }
masking:
  rules:
    - { name: people, match: { principal: { of: person }, detector: email }, action: mask }
`)
	const call = `- name: call
  expect: %s
  rules: [%s]
  descriptor:
    workspace: wsp_1
    connection: { label: github-org, connector: github, scope: shared, access: read_write }
    tier: op
    op: { id: github.issue.get, kind: read, risk: 1 }
    principal: { id: agt_1, kind: agent, level: standard%s }
`
	const content = `- name: content
  content:
    connection: { label: github-org, connector: github }
    op: github.issue.get
%s    output: { body: "please write to ann@example.com about the invoice of last month and the one before" }
    %s
`
	const masked, kept = `absent: [ "ann@example.com" ]`, `expect_output: { body: "please write to ann@example.com about the invoice of last month and the one before" }`
	cons := []ConnectionName{{ID: conID("github-org"), Label: "github-org"}}
	for name, src := range map[string]string{
		"call, no chain":              fmt.Sprintf(call, "deny", "r", ""),
		"call, a person's chain":      fmt.Sprintf(call, "deny", "r", ", chain: { ids: [usr_1, agt_1] }"),
		"call, the workspace's chain": fmt.Sprintf(call, "ask", "defaults.unmatched", ", chain: { ids: [agt_1] }"),
		"content, no principal":       fmt.Sprintf(content, "", masked),
		"content, of left out":        fmt.Sprintf(content, "    principal: { kind: agent }\n", masked),
		"content, of workspace":       fmt.Sprintf(content, "    principal: { of: workspace }\n", kept),
	} {
		res, err := RunFixtures(p, []byte(src), cons)
		if err != nil || len(res) != 1 || !res[0].Passed {
			t.Errorf("%s: %+v %v", name, res, err)
		}
	}
	if _, err := RunFixtures(p, []byte(fmt.Sprintf(content, "    principal: { of: workspce }\n", masked)), cons); err == nil {
		t.Error("a fixture with another value of principal.of is accepted")
	}
}
