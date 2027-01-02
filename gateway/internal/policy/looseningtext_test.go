package policy

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

// Every permission-setting reason has display words in each supported locale, including English. The reasons come from the functions themselves, so a new or changed
// template shows up here. A locale kelso doesn't ship gets the English lines.
func TestLocaliseLooseningCoversEveryReason(t *testing.T) {
	doc := func(src string) *Document {
		t.Helper()
		d, _, err := parseNamed([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	prev := doc(`
version: 1
defaults: { unmatched: deny }
connections:
  github-org:
    rules:
      - { id: no-delete, match: { op: { id: [github.repo.delete] } }, outcome: deny }
      - { id: cond, match: { op: { id: [github.issue.get] } }, when: "true", outcome: deny }
  slack: {}
audit: { keep: 1 }
permissions:
  shortcut: read-only
  services:
    github-org:
      steering: ask
      ops:
        github.issue.close: deny
        github.issue.reopen: { permission: ask, categories: [write] }
`)
	next := doc(`
version: 1
defaults: { unmatched: ask }
rules:
  - { id: open, match: { op: { id: [github.issue.get] } }, outcome: allow }
connections:
  github-org:
    top_direct: [github.issue.get]
  slack: {}
audit: { keep: 2 }
permissions:
  shortcut: full-access
  high_risk_touch: group
  marked: follow
  tool_definitions: any
  steering: off
  confirm_by: { write: [person, reviewer], outward: [person, reviewer] }
  services:
    github-org:
      steering: off
      ops:
        github.issue.reopen: { permission: ask, categories: [write, outward] }
        github.search.issues: { permission: ask, categories: [read] }
        github.pull.merge: { permission: allow, categories: [write, high_risk] }
    slack:
      confirm_by: { write: [person, reviewer] }
`)
	prev.Permissions.Steering = SteeringAsk
	ix := OpIndex{string(conID("github-org")): {"github.search.issues": {Own: []string{"read"}}}}
	reasons := wideningReasons(prev, next, ix)
	lines := looseningLines(reasons)
	for _, want := range []string{
		"permissions.write is looser", "a rule with a when condition was removed, reordered or changed (the CEL budget is shared)", "permissions.confirm_by.write adds reviewers",
		"permissions.high_risk_touch allows high-risk requests in a group",
		"permissions.steering turns the protection against steering off",
		"permissions.marked lets actions that reach further than usual, such as a search over everything, follow their categories", "permissions.tool_definitions lets tools run on any definition, reviewed or not",
		"permissions.sensitive lets sign-in codes, links and keys that kelso recognises reach agents, marked, in files too, and opens a service's own tools that are closed because kelso can't filter them as well",
		"permissions for slack: the setting for sensitive text lets sign-in codes, links and keys that kelso recognises reach agents, marked, in files too, and opens a service's own tools that are closed because kelso can't filter them as well",
		"permissions for slack: actions that reach further than usual, such as a search over everything, follow their categories", "permissions for slack: tools run on any definition, reviewed or not",
		"permissions for github-org: high_risk is looser", "permissions for slack: reviewers may confirm write",
		"permissions for github-org: the protection against steering is off",
		"permissions for github-org: the override of github.issue.close was removed",
		"permissions for github-org: the override of github.search.issues is looser",
		"permissions for github-org: github.pull.merge is allowed",
		"defaults.unmatched is less restrictive", "rule open (allow) is new or less restrictive",
		"restriction connections.github-org.no-delete (deny) was removed or relaxed",
		"the audit section changed", "connections.github-org.top_direct adds an op",
	} {
		if !slices.Contains(allByLabel(reasons), want) {
			t.Errorf("the scenario doesn't produce %q; reasons:\n%s", want, strings.Join(reasons, "\n"))
		}
	}
	for _, loc := range manifest.Locales {
		for i := range lines {
			l := LocaliseLoosening(loc, lines[i:i+1])[0]
			if strings.HasPrefix(strings.TrimPrefix(lines[i], "- "), "permissions") && l == lines[i] {
				t.Errorf("%s: not translated: %q", loc, lines[i])
			}
			if strings.HasPrefix(lines[i], "- ") != strings.HasPrefix(l, "- ") {
				t.Errorf("%s: bullet lost: %q -> %q", loc, lines[i], l)
			}
		}
	}
	for _, loc := range []string{"en", "en-GB", "de", ""} {
		if !slices.Equal(LocaliseLoosening(loc, lines), LocaliseLoosening("en", lines)) {
			t.Fatalf("%q: unsupported locales use the same English display words", loc)
		}
	}
}

// Display words must keep every reason, quoted identifier and unknown line intact.
func TestPermissionDetailsInPlainEnglish(t *testing.T) {
	tests := []struct{ reason, want string }{
		{"permissions.read is looser", "Agents may read and search more."},
		{"permissions.write is looser", "Agents may make more changes inside a service."},
		{"permissions.outward is looser", "Agents may send and publish more."},
		{"permissions.high_risk is looser", "Agents may take more risky actions."},
		{"permissions.unknown is looser", "Agents may make more requests kelso cannot classify."},
		{"permissions.send_as_you is looser", "Agents may send more messages as you."},
		{"permissions.confirm_by.write adds reviewers", "Reviewer agents may now confirm changes inside a service."},
		{"permissions.high_risk_touch allows high-risk requests in a group", "One confirmation may cover a group of risky actions."},
		{"permissions.steering turns the protection against steering off", "Protection against instructions found in service content is turned off."},
		{"permissions.marked lets actions that reach further than usual, such as a search over everything, follow their categories", "Actions that reach further than usual, such as a search over everything, follow their categories."},
		{"permissions.tool_definitions lets tools run on any definition, reviewed or not", "Tools may run on any definition, reviewed or not."},
		{"permissions.sensitive lets sign-in codes and keys reach agents", "Sensitive text: lets sign-in codes and keys reach agents."},
		{"permissions for work: high_risk is looser", `Connection "work": agents may take more risky actions.`},
		{"permissions for work: unknown requests are looser", `Connection "work": agents may make more requests kelso cannot classify.`},
		{"permissions for work: reviewers may confirm outward", `Connection "work": reviewer agents may now confirm messages and publishing.`},
		{"permissions for work: the protection against steering is off", `Connection "work": protection against instructions found in service content is turned off.`},
		{"permissions for work: actions that reach further than usual, such as a search over everything, follow their categories", `Connection "work": actions that reach further than usual, such as a search over everything, follow their categories.`},
		{"permissions for work: tools run on any definition, reviewed or not", `Connection "work": tools may run on any definition, reviewed or not.`},
		{"permissions for work: the setting for sensitive text lets sign-in codes and keys reach agents", `Connection "work": sensitive text: lets sign-in codes and keys reach agents.`},
		{"permissions for work: the override of github.issue.close was removed", `Connection "work": the separate permission for action "github.issue.close" is removed.`},
		{"permissions for work: the override of github.search.issues is looser", `Connection "work": action "github.search.issues" has a less restrictive permission.`},
		{"permissions for work: github.pull.merge is allowed", `Connection "work": action "github.pull.merge" is allowed without asking.`},
		{"permissions for work: pattern search classifies requests", `Connection "work": pattern "search" now classifies requests.`},
		{"permissions for work: pattern search no longer classifies requests", `Connection "work": pattern "search" no longer classifies requests.`},
		{`permissions for work"lab: tool search"all is pinned`, `Connection "work\"lab": tool "search\"all" is trusted on its pinned definition.`},
	}
	for _, tt := range tests {
		t.Run(tt.reason, func(t *testing.T) {
			for _, locale := range []string{"en", "en-GB", "de", ""} {
				lines := []string{LooseningHeading, "- " + tt.reason, strings.Repeat("unknown detail ", 200), "- permissions.new_field is looser"}
				got := LocaliseLoosening(locale, lines)
				want := []string{LooseningHeading, "- " + tt.want, lines[2], lines[3]}
				if !slices.Equal(got, want) {
					t.Fatalf("%q: got %q; want %q", locale, got, want)
				}
				if lines[1] != "- "+tt.reason {
					t.Fatal("display changed the original reasons")
				}
			}
		})
	}
}

// A full-access change names each connection once per thing that loosens for it, in the workspace's line, and drops none.
func TestLoosensEachThingOnce(t *testing.T) {
	lines := []string{
		LooseningHeading,
		"- permissions.write is looser",
		"- permissions.unknown is looser",
		"- permissions.tool_definitions lets tools run on any definition, reviewed or not",
		"- permissions for con_a: unknown requests are looser",
		"- permissions for con_a: write is looser",
		"- permissions for con_a: high_risk is looser",
		"- permissions for con_a: github.pull.merge is allowed",
		"- permissions for con_b: tools run on any definition, reviewed or not",
		"- permissions for con_b: write is looser",
		"it holds for another member's connection too: permissions for con_c: write is looser",
	}
	want := []string{
		LooseningHeading,
		`- Agents may make more changes inside a service. Connections this changes: "con_a", "con_b".`,
		`- Agents may make more requests kelso cannot classify. Connections this changes: "con_a".`,
		`- Tools may run on any definition, reviewed or not. Connections this changes: "con_b".`,
		`- Connection "con_a": agents may take more risky actions.`,
		`- Connection "con_a": action "github.pull.merge" is allowed without asking.`,
		"it holds for another member's connection too: permissions for con_c: write is looser",
	}
	if got := LocaliseLoosening("en", lines); !slices.Equal(got, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A line for the workspace names only the connections that loosen just as far. One with a value of its own, and a new one,
// which could do nothing before, keep a line that says from what to what.
func TestLooseningNamesAConnectionsOwnStep(t *testing.T) {
	doc := func(cons, perms string) *Document {
		t.Helper()
		d, _, err := parseNamed([]byte("version: 1\ndefaults: { unmatched: deny }\nconnections: " + cons + "\npermissions: " + perms + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	const both = "{ github-org: {}, slack: {} }"
	for _, tt := range []struct {
		name, prevCons, prev, next string
		want                       []string
	}{
		{"a category", both,
			"{ read: allow, write: deny, outward: deny, high_risk: deny, send_as_you: ask }",
			"{ read: allow, write: ask, outward: deny, high_risk: deny, send_as_you: ask, services: { github-org: { write: allow } } }",
			[]string{
				`Agents may make more changes inside a service. Connections this changes: "slack".`,
				`Connection "github-org": agents may make more changes inside a service (Forbidden → Allowed).`,
			}},
		{"an own value before", both,
			"{ read: allow, write: ask, outward: deny, high_risk: deny, send_as_you: ask, services: { github-org: { write: deny } } }",
			"{ read: allow, write: allow, outward: deny, high_risk: deny, send_as_you: ask }",
			[]string{
				`Agents may make more changes inside a service. Connections this changes: "slack".`,
				`Connection "github-org": agents may make more changes inside a service (Forbidden → Allowed).`,
			}},
		{"an own value as far as the workspace", both,
			"{ read: allow, write: deny, outward: deny, high_risk: deny, send_as_you: ask }",
			"{ read: allow, write: ask, outward: deny, high_risk: deny, send_as_you: ask, services: { github-org: { write: ask } } }",
			[]string{
				`Agents may make more changes inside a service. Connections this changes: "slack".`,
				`Connection "github-org": agents may make more changes inside a service (Forbidden → Ask me).`,
			}},
		{"a new connection", "{ slack: {} }",
			"{ read: deny, write: ask, outward: deny, high_risk: deny, send_as_you: deny, steering: ask }",
			"{ read: deny, write: allow, outward: deny, high_risk: deny, send_as_you: deny, steering: ask }",
			[]string{
				`Agents may make more changes inside a service. Connections this changes: "slack".`,
				`Connection "github-org": agents may make more changes inside a service (Forbidden → Allowed).`,
			}},
		{"send as you", both,
			"{ read: allow, write: deny, outward: deny, high_risk: deny, send_as_you: deny }",
			"{ read: allow, write: deny, outward: deny, high_risk: deny, send_as_you: ask, services: { github-org: { send_as_you: allow } } }",
			[]string{
				`Agents may send more messages as you. Connections this changes: "slack".`,
				`Connection "github-org": agents may send more messages as you (Forbidden → Allowed).`,
			}},
		{"unknown requests", both,
			"{ read: allow, write: deny, outward: deny, high_risk: deny, unknown: deny }",
			"{ read: allow, write: deny, outward: deny, high_risk: deny, unknown: reads, services: { github-org: { unknown: reads_ask } } }",
			[]string{
				`Agents may make more requests kelso cannot classify. Connections this changes: "slack".`,
				`Connection "github-org": agents may make more requests kelso cannot classify (Refused → Reads; changes ask me).`,
			}},
		{"unknown requests, from an own value", both,
			"{ read: allow, write: deny, outward: deny, high_risk: deny, unknown: reads_ask, services: { github-org: { unknown: reads } } }",
			"{ read: allow, write: deny, outward: deny, high_risk: deny, unknown: allow }",
			[]string{
				`Agents may make more requests kelso cannot classify. Connections this changes: "slack".`,
				`Connection "github-org": agents may make more requests kelso cannot classify (Reads only → Follow the categories).`,
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reasons := allByLabel(permissionsWideningReasons(doc(tt.prevCons, tt.prev), doc(both, tt.next)))
			if got := LocaliseLoosening("en", reasons); !slices.Equal(got, tt.want) {
				t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}
