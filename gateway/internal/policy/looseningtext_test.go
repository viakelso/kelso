package policy

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

// Every loosening reason the permission settings and the rules produce is translated in every locale kelso ships
// besides English: none is left in English. The reasons come from the functions themselves, so a new or changed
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
		if loc == manifest.DefaultLocale {
			continue
		}
		got := LocaliseLoosening(loc, lines)
		for i, l := range got {
			if l == lines[i] {
				t.Errorf("%s: not translated: %q", loc, lines[i])
			}
			if strings.HasPrefix(lines[i], "- ") != strings.HasPrefix(l, "- ") {
				t.Errorf("%s: bullet lost: %q -> %q", loc, lines[i], l)
			}
		}
	}
	for _, loc := range []string{"en", "en-GB", "de", ""} {
		if !slices.Equal(LocaliseLoosening(loc, lines), lines) {
			t.Fatalf("%q: English and a locale kelso doesn't ship keep the English lines", loc)
		}
	}
}
