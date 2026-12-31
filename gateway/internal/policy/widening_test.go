package policy

import (
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
)

func TestIsWidening(t *testing.T) {
	base := `
version: 1
connections: { github-org: { shortcut: approve-writes } }
rules:
  - { id: reads, match: { op: { kind: read } }, outcome: allow }
  - { id: no-deletes, match: { op: { id: ["*.delete"] } }, outcome: deny }
  - { id: writes, match: { op: { kind: write } }, outcome: ask, approvers: { roles: [admin, approver] }, expires: 2h }
`
	tests := []struct {
		name string
		edit func(string) string
		want bool
	}{
		{"identical", func(s string) string { return s }, false},
		{"only ids and reasons differ", func(s string) string {
			return strings.Replace(s, "id: reads,", "id: reads-renamed, reason: renamed,", 1)
		}, false},
		{"add a deny", func(s string) string {
			return s + "  - { id: no-merge, match: { op: { id: [github.pull.merge] } }, outcome: deny }\n"
		}, false},
		{"allow becomes ask", func(s string) string {
			return strings.Replace(s, "match: { op: { kind: read } }, outcome: allow", "match: { op: { kind: read } }, outcome: deny", 1)
		}, false},
		{"ask becomes deny", func(s string) string {
			return strings.Replace(s, "outcome: ask, approvers: { roles: [admin, approver] }, expires: 2h", "outcome: deny", 1)
		}, false},
		{"fewer approvers", func(s string) string { return strings.Replace(s, "roles: [admin, approver]", "roles: [admin]", 1) }, false},
		{"shorter expiry", func(s string) string { return strings.Replace(s, "expires: 2h", "expires: 1h", 1) }, false},
		{"narrower preset", func(s string) string { return strings.Replace(s, "shortcut: approve-writes", "shortcut: read-only", 1) }, false},
		{"remove an allow", func(s string) string {
			return strings.Replace(s, "  - { id: reads, match: { op: { kind: read } }, outcome: allow }\n", "", 1)
		}, false},

		{"remove a deny", func(s string) string {
			return strings.Replace(s, "  - { id: no-deletes, match: { op: { id: [\"*.delete\"] } }, outcome: deny }\n", "", 1)
		}, true},
		{"add an allow", func(s string) string {
			return s + "  - { id: merges, match: { op: { id: [github.pull.merge] } }, outcome: allow }\n"
		}, true},
		{"deny becomes ask", func(s string) string {
			return strings.Replace(s, `["*.delete"] } }, outcome: deny`, `["*.delete"] } }, outcome: ask`, 1)
		}, true},
		{"more approvers", func(s string) string {
			return strings.Replace(s, "roles: [admin, approver]", "roles: [admin, approver, dev]", 1)
		}, true},
		{"reviewers may decide", func(s string) string {
			return strings.Replace(s, "roles: [admin, approver] }", "roles: [admin, approver], reviewers: true }", 1)
		}, true},
		{"longer expiry", func(s string) string { return strings.Replace(s, "expires: 2h", "expires: 48h", 1) }, true},
		{"wider shortcut", func(s string) string {
			return strings.Replace(s, "shortcut: approve-writes", "shortcut: trusted-writes", 1)
		}, true},
		{"unmatched ask", func(s string) string {
			return strings.Replace(s, "version: 1\n", "version: 1\ndefaults: { unmatched: ask }\n", 1)
		}, true},
		{"top_direct", func(s string) string {
			return strings.Replace(s, "shortcut: approve-writes }", "shortcut: approve-writes, top_direct: [github.repo.delete] }", 1)
		}, true},
		{"allow narrowed by a when (conservative)", func(s string) string {
			return strings.Replace(s, "match: { op: { kind: read } }, outcome: allow", "match: { op: { kind: read } }, when: 'principal.dpop', outcome: allow", 1)
		}, true},
		{"add an allow limited by targets", func(s string) string {
			return s + "  - { id: t, match: { targets: { repo: [a] } }, outcome: allow }\n"
		}, true},
	}
	prev, err := documentNamed([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			next, err := documentNamed([]byte(tc.edit(base)))
			if err != nil {
				t.Fatal(err)
			}
			if got := IsWidening(prev, next); got != tc.want {
				t.Fatalf("IsWidening = %v, want %v: %v", got, tc.want, WideningReasons(prev, next))
			}
		})
	}
	if !IsWidening(nil, prev) {
		t.Fatal("a first policy is widening")
	}
}

func TestFixtures(t *testing.T) {
	p := mustPolicy(t, "version: 1\nconnections: { github-org: { shortcut: approve-writes } }\n")
	src := `
- name: reads are allowed
  descriptor:
    connection: { label: github-org, scope: shared }
    tier: op
    op: { id: github.issue.get, kind: read, risk: 1 }
  expect: allow
  rules: [permissions.services.github-org.read]
- name: writes ask
  descriptor:
    connection: { label: github-org, scope: shared }
    tier: op
    op: { id: github.issue.comment.create, kind: write, risk: 3, effects: [outward] }
  expect: ask
- name: approved write
  descriptor:
    connection: { label: github-org, scope: shared }
    tier: op
    op: { id: github.issue.comment.create, kind: write, risk: 3 }
  approved: true
  expect: allow
- name: wrong expectation
  descriptor:
    connection: { label: other, scope: shared }
    tier: op
    op: { id: x.y, kind: read, risk: 1 }
  expect: allow
  deny_code: policy_denied
`
	res, err := RunFixtures(p, []byte(src), testConnections)
	if err != nil {
		t.Fatal(err)
	}
	testkit.GoldenJSON(t, "fixtures", res)
	if len(res) != 4 || !res[0].Passed || !res[1].Passed || !res[2].Passed || res[3].Passed {
		t.Fatalf("%+v", res)
	}
	for _, bad := range []string{
		"- {name: a, expect: allow, descriptor: {nope: 1}}",
		"- {name: a, expect: maybe, descriptor: {}}",
		"- {expect: allow, descriptor: {}}",
		"- {name: a, expect: allow, descriptor: {}, extra: 1}",
		"name: not a list",
	} {
		if _, err := RunFixtures(p, []byte(bad), testConnections); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
