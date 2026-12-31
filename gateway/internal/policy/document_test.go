package policy

import (
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
)

// The design's example document (07 Rules) parses.
const designExample = `
version: 1
defaults:
  unmatched: deny
connections:
  github-org:
    shortcut: approve-writes
    rules:
      - { id: members-read, match: { op: { kind: read } }, outcome: allow }
rules:
  - id: reads
    match: { op: { kind: read } }
    outcome: allow

  - id: comments-in-own-repos
    match:
      connection: [github-org]
      op: { id: ["github.issue.comment.create", "github.pull.comment.create"] }
      targets: { repo: ["acme/api", "acme/web"] }
    outcome: allow

  - id: other-writes-ask
    match: { op: { kind: write } }
    outcome: ask
    approvers: { roles: [approver], reviewers: true }

  - id: small-refunds-ask-judge
    match: { connection: [billing-api], op: { id: [api.billing.refund.create] } }
    when: 'args.amount_micros <= 50000000 && now.getHours("Europe/Berlin") in [8, 9, 10, 11, 12, 13, 14, 15, 16, 17]'
    outcome: ask_judge

  - id: bots-never-write
    match: { principal: { kind: [app], app: [triage-bot] }, op: { kind: write } }
    outcome: deny

  - id: raw-reads-only
    match: { tier: [http], http: { methods: [GET, HEAD] } }
    outcome: allow

  - id: require-dpop-for-writes
    match: { op: { kind: write } }
    when: '!principal.dpop'
    outcome: deny
    reason: "writes need a sender-constrained token"

masking:
  profiles: { agents: [] }
  assign: [ { match: { principal: { kind: [agent] } }, profile: agents } ]
`

func TestParseDesignExample(t *testing.T) {
	doc, err := documentNamed([]byte(designExample))
	if err != nil {
		t.Fatal(err)
	}
	want, _, _ := shortcutPermissions(ShortcutApproveWrites)
	if len(doc.Rules) != 7 || doc.Permissions.Services[string(conID("github-org"))].CategoryPermissions != want ||
		doc.Connections[string(conID("github-org"))].Shortcut != "" {
		t.Fatalf("%+v", doc)
	}
}

func TestParseNormalisesAndHashes(t *testing.T) {
	a, err := documentNamed([]byte(`
version: 1
rules:
  - { id: r, match: { op: { kind: [write, read, write] }, http: { methods: [post, GET] } }, outcome: allow }
connections: { c1: {} }
`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := documentNamed([]byte(`{"version":1,"defaults":{"unmatched":"deny"},"connections":{"c1":{}},"rules":[{"id":"r","outcome":"allow","match":{"http":{"methods":["GET","POST"]},"op":{"kind":["read","write"]}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	ha, _ := a.Hash()
	hb, _ := b.Hash()
	if ha != hb {
		ca, _ := a.Canonical()
		cb, _ := b.Canonical()
		t.Fatalf("equal policies, different hashes:\n%s\n%s", ca, cb)
	}
	// The canonical JSON parses back to the same hash (stored documents are re-checked on load).
	c, _ := a.Canonical()
	back, err := documentNamed(c)
	if err != nil {
		t.Fatal(err)
	}
	if hc, _ := back.Hash(); hc != ha {
		t.Fatal("canonical JSON does not round-trip")
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name, src, path string
	}{
		{"empty", "", ""},
		{"version", "version: 2", "version"},
		{"unknown field", "version: 1\nfoo: 1", ""},
		{"unknown rule field", "version: 1\nrules: [{id: a, outcome: allow, match: {}, nope: 1}]", ""},
		{"approvers.batch is gone", "version: 1\nrules: [{id: a, outcome: ask, match: {}, approvers: {batch: true}}]", ""},
		{"unmatched allow", "version: 1\ndefaults: {unmatched: allow}", "defaults.unmatched"},
		{"rule id", "version: 1\nrules: [{id: '', outcome: allow, match: {}}]", "rules[0].id"},
		{"reserved id", "version: 1\nrules: [{id: floor.x, outcome: allow, match: {}}]", "rules[0].id"},
		{"duplicate id", "version: 1\nrules: [{id: a, outcome: allow, match: {}}, {id: a, outcome: deny, match: {}}]", "rules[1].id"},
		{"outcome", "version: 1\nrules: [{id: a, outcome: maybe, match: {}}]", "rules[0].outcome"},
		{"approvers on allow", "version: 1\nrules: [{id: a, outcome: allow, match: {}, approvers: {roles: [x]}}]", "rules[0].approvers"},
		{"approver user", "version: 1\nrules: [{id: a, outcome: ask, match: {}, approvers: {users: [bob]}}]", "rules[0].approvers.users[0]"},
		{"quorum", "version: 1\nrules: [{id: a, outcome: ask, match: {}, approvers: {min: 99}}]", "rules[0].approvers.min"},
		{"expires short", "version: 1\nrules: [{id: a, outcome: ask, match: {}, expires: 1m}]", "rules[0].expires"},
		{"expires on deny", "version: 1\nrules: [{id: a, outcome: deny, match: {}, expires: 1h}]", "rules[0].expires"},
		{"expires bad", "version: 1\nrules: [{id: a, outcome: ask, match: {}, expires: soon}]", ""},
		{"tier", "version: 1\nrules: [{id: a, outcome: allow, match: {tier: [ftp]}}]", "rules[0].match.tier[0]"},
		{"empty list", "version: 1\nrules: [{id: a, outcome: allow, match: {tier: []}}]", "rules[0].match.tier"},
		{"kind", "version: 1\nrules: [{id: a, outcome: allow, match: {op: {kind: delete}}}]", "rules[0].match.op.kind[0]"},
		{"risk", "version: 1\nrules: [{id: a, outcome: allow, match: {op: {risk: 5}}}]", "rules[0].match.op.risk[0]"},
		{"effect", "version: 1\nrules: [{id: a, outcome: allow, match: {op: {effects: [fun]}}}]", "rules[0].match.op.effects[0]"},
		{"bad glob", "version: 1\nrules: [{id: a, outcome: allow, match: {op: {id: ['a***']}}}]", "rules[0].match.op.id[0]"},
		{"path", "version: 1\nrules: [{id: a, outcome: allow, match: {http: {path: [repos]}}}]", "rules[0].match.http.path[0]"},
		{"method", "version: 1\nrules: [{id: a, outcome: allow, match: {http: {methods: [BREW]}}}]", "rules[0].match.http.methods[0]"},
		{"target field", "version: 1\nrules: [{id: a, outcome: allow, match: {targets: {'a b': [x]}}}]", "rules[0].match.targets.<invalid>"},
		{"target values", "version: 1\nrules: [{id: a, outcome: allow, match: {targets: {repo: []}}}]", "rules[0].match.targets.repo"},
		{"args op", "version: 1\nrules: [{id: a, outcome: allow, match: {args: {n: {}}}}]", "rules[0].match.args.n"},
		{"args lt string", "version: 1\nrules: [{id: a, outcome: allow, match: {args: {n: {lt: x}}}}]", "rules[0].match.args.n.lt"},
		{"args eq map", "version: 1\nrules: [{id: a, outcome: allow, match: {args: {n: {eq: {a: 1}}}}}]", "rules[0].match.args.n.eq"},
		{"cel syntax", "version: 1\nrules: [{id: a, outcome: allow, match: {}, when: 'principal.'}]", "rules[0].when"},
		{"cel field", "version: 1\nrules: [{id: a, outcome: allow, match: {}, when: 'principal.nope'}]", "rules[0].when"},
		{"cel type", "version: 1\nrules: [{id: a, outcome: allow, match: {}, when: '1 + 1'}]", "rules[0].when"},
		{"cel no network", "version: 1\nrules: [{id: a, outcome: allow, match: {}, when: 'http_get(\"x\") == \"\"'}]", "rules[0].when"},
		{"shortcut", "version: 1\nconnections: {c: {shortcut: yolo}}", "connections.c.shortcut"},
		{"preset is gone", "version: 1\nconnections: {c: {preset: read-only}}", ""},
		{"workspace shortcut", "version: 1\npermissions: {shortcut: yolo}", "permissions.shortcut"},
		{"workspace category missing", "version: 1\npermissions: {read: allow, write: allow, outward: ask}", "permissions.high_risk"},
		{"permission value", "version: 1\npermissions: {shortcut: read-only, write: maybe}", "permissions.write"},
		{"ask_judge is no permission", "version: 1\npermissions: {shortcut: read-only, write: ask_judge}", "permissions.write"},
		{"unknown category", "version: 1\npermissions: {shortcut: read-only, destructive: allow}", ""},
		{"high_risk_touch", "version: 1\npermissions: {shortcut: read-only, high_risk_touch: sometimes}", "permissions.high_risk_touch"},
		{"confirm_by value", "version: 1\npermissions: {shortcut: read-only, confirm_by: {write: [judge]}}", "permissions.confirm_by.write[0]"},
		{"confirm_by without person", "version: 1\npermissions: {shortcut: read-only, confirm_by: {write: [reviewer]}}", "permissions.confirm_by.write"},
		{"confirm_by high_risk", "version: 1\npermissions: {shortcut: read-only, confirm_by: {high_risk: [person, reviewer]}}", ""},
		{"service without connection", "version: 1\npermissions: {shortcut: read-only, services: {mail: {write: allow}}}", "permissions.services.mail"},
		{"service and connection shortcut", "version: 1\nconnections: {mail: {shortcut: read-only}}\npermissions: {shortcut: read-only, services: {mail: {write: allow}}}", "connections.mail.shortcut"},
		{"service value", "version: 1\nconnections: {mail: {}}\npermissions: {shortcut: read-only, services: {mail: {outward: sure}}}", "permissions.services.mail.outward"},
		{"override glob", "version: 1\nconnections: {gh: {}}\npermissions: {shortcut: read-only, services: {gh: {ops: {'github.*': deny}}}}", "permissions.services.gh.ops.<invalid>"},
		{"override without categories", "version: 1\nconnections: {gh: {}}\npermissions: {shortcut: read-only, services: {gh: {ops: {github.issue.delete: allow}}}}", "permissions.services.gh.ops.github.issue.delete.categories"},
		{"override bad category", "version: 1\nconnections: {gh: {}}\npermissions: {shortcut: read-only, services: {gh: {ops: {github.issue.delete: {permission: allow, categories: [scary]}}}}}", "permissions.services.gh.ops.github.issue.delete.categories[0]"},
		{"override value", "version: 1\nconnections: {gh: {}}\npermissions: {shortcut: read-only, services: {gh: {ops: {github.issue.delete: {permission: ask_judge, categories: [high_risk]}}}}}", "permissions.services.gh.ops.github.issue.delete.permission"},
		{"label", "version: 1\nconnections: {'bad label': {}}", "connections.<invalid>"},
		{"connection rule names connection", "version: 1\nconnections: {c: {rules: [{id: a, outcome: allow, match: {connection: [d]}}]}}", "connections.c.rules[0].match.connection"},
		{"top_direct glob", "version: 1\nconnections: {c: {top_direct: ['github.*']}}", "connections.c.top_direct[0]"},
		{"two documents", "version: 1\n---\nversion: 1\n", ""},
		{"not yaml", "version: [1", ""},
		{"audit not map", "version: 1\naudit: [1]", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := documentNamed([]byte(tc.src))
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("want ParseError, got %v", err)
			}
			if pe.Path != tc.path {
				t.Fatalf("path %q, want %q (%v)", pe.Path, tc.path, err)
			}
		})
	}
}

// Errors name paths, never values from the source: a canary placed in every value position is absent.
func TestParseErrorsDoNotEchoValues(t *testing.T) {
	c := canary.GitHubPAT("policy")
	srcs := []string{
		"version: 1\nrules: [{id: a, outcome: " + c + ", match: {}}]",
		"version: 1\nrules: [{id: " + c + strings.Repeat("x", 64) + ", outcome: allow, match: {}}]",
		"version: 1\nrules: [{id: a, outcome: allow, match: {tier: [" + c + "]}}]",
		"version: 1\nrules: [{id: a, outcome: allow, match: {args: {n: {lt: " + c + "}}}}]",
		"version: 1\nconnections: {'" + c + " x': {}}",
		"version: 1\nrules: [{id: a, outcome: allow, match: {targets: {'" + c + " x': [y]}}}]",
		"version: 1\n" + c + ": 1",
		"version: 1\nrules: [{id: a, outcome: allow, match: {}, expires: " + c + "}]",
		"version: [" + c,
		"version: 1\nrules: [{id: a, outcome: ask, match: {}, approvers: {users: [" + c + "]}}]",
		"version: 1\nrules: [{id: a, outcome: allow, match: {op: {risk: " + c + "}}}]",
	}
	for _, src := range srcs {
		_, err := documentNamed([]byte(src))
		if err == nil {
			t.Fatalf("no error for %q", src)
		}
		canary.AssertAbsent(t, "parse error", []byte(err.Error()))
	}
}

func TestParseLimits(t *testing.T) {
	if _, err := documentNamed([]byte("version: 1\n" + strings.Repeat("#", MaxSourceBytes))); err == nil {
		t.Fatal("oversized source accepted")
	}
	long := "version: 1\nrules: [{id: a, outcome: allow, match: {}, when: '" + strings.Repeat("true && ", MaxWhenBytes/8+1) + "true'}]"
	if _, err := documentNamed([]byte(long)); err == nil {
		t.Fatal("oversized when accepted")
	}
	// An alias bomb is refused by the YAML parser, not expanded.
	bomb := "a: &a [x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]\ng: [*f,*f,*f,*f,*f,*f,*f,*f,*f]\nversion: 1\n"
	if _, err := documentNamed([]byte("audit:\n  " + strings.ReplaceAll(bomb, "\n", "\n  "))); err == nil {
		t.Fatal("alias bomb accepted")
	}
}

func TestShortcutsInDocument(t *testing.T) {
	for _, name := range Shortcuts {
		p := mustPolicy(t, "version: 1\nconnections: { github-org: { shortcut: "+name+" } }\n")
		want, _, _ := shortcutPermissions(name)
		svc := p.perms.Services[string(conID("github-org"))]
		if p.conns[string(conID("github-org"))] == nil || svc.CategoryPermissions != want || svc.Shortcut != "" {
			t.Fatalf("%s: %+v", name, svc)
		}
		if got := MatchShortcut(svc.CategoryPermissions, svc.ConfirmBy, p.perms.reach(string(conID("github-org")))); got != name {
			t.Fatalf("%s matches %q", name, got)
		}
	}
	// A connection's own rules match only that connection.
	p := mustPolicy(t, "version: 1\npermissions: { shortcut: approve-writes }\nconnections: { github-org: { rules: [{id: all, match: {}, outcome: allow}] } }\n")
	if got := decide(p, desc(write, conn("other"))).Outcome; got != core.OutcomeDeny {
		t.Fatalf("connection rule leaked to another connection: %s", got)
	}
	got := decide(p, desc(write))
	if got.Outcome != core.OutcomeAsk || got.Rules[0] != "permissions.write" {
		t.Fatalf("the settings' ask beats the connection's allow: %+v", got)
	}
}
