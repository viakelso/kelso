package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// top_direct relaxes the permission settings' high-risk asks, never an ask the admin wrote.
func TestTopDirectKeepsUserAsk(t *testing.T) {
	base := `
version: 1
connections:
  github-org:
    shortcut: approve-writes
    top_direct: [github.repo.delete]
`
	del := op("github.repo.delete", "write", 4, "destructive")
	top := level(core.LevelTop)
	if got := decide(mustPolicyExact(t, base), desc(del, top)); got.Outcome != core.OutcomeAllow || !got.Relaxed {
		t.Fatalf("the settings' ask on a top_direct op: %+v", got)
	}
	for name, rule := range map[string]string{
		"connection rule": "    rules:\n      - {id: sec-review, match: {op: {id: [github.repo.delete]}}, outcome: ask, approvers: {roles: [security]}}\n",
		"workspace rule":  "rules:\n  - {id: sec-review, match: {op: {kind: write}}, outcome: ask}\n",
		"ask_judge":       "rules:\n  - {id: judge, match: {op: {kind: write}}, outcome: ask_judge}\n",
	} {
		got := decide(mustPolicyExact(t, base+rule), desc(del, top))
		if got.Outcome != core.OutcomeAsk || got.Relaxed || !got.Approvers.HumanOnly {
			t.Errorf("%s: a user ask was relaxed: %+v", name, got)
		}
	}
}

// 07: no connection without a policy. A descriptor whose connection has no entry is denied, even when a workspace rule
// would allow it.
func TestMissingConnectionEntryDenies(t *testing.T) {
	p := mustPolicyExact(t, `
version: 1
connections: { slack: { shortcut: read-only } }
rules: [{id: writes, match: {op: {kind: write}}, outcome: allow}]
`)
	got := decide(p, desc(write))
	if got.Outcome != core.OutcomeDeny || got.Rules[0] != "hard.no_connection_policy" {
		t.Fatalf("no entry: %+v", got)
	}
	if got := decide(p, desc(write, conn("slack"))); got.Outcome != core.OutcomeDeny || got.Rules[0] != "permissions.services.slack.write" {
		t.Fatalf("entry: %+v", got)
	}
}

// Unknown requests (31 Unknown requests) carry a synthetic op of kind raw: op matchers and op.kind conditions never
// match it, a category's allow and a rule naming the raw tier never open it; only the unknown-requests setting does,
// and an unknown write then always asks.
func TestUnknownRequestsOnlyBySetting(t *testing.T) {
	generic := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions: { read: allow, write: allow, outward: allow, high_risk: allow }
rules:
  - {id: reads, match: {op: {kind: read}}, outcome: allow}
  - {id: cel-reads, match: {}, when: 'op.kind == "read"', outcome: allow}
  - {id: anything, match: {op: {}}, outcome: allow}
  - {id: raw, match: {tier: [http, graphql]}, outcome: allow}
`)
	for name, d := range map[string]core.Descriptor{
		"GET":           desc(raw("GET", "/admin/anything/at/all")),
		"POST":          desc(raw("POST", "/x")),
		"graphql query": desc(gql("query", "viewer")),
	} {
		got := decide(generic, d)
		if got.Outcome != core.OutcomeDeny || got.Rules[0] != "permissions.unknown" ||
			slices.ContainsFunc(Evaluate(generic, d, core.DecisionContext{}).Matched,
				func(r core.RuleExplanation) bool { return r.ID == "reads" || r.ID == "anything" }) {
			t.Errorf("%s opened without the unknown-requests setting: %+v", name, got)
		}
	}
	policy := func(unknown, extra string) *Policy {
		return mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access, unknown: "+
			unknown+extra+" }\n")
	}
	reads, readsAsk := policy("reads", ""), policy("reads_ask", "")
	for _, c := range []struct {
		name    string
		p       *Policy
		d       core.Descriptor
		want    core.Outcome
		rule    string
		floored bool
	}{
		{"reads: GET", reads, desc(raw("GET", "/x")), core.OutcomeAllow, "permissions.read", false},
		{"reads: query", reads, desc(gql("query", "viewer")), core.OutcomeAllow, "permissions.read", false},
		{"reads: POST", reads, desc(raw("POST", "/x")), core.OutcomeDeny, "permissions.unknown", false},
		{"reads: mutation", reads, desc(gql("mutation", "deleteRepo")), core.OutcomeDeny, "permissions.unknown", false},
		{"reads_ask: POST", readsAsk, desc(raw("POST", "/x")), core.OutcomeAsk, "floor.unknown_write", true},
		{"reads_ask: mutation", readsAsk, desc(gql("mutation", "deleteRepo")), core.OutcomeAsk, "floor.unknown_write", true},
		{"reads_ask: GET", readsAsk, desc(raw("GET", "/x")), core.OutcomeAllow, "permissions.read", false},
		// A GET the gateway classified as a write (classify.get_reads false) is an unknown write.
		{"reads: GET classified as a write", reads, desc(raw("GET", "/sendMessage"), func(d *core.Descriptor) {
			d.Op = &core.OpRef{Kind: "write", ClassifiedBy: "default"}
		}), core.OutcomeDeny, "permissions.unknown", false},
	} {
		got := decide(c.p, c.d)
		if got.Outcome != c.want || got.Rules[0] != c.rule || got.Floor != c.floored {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	// An unknown write is in every write category: Write forbidden refuses it whatever the setting says.
	strict := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions: { read: allow, write: deny, outward: allow, high_risk: allow, unknown: reads_ask }
`)
	if got := decide(strict, desc(raw("POST", "/x"))); got.Outcome != core.OutcomeDeny || got.Rules[0] != "permissions.write" {
		t.Fatalf("unknown write with Write forbidden: %+v", got)
	}
	// A service's own setting wins over the workspace's.
	svc := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions: { shortcut: full-access, unknown: reads_ask, services: { github-org: { unknown: deny } } }
`)
	if got := decide(svc, desc(raw("GET", "/x"))); got.Outcome != core.OutcomeDeny ||
		got.Rules[0] != "permissions.services.github-org.unknown" {
		t.Fatalf("service setting: %+v", got)
	}
	// A rule on op.known refuses unknown requests where the setting admits them, and leaves known ones alone.
	known := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions: { shortcut: full-access, unknown: reads }
rules: [ { id: no-unknown, match: { op: { known: false } }, outcome: deny } ]
`)
	if got := decide(known, desc(raw("GET", "/x"))); got.Outcome != core.OutcomeDeny || got.Rules[0] != "no-unknown" {
		t.Fatalf("op.known: false: %+v", got)
	}
	if got := decide(known, desc()); got.Outcome != core.OutcomeAllow {
		t.Fatalf("op.known: false on a known op: %+v", got)
	}
	// With the protection against steering on, a tainted session may not send an unknown write either; off (the
	// default), the floor's ask holds.
	guarded := policy("reads_ask", ", steering: ask")
	if got := decide(guarded, desc(gql("mutation", "deleteRepo"), taint(core.TaintBase))); got.Outcome != core.OutcomeDeny || got.DenyCode != DenyTaint {
		t.Fatalf("tainted graphql mutation, steering ask: %+v", got)
	}
	if got := decide(readsAsk, desc(gql("mutation", "deleteRepo"), taint(core.TaintBase))); got.Outcome != core.OutcomeAsk || got.Rules[0] != "floor.unknown_write" {
		t.Fatalf("tainted graphql mutation, steering off: %+v", got)
	}
	// An unknown read is still a read for the hard invariants: a read-only connection serves it.
	ro := desc(raw("GET", "/x"), func(d *core.Descriptor) { d.Connection.Access = "read" })
	if got := decide(reads, ro); got.Outcome != core.OutcomeAllow {
		t.Fatalf("unknown read on a read-only connection: %+v", got)
	}
}

// Known raw requests (31 Decide): one an op route or a pattern classified is an action, reached by its categories
// and its per-action override like a typed call, whatever the unknown-requests setting says.
func TestKnownRawRequestsFollowCategories(t *testing.T) {
	p := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions:
  read: allow
  write: allow
  outward: ask
  high_risk: ask
  services:
    github-org:
      ops: { github.labels.add: { permission: ask, categories: [write] } }
`)
	pattern := func(id, kind string, risk int, effects ...string) func(*core.Descriptor) {
		return func(d *core.Descriptor) {
			if effects == nil {
				effects = []string{}
			}
			d.Op = &core.OpRef{ID: id, Kind: kind, Risk: risk, Effects: effects, ClassifiedBy: "pattern"}
		}
	}
	for _, c := range []struct {
		name string
		d    core.Descriptor
		want core.Outcome
	}{
		{"op route read", desc(raw("GET", "/repos/a/b/issues/1"), op("github.issue.get", "read", 1)), core.OutcomeAllow},
		{"op route outward", desc(raw("POST", "/repos/a/b/issues/1/comments"), op("github.issue.comment.create", "write", 3, "outward")), core.OutcomeAsk},
		{"pattern write", desc(raw("POST", "/repos/a/b/x"), pattern("github.things.add", "write", 2)), core.OutcomeAllow},
		{"pattern with an override", desc(raw("POST", "/repos/a/b/labels"), pattern("github.labels.add", "write", 2)), core.OutcomeAsk},
		{"pattern high risk", desc(raw("DELETE", "/repos/a/b/x"), pattern("github.things.drop", "write", 4, "irreversible")), core.OutcomeAsk},
		{"pattern query", desc(gql("query", "viewer"), pattern("github.viewer", "read", 1)), core.OutcomeAllow},
	} {
		if got := decide(p, c.d); got.Outcome != c.want {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

func TestPatternsInPolicy(t *testing.T) {
	ok := mustPolicy(t, `
version: 1
connections: { billing: {} }
permissions:
  shortcut: trusted-writes
  services:
    billing:
      unknown: reads
      patterns:
        - { id: billing.search, label: Search billing data, match: { http: { methods: [GET], path: "/v1/search/**" } }, as: read }
        - { id: billing.refund, match: { http: { methods: [POST], path: "/v1/invoices/*/refund" } }, as: { kind: write, risk: 4, effects: [money, irreversible] } }
        - { id: billing.drop, match: { graphql: { type: mutation, roots: ["delete*"] } }, as: high_risk }
`)
	ps := ok.Patterns(core.ConnectionRef{ID: conID("billing"), Label: "billing"})
	if len(ps) != 3 || ps[0].ID != "billing.search" || ps[1].As.Risk != 4 || ps[2].As.Kind != "write" || ps[2].As.Risk != 4 {
		t.Fatalf("patterns: %+v", ps)
	}
	if ok.Patterns(core.ConnectionRef{ID: conID("other"), Label: "other"}) != nil {
		t.Fatal("patterns of another service")
	}
	for name, src := range map[string]string{
		"looser POST read":     `[{ id: b.s, match: { http: { methods: [POST], path: "/v1/search" } }, as: read }]`,
		"looser mutation read": `[{ id: b.s, match: { graphql: { type: mutation } }, as: read }]`,
		"both matches":         `[{ id: b.s, match: { http: { methods: [GET], path: "/x" }, graphql: { type: query } }, as: read }]`,
		"no match":             `[{ id: b.s, match: {}, as: read }]`,
		"bad glob":             `[{ id: b.s, match: { http: { methods: [GET], path: "/x*" } }, as: read }]`,
		"bad method":           `[{ id: b.s, match: { http: { methods: [OPTIONS], path: "/x" } }, as: read }]`,
		"bad class":            `[{ id: b.s, match: { http: { methods: [GET], path: "/x" } }, as: maybe }]`,
		"read with risk":       `[{ id: b.s, match: { http: { methods: [GET], path: "/x" } }, as: { kind: read, risk: 2 } }]`,
		"duplicate id":         `[{ id: b.s, match: { http: { methods: [GET], path: "/x" } }, as: read }, { id: b.s, match: { http: { methods: [GET], path: "/y" } }, as: read }]`,
		"subscription":         `[{ id: b.s, match: { graphql: { type: subscription } }, as: write }]`,
	} {
		doc := "version: 1\nconnections: { billing: {} }\npermissions: { shortcut: trusted-writes, services: { billing: { patterns: " + src + " } } }\n"
		if _, _, err := parseNamed([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := parseNamed([]byte("version: 1\npermissions: { shortcut: trusted-writes, unknown: maybe }\n")); err == nil {
		t.Error("unknown: maybe accepted")
	}
}

func TestUnknownAndPatternsAreLoosenings(t *testing.T) {
	base := "version: 1\nconnections: { billing: {} }\npermissions: { shortcut: trusted-writes%s, services: { billing: { unknown: %s%s } } }\n"
	doc := func(ws, svc, patterns string) *Document {
		d, _, err := parseNamed([]byte(fmt.Sprintf(base, ws, svc, patterns)))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	pat := `, patterns: [{ id: billing.search, match: { http: { methods: [GET], path: "/v1/search/**" } }, as: read }]`
	pat2 := `, patterns: [{ id: billing.search, match: { http: { methods: [GET], path: "/v1/**" } }, as: read }]`
	patW := `, patterns: [{ id: billing.rerun, match: { http: { methods: [GET], path: "/v1/runs/*" } }, as: write }]`
	for _, c := range []struct {
		name       string
		prev, next *Document
		want       string
	}{
		{"workspace reads", doc("", "deny", ""), doc(", unknown: reads", "deny", ""), "permissions.unknown is looser"},
		{"service allow", doc("", "reads_ask", ""), doc("", "allow", ""), "unknown requests are looser"},
		{"service reads_ask", doc("", "reads", ""), doc("", "reads_ask", ""), "unknown requests are looser"},
		{"pattern added", doc("", "deny", ""), doc("", "deny", pat), "pattern billing.search"},
		{"pattern changed", doc("", "deny", pat), doc("", "deny", pat2), "pattern billing.search"},
		// A write pattern removed: GET /v1/runs/x is an unknown read again.
		{"write pattern removed", doc("", "reads", patW), doc("", "reads", ""), "pattern billing.rerun no longer"},
	} {
		rs := WideningReasons(c.prev, c.next)
		if !slices.ContainsFunc(rs, func(r string) bool { return strings.Contains(r, c.want) }) {
			t.Errorf("%s: %v", c.name, rs)
		}
	}
	for _, c := range []struct {
		name       string
		prev, next *Document
	}{
		{"no longer allowed", doc(", unknown: allow", "allow", ""), doc(", unknown: reads_ask", "reads_ask", "")},
		{"stricter", doc(", unknown: reads_ask", "reads_ask", pat), doc(", unknown: reads", "deny", pat)},
		{"read pattern removed", doc("", "deny", pat), doc("", "deny", "")},
		{"same", doc("", "reads", pat), doc("", "reads", pat)},
	} {
		if rs := WideningReasons(c.prev, c.next); len(rs) != 0 {
			t.Errorf("%s: %v", c.name, rs)
		}
	}
	// deny is the default and stored empty, so a document that says it hashes like one that doesn't.
	a, _, _ := parseNamed([]byte("version: 1\npermissions: { shortcut: trusted-writes, unknown: deny }\n"))
	b, _, _ := parseNamed([]byte("version: 1\npermissions: { shortcut: trusted-writes }\n"))
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Errorf("unknown: deny changes the stored form:\n%s\n%s", ja, jb)
	}
}

func gql(typ string, roots ...string) func(*core.Descriptor) {
	return func(d *core.Descriptor) {
		d.Tier = core.TierGraphQL
		d.Op = nil
		d.GraphQL = &core.GraphQLRef{Type: typ, Roots: roots}
	}
}

func TestNonCanonicalPathsDenied(t *testing.T) {
	p := mustPolicy(t, `{version: 1, connections: {github-org: {}}, permissions: {shortcut: trusted-writes, unknown: reads}}`)
	for _, path := range []string{"", "x", "/a//b", "/a/./b", "/a/../b", "/a/..", "/a%2Fb", "/a%2e%2e/b", "/a\\b", "/a?x=1", "/a%00"} {
		if got := decide(p, desc(raw("GET", path))); got.Outcome != core.OutcomeDeny || got.Rules[0] != "hard.http_path" {
			t.Errorf("%q: %+v", path, got)
		}
	}
	for _, path := range []string{"/", "/a/b", "/a/b/", "/a%20b", "/.well-known/x"} {
		if got := decide(p, desc(raw("GET", path))); got.Outcome != core.OutcomeAllow {
			t.Errorf("%q: %+v", path, got)
		}
	}
}

// A token always has a level; only web sessions (no family) may have none.
func TestEmptyLevel(t *testing.T) {
	p := mustPolicy(t, `{version: 1, rules: [{id: all, match: {}, outcome: allow}, {id: std, match: {principal: {level: [standard]}}, outcome: deny}]}`)
	token := desc(level(""), func(d *core.Descriptor) { d.Principal.Family = "fam_aaaaaaaaaaaaaaaaaaaaaaaaaa" })
	if got := decide(p, token); got.Outcome != core.OutcomeDeny || got.Rules[0] != "hard.level" {
		t.Fatalf("token without a level: %+v", got)
	}
	web := desc(level(""), func(d *core.Descriptor) { d.Principal.Kind = "user"; d.Principal.ID = owner })
	if got := decide(p, web); got.Outcome != core.OutcomeAllow {
		t.Fatalf("web session: %+v", got)
	}
}

// Integer comparisons are exact beyond 2^53.
func TestArgsExactIntegers(t *testing.T) {
	p := mustPolicy(t, `{version: 1, rules: [{id: small, match: {args: {amount_micros: {lte: 9007199254740992}}}, outcome: allow}]}`)
	if got := decide(p, desc(args("amount_micros", int64(9007199254740993)))); got.Outcome != core.OutcomeDeny {
		t.Fatalf("2^53+1 <= 2^53: %+v", got)
	}
	if got := decide(p, desc(args("amount_micros", int64(9007199254740992)))); got.Outcome != core.OutcomeAllow {
		t.Fatalf("2^53 <= 2^53: %+v", got)
	}
	q := mustPolicy(t, `{version: 1, rules: [{id: eq, match: {args: {n: {eq: 9007199254740993}}}, outcome: allow}]}`)
	if got := decide(q, desc(args("n", int64(9007199254740992)))); got.Outcome != core.OutcomeDeny {
		t.Fatalf("2^53 == 2^53+1: %+v", got)
	}
	if got := decide(q, desc(args("n", 9007199254740993.0+0))); got.Outcome != core.OutcomeDeny {
		t.Fatalf("float 2^53 == 2^53+1: %+v", got)
	}
}

// Risk 4 asks are for a human even without a critical effect (07 Shortcuts: risk 4 is "ask (human)").
func TestRisk4AsksAreHumanOnly(t *testing.T) {
	p := mustPolicy(t, `{version: 1, rules: [{id: w, match: {op: {kind: write}}, outcome: ask, approvers: {reviewers: true, allow_self: true}}]}`)
	got := decide(p, desc(op("github.repo.transfer", "write", 4)))
	if got.Outcome != core.OutcomeAsk || !got.Approvers.HumanOnly || got.Approvers.Reviewers || got.Approvers.AllowSelf {
		t.Fatalf("%+v", got)
	}
}

func TestWhenChecks(t *testing.T) {
	ok := []string{
		`{id: a, match: {op: {id: [x.y]}}, when: 'args.n > 1', outcome: deny}`,
		`{id: a, match: {}, when: 'has(args.n) && args.n > 1', outcome: deny}`,
		`{id: a, match: {}, when: '"n" in args && args["n"] > 1', outcome: deny}`,
		`{id: a, match: {}, when: 'args.exists(k, k == "n")', outcome: deny}`,
		`{id: a, match: {}, when: 'matchesTarget("repo", ["a"])', outcome: deny}`,
		`{id: a, match: {op: {id: [x.y]}}, when: 'args[principal.id] == 1', outcome: deny}`,
	}
	for _, r := range ok {
		if _, err := documentNamed([]byte("version: 1\nrules: [" + r + "]")); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
	bad := map[string]string{
		"unguarded":             `{id: a, match: {}, when: 'args.n > 1', outcome: deny}`,
		"glob op":               `{id: a, match: {op: {id: ["x.*"]}}, when: 'args.n > 1', outcome: allow}`,
		"other field guarded":   `{id: a, match: {}, when: 'has(args.m) && args.n > 1', outcome: deny}`,
		"index":                 `{id: a, match: {}, when: 'args["n"] > 1', outcome: deny}`,
		"computed index":        `{id: a, match: {}, when: 'args[principal.id] == 1', outcome: deny}`,
		"shadow targets":        `{id: a, match: {}, when: '[{"repo": ["a"]}].exists(targets, matchesTarget("repo", ["a"]))', outcome: allow}`,
		"shadow args":           `{id: a, match: {}, when: '[{"n": 1}].exists(args, has(args.n)) && args.n > 0', outcome: allow}`,
		"hidden variable":       `{id: a, match: {}, when: 'size(__kelso_targets) > 0', outcome: allow}`,
		"two-var comprehension": `{id: a, match: {}, when: '{"a": 1}.all(op, v, v > 0)', outcome: allow}`,
	}
	for name, r := range bad {
		_, err := documentNamed([]byte("version: 1\nrules: [" + r + "]"))
		if err == nil || !strings.Contains(err.Error(), "rules[0].when") {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}

func TestControlCharactersRefused(t *testing.T) {
	for _, src := range []string{
		"version: 1\nrules: [{id: a, match: {}, outcome: deny, reason: \"a\\0b\"}]",
		"version: 1\nrules: [{id: a, match: {targets: {repo: [\"a\\x1bb\"]}}, outcome: deny}]",
		"version: 1\nmasking: {\"k\\u0085\": 1}",
	} {
		if _, err := documentNamed([]byte(src)); err == nil {
			t.Errorf("accepted %q", src)
		}
	}
	if _, err := documentNamed([]byte("version: 1\nrules: [{id: a, match: {}, outcome: deny, when: \"true &&\\n\\ttrue\"}]")); err != nil {
		t.Fatalf("tab and newline: %v", err)
	}
}

// The per-decision CEL budget makes evaluation order-dependent: freeing budget is widening.
func TestWideningUnderCELBudget(t *testing.T) {
	expensive := func(i int) string {
		return "  - {id: e" + strconv.Itoa(i) + ", match: {}, when: 'has(args.xs) && args.xs.all(a, a >= 0) && false', outcome: allow}\n"
	}
	cheap := "  - {id: ok, match: {}, when: 'principal.dpop', outcome: allow}\n"
	var heavy strings.Builder
	heavy.WriteString("version: 1\nrules:\n")
	for i := range 40 {
		heavy.WriteString(expensive(i))
	}
	prevSrc := heavy.String() + cheap
	nextSrc := "version: 1\nrules:\n" + cheap
	big := make([]any, 900)
	for i := range big {
		big[i] = int64(i)
	}
	d := desc(args("xs", big), func(d *core.Descriptor) { d.Principal.DPoP = true })
	prev, next := mustPolicy(t, prevSrc), mustPolicy(t, nextSrc)
	if b, a := decide(prev, d), decide(next, d); b.Outcome != core.OutcomeDeny || a.Outcome != core.OutcomeAllow {
		t.Fatalf("probe no longer shows the budget effect: %s → %s", b.Outcome, a.Outcome)
	}
	if !IsWidening(prev.Document(), next.Document()) {
		t.Fatal("removing expensive allow rules is widening")
	}
	// Reordering rules with a when is widening; adding one is not.
	reordered := "version: 1\nrules:\n" + cheap + strings.TrimPrefix(heavy.String(), "version: 1\nrules:\n")
	if !IsWidening(prev.Document(), mustPolicy(t, reordered).Document()) {
		t.Fatal("reordering rules with a when is widening")
	}
	added := prevSrc + "  - {id: more, match: {}, when: 'has(args.xs) && size(args.xs) > 1000', outcome: deny}\n"
	if r := WideningReasons(prev.Document(), mustPolicy(t, added).Document()); len(r) != 0 {
		t.Fatalf("adding a deny with a when: %v", r)
	}
	// masking and audit are not interpreted: any change is widening.
	for _, extra := range []string{"masking: {profiles: {agents: []}}\n", "audit: {witnesses: []}\n"} {
		if !IsWidening(prev.Document(), mustPolicy(t, extra+prevSrc).Document()) {
			t.Errorf("adding %q is widening", extra)
		}
		if !IsWidening(mustPolicy(t, extra+prevSrc).Document(), prev.Document()) {
			t.Errorf("removing %q is widening", extra)
		}
	}
}

// Pinned vendor MCP tools (31 Custom MCP servers): names and hashes are checked, a pin is a loosening, and owner tool
// patterns may classify writes but not reads.
func TestToolPinsInPolicy(t *testing.T) {
	h1 := "sha256:" + strings.Repeat("ab", 32)
	h2 := "sha256:" + strings.Repeat("cd", 32)
	doc := func(tools string) *Document {
		d, _, err := parseNamed([]byte("version: 1\nconnections: { gh: {} }\npermissions: { shortcut: trusted-writes, services: { gh: { tools: {" + tools + "} } } }\n"))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	p := mustPolicy(t, "version: 1\nconnections: { gh: {} }\npermissions:\n  shortcut: trusted-writes\n  services:\n    gh:\n      tools: { get_issue: \""+h1+"\" }\n      patterns: [{ id: gh.rotate, match: { mcp: { tool: [rotate_*] } }, as: high_risk }]\n")
	if pins := p.Pins(core.ConnectionRef{ID: conID("gh"), Label: "gh"}); len(pins) != 1 || len(pins["get_issue"]) != 32 {
		t.Fatalf("pins: %v", pins)
	}
	if p.Pins(core.ConnectionRef{ID: conID("other"), Label: "other"}) != nil {
		t.Fatal("pins of another service")
	}
	for name, src := range map[string]string{
		"bad name":      `tools: { "a b": "` + h1 + `" }`,
		"bad hash":      `tools: { get_issue: "sha256:00" }`,
		"tool read":     `patterns: [{ id: gh.r, match: { mcp: { tool: [get_*] } }, as: read }]`,
		"no tools":      `patterns: [{ id: gh.r, match: { mcp: { tool: [] } }, as: write }]`,
		"bad tool glob": `patterns: [{ id: gh.r, match: { mcp: { tool: ["*/b"] } }, as: write }]`,
	} {
		src := "version: 1\nconnections: { gh: {} }\npermissions: { shortcut: trusted-writes, services: { gh: { " + src + " } } }\n"
		if _, _, err := parseNamed([]byte(src)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, c := range []struct {
		name       string
		prev, next *Document
		loosens    bool
	}{
		{"pinned", doc(""), doc(`get_issue: "` + h1 + `"`), true},
		{"pinned again", doc(`get_issue: "` + h1 + `"`), doc(`get_issue: "` + h2 + `"`), true},
		{"unpinned", doc(`get_issue: "` + h1 + `"`), doc(""), false},
		{"same", doc(`get_issue: "` + h1 + `"`), doc(`get_issue: "` + h1 + `"`), false},
	} {
		rs := WideningReasons(c.prev, c.next)
		if got := slices.ContainsFunc(rs, func(r string) bool { return strings.Contains(r, "tool get_issue is pinned") }); got != c.loosens {
			t.Errorf("%s: %v", c.name, rs)
		}
	}
}
