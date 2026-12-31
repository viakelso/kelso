package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/gateway/internal/core"
)

// oracleState is a workspace document, in the parts that can reach B's personal connection mine, as the property
// below mutates it.
type oracleState struct {
	mine     string   // mine's entry: "" none, else its YAML ("{}", "{ shortcut: full-access }")
	svcMine  string   // permissions.services.mine shortcut, "" none (needs mine's entry without a shortcut)
	override string   // permissions.services.mine.ops' entry for github.repo.delete, YAML, "" none (as svcMine)
	shortcut string   // the workspace default
	rules    []string // workspace rules, YAML
	lock     bool     // mine's never-pass lock
	domains  []string // trust.connections.mine.domains
	mode     Mode     // modes.connections.mine
	n        int      // next rule id
}

func (s oracleState) yaml() string {
	var b strings.Builder
	b.WriteString("version: 1\npermissions: { shortcut: " + s.shortcut)
	if (s.svcMine != "" || s.override != "") && s.mine != "" && !strings.Contains(s.mine, "shortcut") { // a document can't set both
		var svc []string
		if s.svcMine != "" {
			svc = append(svc, "shortcut: "+s.svcMine)
		}
		if s.override != "" {
			svc = append(svc, "ops: { github.repo.delete: "+s.override+" }")
		}
		b.WriteString(", services: { mine: { " + strings.Join(svc, ", ") + " } }")
	}
	b.WriteString(" }\nconnections: { team: {}")
	if s.mine != "" {
		b.WriteString(", mine: " + s.mine)
	}
	b.WriteString(" }\nrules:\n  - { id: reads, match: { op: { kind: [read] } }, outcome: allow }\n")
	for _, r := range s.rules {
		b.WriteString("  - " + r + "\n")
	}
	b.WriteString("masking:\n  rules:\n    - { name: cards, match: { detector: card }, action: mask }\n")
	if s.lock {
		b.WriteString("  locks:\n    - { connection: mine, never_pass: [otp, auth_link] }\n")
	}
	if len(s.domains) > 0 {
		b.WriteString("trust:\n  connections: { mine: { domains: [" + strings.Join(s.domains, ", ") + "] } }\n")
	}
	b.WriteString("modes:\n  connections:\n    mine: { mode: " + string(s.mode) + " }\n")
	return b.String()
}

func (s oracleState) mutate(rt *rapid.T) oracleState {
	s.rules = slices.Clone(s.rules)
	s.domains = slices.Clone(s.domains)
	switch rapid.IntRange(0, 9).Draw(rt, "mutation") {
	case 0:
		if s.mine != "" {
			s.mine = ""
		} else {
			s.mine = rapid.SampledFrom([]string{"{}", "{ shortcut: full-access }", "{ shortcut: read-only }",
				"{ rules: [ { id: w, match: { op: { kind: [write] } }, outcome: allow } ] }"}).Draw(rt, "entry")
		}
	case 1, 2:
		scope := rapid.SampledFrom([]string{"", "connection: { label: [team] }, ", "connection: { label: [mine] }, ",
			"connection: { label: [" + string(mineID) + "] }, ", "connection: { scope: [shared] }, ",
			"connection: { scope: [personal] }, ", "connection: { connector: [github] }, ",
			"connection: { connector: [slack] }, ", "connection: { env: [prod] }, ", "connection: { env: [dev] }, "}).Draw(rt, "scope")
		what := rapid.SampledFrom([]string{"kind: [read]", "kind: [write]", "id: [github.repo.delete]", "id: [github.issue.create]"}).Draw(rt, "op")
		outcome := rapid.SampledFrom([]string{"allow", "ask", "deny"}).Draw(rt, "outcome")
		s.n++
		s.rules = append(s.rules, fmt.Sprintf("{ id: g%d, match: { %sop: { %s } }, outcome: %s }", s.n, scope, what, outcome))
	case 3:
		if len(s.rules) > 0 {
			i := rapid.IntRange(0, len(s.rules)-1).Draw(rt, "drop")
			s.rules = slices.Delete(s.rules, i, i+1)
		}
	case 4:
		s.lock = !s.lock
	case 5:
		if d := "x" + fmt.Sprint(rapid.IntRange(0, 2).Draw(rt, "domain")) + ".example"; slices.Contains(s.domains, d) {
			s.domains = slices.DeleteFunc(s.domains, func(x string) bool { return x == d })
		} else {
			s.domains = append(s.domains, d)
		}
	case 6:
		s.mode = rapid.SampledFrom([]Mode{ModeEnforce, ModeAudit, ModePermissive}).Draw(rt, "mode")
	case 7:
		s.shortcut = rapid.SampledFrom(Shortcuts).Draw(rt, "shortcut")
	case 8:
		s.svcMine = rapid.SampledFrom(append([]string{""}, Shortcuts...)).Draw(rt, "svc")
	case 9:
		// A per-action override, with the op's categories or with fewer (set aside by the engine, judged by the
		// classifier against the op index).
		s.override = ""
		if rapid.Bool().Draw(rt, "override") {
			s.override = fmt.Sprintf("{ permission: %s, categories: [%s] }",
				rapid.SampledFrom([]string{"allow", "ask", "deny"}).Draw(rt, "permission"),
				rapid.SampledFrom([]string{"write, high_risk", "write"}).Draw(rt, "categories"))
		}
	}
	return s
}

var oracleModeRank = map[Mode]int{ModePermissive: 0, ModeAudit: 1, ModeEnforce: 2}

// Property (semantic oracle): over random sequences of workspace versions, each activated only when PersonalWidening
// lists nothing for mine, the version active at the end lets nothing through on mine that the first one didn't: no
// descriptor on mine is decided less restrictively (Evaluate on the effective policy, the owner's entry applied),
// mine's lock doesn't go, it trusts no new domain and its mode is no weaker. Removing and re-adding mine's entry,
// permission settings and per-action overrides (judged against the op index), rules by kind or explicit op and by
// label, id, scope, connector or env, content sections and the owner's entry are all in play.
func TestPersonalWideningOracle(t *testing.T) {
	ops := []func(*core.Descriptor){
		op("github.issue.get", "read", 1),
		op("github.issue.create", "write", 2),
		op("github.repo.delete", "write", 4, "destructive"),
	}
	levels := []core.Level{core.LevelStandard, core.LevelTop}
	// The op index, as the catalog gives it: each op's categories from its manifest entry.
	ix := OpIndex{string(conID("mine")): {}, string(conID("team")): {}}
	for _, o := range ops {
		d := personalDesc("mine", mineID, "personal", o)
		ix[string(conID("mine"))][d.Op.ID] = OpCategories{Own: d.Op.Categories()}
	}
	rapid.Check(t, func(rt *rapid.T) {
		var entry *PersonalEntry
		if src := rapid.SampledFrom([]string{"", `{"shortcut": "full-access"}`, `{"shortcut": "read-only"}`,
			`{"rules": [{"id": "d", "match": {"op": {"kind": ["write"]}}, "outcome": "deny"}]}`}).Draw(rt, "owner"); src != "" {
			e, err := ParsePersonalEntry([]byte(src))
			if err != nil {
				rt.Fatal(err)
			}
			entry = e
		}
		con := mine(entry)
		con.Env = "prod"
		cons := []PersonalConnection{con}
		parse := func(s oracleState) *Document {
			d, err := documentNamed([]byte(s.yaml()))
			if err != nil {
				rt.Fatalf("%v\n%s", err, s.yaml())
			}
			return d
		}
		start := oracleState{mine: rapid.SampledFrom([]string{"{}", "{ rules: [ { id: nw, match: { op: { kind: [write] } }, outcome: deny } ] }"}).Draw(rt, "start entry"),
			svcMine:  rapid.SampledFrom([]string{"", ShortcutReadOnly}).Draw(rt, "start svc"),
			shortcut: ShortcutApproveWrites, lock: true, domains: []string{"corp.example"}, mode: ModeEnforce}
		first := parse(start)
		cur, active := start, first
		var trail []string
		for i := range rapid.IntRange(1, 6).Draw(rt, "versions") {
			cand := cur.mutate(rt)
			next := parse(cand)
			if len(PersonalWidening(active, next, ix, cons)) == 0 {
				cur, active = cand, next
				trail = append(trail, fmt.Sprintf("v%d activated:\n%s", i+1, cand.yaml()))
			}
		}
		decide := func(d *Document, o func(*core.Descriptor), lvl core.Level) core.Outcome {
			p, err := Compile(d)
			if err != nil {
				rt.Fatal(err)
			}
			eff, errs := p.WithPersonal(cons)
			if len(errs) > 0 {
				rt.Fatal(errs)
			}
			desc := personalDesc("mine", mineID, "personal", o, func(d *core.Descriptor) { d.Principal.Level, d.Connection.Env = lvl, "prod" })
			return Evaluate(eff, desc, core.DecisionContext{}).Decision.Outcome
		}
		for _, o := range ops {
			for _, lvl := range levels {
				before, after := decide(first, o, lvl), decide(active, o, lvl)
				if after.Restrictiveness() < before.Restrictiveness() {
					rt.Fatalf("mine widened: %s -> %s\n%s", before, after, strings.Join(trail, "\n"))
				}
			}
		}
		if cur.mine != "" {
			if !cur.lock {
				rt.Fatalf("mine's lock went\n%s", strings.Join(trail, "\n"))
			}
			for _, d := range cur.domains {
				if !slices.Contains(start.domains, d) {
					rt.Fatalf("mine trusts %s\n%s", d, strings.Join(trail, "\n"))
				}
			}
			if oracleModeRank[cur.mode] < oracleModeRank[start.mode] {
				rt.Fatalf("mine's mode weakened to %s\n%s", cur.mode, strings.Join(trail, "\n"))
			}
		}
	})
}
