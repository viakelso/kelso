package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// Random policies and descriptors over a small vocabulary, so rules and requests actually meet.

var (
	opVocab = []core.OpRef{
		{ID: "github.issue.get", Version: 1, Kind: "read", Risk: 1, Effects: []string{}},
		{ID: "github.issue.label.add", Version: 1, Kind: "write", Risk: 2, Effects: []string{}},
		{ID: "github.issue.comment.create", Version: 1, Kind: "write", Risk: 3, Effects: []string{"outward"}, Flow: []string{"public_sink"}},
		{ID: "github.repo.delete", Version: 1, Kind: "write", Risk: 4, Effects: []string{"destructive"}},
		{ID: "github.branch.delete", Version: 1, Kind: "write", Risk: 2, Effects: []string{"destructive"}},
		{ID: "slack.chat.post", Version: 1, Kind: "write", Risk: 3, Effects: []string{"outward"}, Flow: []string{"public_sink"}},
	}
	whenVocab = []string{"", "principal.dpop", "has(args.n) && args.n > 2", `matchesTarget("repo", ["a"])`, `has(args.n) && args.n < 3`, `session.taint == "none"`}
)

func genRuleYAML(t *rapid.T, id string, scoped bool) string { return genRule(t, id, scoped, "") }

// genRule draws a rule; outcome "" draws one too.
func genRule(t *rapid.T, id string, scoped bool, outcome string) string {
	var m []string
	if !scoped && rapid.Bool().Draw(t, "conn?") {
		m = append(m, "connection: ["+rapid.SampledFrom([]string{"github-org", "slack"}).Draw(t, "conn")+"]")
	}
	if rapid.Bool().Draw(t, "tier?") {
		m = append(m, "tier: ["+rapid.SampledFrom([]string{"op", "http"}).Draw(t, "tier")+"]")
	}
	var o []string
	if rapid.Bool().Draw(t, "kind?") {
		o = append(o, "kind: "+rapid.SampledFrom([]string{"read", "write"}).Draw(t, "kind"))
	}
	if rapid.Bool().Draw(t, "id?") {
		o = append(o, `id: ["`+rapid.SampledFrom([]string{"github.*", "github.issue.*", "*.delete", "slack.chat.post", "github.repo.delete"}).Draw(t, "opid")+`"]`)
	}
	if rapid.Bool().Draw(t, "risk?") {
		o = append(o, fmt.Sprintf("risk: [%d]", rapid.IntRange(1, 4).Draw(t, "risk")))
	}
	if rapid.Bool().Draw(t, "effects?") {
		o = append(o, "effects: ["+rapid.SampledFrom([]string{"outward", "destructive"}).Draw(t, "eff")+"]")
	}
	if len(o) > 0 {
		m = append(m, "op: {"+strings.Join(o, ", ")+"}")
	}
	if rapid.Bool().Draw(t, "targets?") {
		m = append(m, "targets: {repo: ["+rapid.SampledFrom([]string{"a", "b", "a, b"}).Draw(t, "repos")+"]}")
	}
	if rapid.Bool().Draw(t, "args?") {
		m = append(m, fmt.Sprintf("args: {n: {lt: %d}}", rapid.IntRange(0, 5).Draw(t, "lt")))
	}
	if rapid.Bool().Draw(t, "principal?") {
		m = append(m, "principal: {level: ["+rapid.SampledFrom([]string{"standard", "top"}).Draw(t, "lvl")+"]}")
	}
	if outcome == "" {
		outcome = rapid.SampledFrom([]string{"allow", "ask", "ask_judge", "deny"}).Draw(t, "outcome")
	}
	r := fmt.Sprintf("{id: %s, match: {%s}, outcome: %s", id, strings.Join(m, ", "), outcome)
	if w := rapid.SampledFrom(whenVocab).Draw(t, "when"); w != "" {
		r += ", when: '" + w + "'"
	}
	if outcome == "ask" && rapid.Bool().Draw(t, "approvers?") {
		r += ", approvers: {roles: [" + rapid.SampledFrom([]string{"admin", "approver", "admin, approver"}).Draw(t, "roles") + "]}"
	}
	return r + "}"
}

type genDoc struct {
	unmatched string
	preset    string // "" = no connection entry
	topDirect bool
	connRules []string
	rules     []string
	masking   bool
}

func (g genDoc) yaml() string {
	var b strings.Builder
	b.WriteString("version: 1\ndefaults: {unmatched: " + g.unmatched + "}\n")
	if g.masking {
		b.WriteString("masking: {profiles: {agents: []}}\n")
	}
	if g.preset != "" {
		b.WriteString("connections:\n  github-org:\n    shortcut: " + g.preset + "\n")
		if g.topDirect {
			b.WriteString("    top_direct: [github.repo.delete, github.branch.delete]\n")
		}
		if len(g.connRules) > 0 {
			b.WriteString("    rules:\n")
			for _, r := range g.connRules {
				b.WriteString("      - " + r + "\n")
			}
		}
	}
	if len(g.rules) > 0 {
		b.WriteString("rules:\n")
		for _, r := range g.rules {
			b.WriteString("  - " + r + "\n")
		}
	}
	return b.String()
}

func drawDoc(t *rapid.T) genDoc {
	g := genDoc{unmatched: rapid.SampledFrom([]string{"deny", "ask"}).Draw(t, "unmatched")}
	if rapid.Bool().Draw(t, "conn entry?") {
		g.preset = rapid.SampledFrom(Shortcuts).Draw(t, "preset")
		g.topDirect = rapid.Bool().Draw(t, "top_direct")
		for i := range rapid.IntRange(0, 2).Draw(t, "nconn") {
			g.connRules = append(g.connRules, genRuleYAML(t, fmt.Sprintf("c%d", i), true))
		}
	}
	for i := range rapid.IntRange(0, 6).Draw(t, "nrules") {
		g.rules = append(g.rules, genRuleYAML(t, fmt.Sprintf("r%d", i), false))
	}
	return g
}

func drawDesc(t *rapid.T) core.Descriptor {
	o := rapid.SampledFrom(opVocab).Draw(t, "op")
	d := desc(func(d *core.Descriptor) { d.Op = &o })
	if rapid.IntRange(0, 5).Draw(t, "raw?") == 0 {
		raw(rapid.SampledFrom([]string{"GET", "POST"}).Draw(t, "method"), "/x")(&d)
	}
	conn(rapid.SampledFrom([]string{"github-org", "slack"}).Draw(t, "label"))(&d)
	if rapid.Bool().Draw(t, "targets?") {
		d.Targets["repo"] = rapid.SliceOfN(rapid.SampledFrom([]string{"a", "b", "c"}), 0, 3).Draw(t, "repos")
	}
	if rapid.Bool().Draw(t, "n?") {
		d.Args["n"] = int64(rapid.IntRange(0, 5).Draw(t, "n"))
	}
	d.Principal.Level = rapid.SampledFrom([]core.Level{core.LevelStandard, core.LevelReviewer, core.LevelTop}).Draw(t, "level")
	d.Principal.DPoP = rapid.Bool().Draw(t, "dpop")
	d.Session.Taint = rapid.SampledFrom([]core.Taint{core.TaintNone, core.TaintNone, core.TaintBase, core.TaintHigh}).Draw(t, "taint")
	return d
}

func compileGen(t *rapid.T, g genDoc) *Policy {
	_, p, err := parseNamed([]byte(g.yaml()))
	if err != nil {
		t.Fatalf("generated document does not parse: %v\n%s", err, g.yaml())
	}
	return p
}

// Adding a deny rule never makes any decision less restrictive, so it never yields allow where there was none.
func TestPropertyAddingDenyNeverLoosens(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		g := drawDoc(t)
		d := drawDesc(t)
		approved := rapid.Bool().Draw(t, "approved")
		before := Evaluate(compileGen(t, g), d, core.DecisionContext{Approved: approved}).Decision
		deny := genRule(t, "added-deny", false, "deny")
		g2 := g
		g2.rules = append(append([]string{}, g.rules...), deny)
		after := Evaluate(compileGen(t, g2), d, core.DecisionContext{Approved: approved}).Decision
		if after.Outcome.Restrictiveness() < before.Outcome.Restrictiveness() {
			t.Fatalf("adding %s loosened %s → %s\n%s", deny, before.Outcome, after.Outcome, g2.yaml())
		}
	})
}

// A high-risk op never ends as allow except where the permission settings allow it (the high_risk category, or an
// override of the op) or through the top_direct relaxation (or a counted approval); when it asks, a person decides.
func TestPropertyFloorNeverAllowsWithoutRelaxation(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		g := drawDoc(t)
		d := drawDesc(t)
		p := compileGen(t, g)
		x := Evaluate(p, d, core.DecisionContext{})
		dec := x.Decision
		n := d
		norm, _ := normaliseDescriptor(&n)
		if !slices.Contains(descriptorCategories(&n, norm), manifest.CategoryHighRisk) {
			return
		}
		if dec.Outcome == core.OutcomeAllow {
			cc := p.conns[string(d.Connection.ID)]
			settings := p.perms.effective(string(d.Connection.ID), manifest.CategoryHighRisk) == core.OutcomeAllow ||
				p.perms.Services[string(d.Connection.ID)].Ops[d.Op.ID].Permission == core.OutcomeAllow
			relaxed := dec.Relaxed && d.Principal.Level == core.LevelTop && cc != nil && cc.topDirect[d.Op.ID] && !norm.unmatchedRaw
			if !settings && !relaxed {
				t.Fatalf("critical op allowed without relaxation: %+v\n%s", dec, g.yaml())
			}
		}
		if dec.Outcome == core.OutcomeAsk && (!dec.Approvers.HumanOnly || dec.Approvers.Reviewers || dec.Approvers.AllowSelf) {
			t.Fatalf("critical ask not human-only: %+v", dec.Approvers)
		}
		if dec.Relaxed && dec.Outcome != core.OutcomeAllow {
			t.Fatalf("relaxed but %s", dec.Outcome)
		}
		// The relaxation never overrides an asking rule the admin wrote, only the permission settings' asks.
		if dec.Relaxed {
			for _, m := range x.Matched {
				if m.Outcome != core.OutcomeAllow && !strings.HasPrefix(m.ID, "permissions.") {
					t.Fatalf("relaxed over the user rule %s (%s)\n%s", m.ID, m.Outcome, g.yaml())
				}
			}
		}
	})
}

// IsWidening is sound: when it says next does not widen prev, no descriptor gets a less restrictive outcome.
func TestPropertyWideningIsSound(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		prev := drawDoc(t)
		next := mutate(t, prev)
		pp, np := compileGen(t, prev), compileGen(t, next)
		if IsWidening(pp.Document(), np.Document()) {
			return
		}
		for range 20 {
			d := drawDesc(t)
			b := Evaluate(pp, d, core.DecisionContext{}).Decision
			a := Evaluate(np, d, core.DecisionContext{}).Decision
			if a.Outcome.Restrictiveness() < b.Outcome.Restrictiveness() {
				t.Fatalf("not reported as widening, but %s → %s (%v → %v)\nprev:\n%s\nnext:\n%s", b.Outcome, a.Outcome, b.Rules, a.Rules, prev.yaml(), next.yaml())
			}
		}
	})
}

// mutate makes a small edit, so prev and next are related and often only narrow.
func mutate(t *rapid.T, g genDoc) genDoc {
	n := genDoc{unmatched: g.unmatched, preset: g.preset, topDirect: g.topDirect, masking: g.masking,
		connRules: append([]string{}, g.connRules...), rules: append([]string{}, g.rules...)}
	switch rapid.IntRange(0, 8).Draw(t, "mutation") {
	case 0:
		n.unmatched = rapid.SampledFrom([]string{"deny", "ask"}).Draw(t, "unmatched2")
	case 1:
		if len(n.rules) > 0 {
			i := rapid.IntRange(0, len(n.rules)-1).Draw(t, "remove")
			n.rules = append(n.rules[:i], n.rules[i+1:]...)
		}
	case 2:
		n.rules = append(n.rules, genRuleYAML(t, "added", false))
	case 3:
		if len(n.rules) > 0 {
			i := rapid.IntRange(0, len(n.rules)-1).Draw(t, "change")
			to := rapid.SampledFrom([]string{"allow", "ask", "ask_judge", "deny"}).Draw(t, "to")
			for _, from := range []string{"allow", "ask_judge", "ask", "deny"} {
				if strings.Contains(n.rules[i], "outcome: "+from) {
					n.rules[i] = strings.Replace(n.rules[i], "outcome: "+from, "outcome: "+to, 1)
					if to != "ask" {
						if j := strings.Index(n.rules[i], ", approvers:"); j >= 0 {
							n.rules[i] = n.rules[i][:j] + "}"
						}
					}
					break
				}
			}
		}
	case 4:
		if n.preset != "" {
			n.preset = rapid.SampledFrom(Shortcuts).Draw(t, "preset2")
		}
	case 5:
		n.topDirect = !n.topDirect
	case 6:
		if n.preset != "" {
			n.connRules = append(n.connRules, genRuleYAML(t, "cadded", true))
		}
	case 7:
		if len(n.rules) > 1 {
			i := rapid.IntRange(0, len(n.rules)-2).Draw(t, "swap")
			n.rules[i], n.rules[i+1] = n.rules[i+1], n.rules[i]
		}
	case 8:
		n.masking = !n.masking
	}
	return n
}

// IsWidening stays sound when the per-decision CEL budget runs out: removing, reordering or changing expensive
// conditions changes which later conditions run.
func TestPropertyWideningIsSoundUnderBudget(t *testing.T) {
	// A tenth of the real budget with a tenth of the list: one condition costs about 455, so about 22 exhaust the
	// budget. Rule counts around that point, mostly allows, make the edge reachable.
	defer func(b uint64) { decisionBudget = b }(decisionBudget)
	decisionBudget = CostLimitPerDecision / 10
	big := make([]any, 90)
	for i := range big {
		big[i] = int64(i)
	}
	expensive := func(t *rapid.T, id string) string {
		cond := rapid.SampledFrom([]string{"false", "true", "principal.dpop"}).Draw(t, "cond")
		outcome := rapid.SampledFrom([]string{"allow", "allow", "allow", "allow", "allow", "ask", "deny"}).Draw(t, "outcome")
		return "{id: " + id + ", match: {}, when: 'has(args.xs) && args.xs.all(a, a >= 0) && " + cond + "', outcome: " + outcome + "}"
	}
	rapid.Check(t, func(t *rapid.T) {
		prev := genDoc{unmatched: "deny", preset: "read-only"}
		for i := range rapid.IntRange(16, 28).Draw(t, "n") {
			prev.rules = append(prev.rules, expensive(t, fmt.Sprintf("e%d", i)))
		}
		next := prev
		next.rules = append([]string{}, prev.rules...)
		i := rapid.IntRange(0, len(next.rules)-2).Draw(t, "at")
		switch rapid.IntRange(0, 3).Draw(t, "edit") {
		case 0: // remove
			next.rules = append(next.rules[:i], next.rules[i+1:]...)
		case 1: // swap neighbours
			next.rules[i], next.rules[i+1] = next.rules[i+1], next.rules[i]
		case 2: // insert
			next.rules = append(next.rules[:i:i], append([]string{expensive(t, "added-expensive")}, next.rules[i:]...)...)
		case 3: // change a condition's cost
			next.rules[i] = "{id: changed, match: {}, when: 'principal.dpop', outcome: deny}"
		}
		pp, np := compileGen(t, prev), compileGen(t, next)
		if IsWidening(pp.Document(), np.Document()) {
			return
		}
		for range 2 {
			d := desc(args("xs", big))
			d.Principal.DPoP = rapid.Bool().Draw(t, "dpop")
			b := Evaluate(pp, d, core.DecisionContext{}).Decision
			a := Evaluate(np, d, core.DecisionContext{}).Decision
			if a.Outcome.Restrictiveness() < b.Outcome.Restrictiveness() {
				t.Fatalf("not reported as widening, but %s → %s (%v → %v)\nprev:\n%s\nnext:\n%s", b.Outcome, a.Outcome, b.Rules, a.Rules, prev.yaml(), next.yaml())
			}
		}
	})
}
