package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// withKept is c with what it keeps when next takes prev's place, as the store writes it.
func withKept(prev, next *Document, c PersonalConnection, ix OpIndex) (PersonalConnection, othersEffect) {
	e := effectOnOthers(prev, next, c, ix, false, testkit.Epoch)
	var entry PersonalEntry
	if c.Entry != nil {
		entry = *c.Entry
	}
	entry.Rules = append(slices.Clone(entry.Rules), e.keep...)
	c.Entry = &entry
	return c, e
}

// decideMine is what d's policy answers for a call on c.
func decideMine(t rapid.TB, d *Document, c PersonalConnection, call func(*core.Descriptor)) core.Decision {
	t.Helper()
	p, err := Compile(d, WithCovers(keptCovers))
	if err != nil {
		t.Fatal(err)
	}
	eff, errs := p.WithPersonal([]PersonalConnection{c}, WithCovers(keptCovers))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return Evaluate(eff, personalDesc("mine", mineID, "personal", call), core.DecisionContext{}).Decision
}

// The kept rules' conditions say which category an op is in exactly as the settings do.
func TestKeptConditionsMatchTheCategories(t *testing.T) {
	effects := [][]string{{}, {"outward"}, {"destructive"}, {"irreversible"}, {"security"}, {"money"}, {"cost"},
		{"outward", "destructive"}, {"outward", "cost"}, {"new_effect"}, {"outward", "new_effect"}}
	for _, cat := range manifest.Categories {
		p := mustPolicyExact(t, "version: 1\nconnections: { mine: {} }\npermissions: { shortcut: full-access }\nrules: [{ id: c, match: {}, when: '"+
			whenCategory[cat]+"', outcome: deny }]\n")
		for _, kind := range []string{"read", "write"} {
			for risk := 1; risk <= 4; risk++ {
				for _, fx := range effects {
					d := personalDesc("mine", mineID, "personal", op("github.x.y", kind, risk, fx...))
					got := slices.Contains(Evaluate(p, d, core.DecisionContext{}).Decision.Rules, "c")
					if want := slices.Contains(manifest.OpCategories(kind, risk, fx), cat); got != want {
						t.Errorf("%s: a %s of risk %d with %v: the condition says %v, the category %v", cat, kind, risk, fx, got, want)
					}
				}
			}
		}
	}
}

// keptCalls are the calls the property below decides, by op id; ix has the categories of those with one.
var keptCalls = map[string]func(*core.Descriptor){
	"github.issue.get":     op("github.issue.get", "read", 1),
	"github.issue.create":  op("github.issue.create", "write", 2),
	"github.repo.delete":   op("github.repo.delete", "write", 4, "destructive"),
	"github.message.send":  op("github.message.send", "write", 3, "outward"),
	"github.odd.change":    op("github.odd.change", "write", 2, "new_effect"),
	"github.odd.read":      op("github.odd.read", "read", 2, "cost"),
	"github.message.reply": op("github.message.reply", "write", 2),
	"github.repo.archive":  op("github.repo.archive", "write", 2),
	"github.repo.edit":     op("github.repo.edit", "write", 2),
}

// keptCovers: a reply covers a new message, which is outward, and archiving covers deleting, which is high-risk; an edit
// covers either only with a part of its input.
var keptCovers = NewCoverIndex(&manifest.Manifest{Ops: []manifest.Op{
	{ID: "github.message.reply", Version: 1, Kind: "write", Risk: 2, Covers: []string{"github.message.send"}},
	{ID: "github.message.send", Version: 1, Kind: "write", Risk: 3, Effects: []string{"outward"}},
	{ID: "github.repo.archive", Version: 1, Kind: "write", Risk: 2, Covers: []string{"github.repo.delete"}},
	{ID: "github.repo.delete", Version: 1, Kind: "write", Risk: 4, Effects: []string{"destructive"}},
	{ID: "github.repo.edit", Version: 1, Kind: "write", Risk: 2, CoversWhen: []manifest.CoversWhen{
		{Op: "github.repo.delete", Input: "fields.state", Not: []string{"live"}}, {Op: "github.message.send", Input: "note"}}},
}})

// editArgs are inputs of github.repo.edit: with none of the parts, and with one or both.
var editArgs = map[string]map[string]any{
	"none":   {"name": "x", "fields": map[string]any{"state": "live"}},
	"state":  {"name": "x", "fields": map[string]any{"state": "gone"}},
	"note":   {"name": "x", "note": "hi"},
	"both":   {"fields": map[string]any{"state": "gone"}, "note": "hi"},
	"absent": nil,
}

// settingsYAML draws a permission section and rules naming exact op ids.
func settingsYAML(rt *rapid.T, name string) string {
	pick := func(what string, from ...string) string { return rapid.SampledFrom(from).Draw(rt, name+" "+what) }
	perm := func(what string) string { return pick(what, "allow", "ask", "deny") }
	reviewer := func(cat string) string { return pick("who confirms "+cat, "[person]", "[person, reviewer]") }
	var b strings.Builder
	direct := pick("top_direct", "", "", "github.repo.delete", "github.repo.delete, github.odd.change", "github.odd.change, github.issue.create")
	if direct != "" {
		direct = "top_direct: [" + direct + "]"
	}
	fmt.Fprintf(&b, "version: 1\nconnections: { mine: { %s }, team: {} }\npermissions:\n  read: %s\n  write: %s\n  outward: %s\n  high_risk: %s\n",
		direct, perm("read"), perm("write"), perm("outward"), perm("high_risk"))
	fmt.Fprintf(&b, "  send_as_you: %s\n  steering: %s\n  unknown: %s\n  confirm_by: { write: %s, outward: %s }\n", perm("as you"),
		pick("steering", "off", "ask"), pick("unknown", "deny", "reads", "reads_ask", "allow"), reviewer("write"), reviewer("outward"))
	fmt.Fprintf(&b, "  marked: %s\n", pick("marked", "own_choice", "follow"))
	var svc []string
	if rapid.Bool().Draw(rt, name+" own write") {
		svc = append(svc, "write: "+perm("write of mine"))
	}
	var ops []string
	for _, id := range []string{pick("which", "github.repo.delete", "github.issue.create"), "github.message.reply", "github.repo.archive", "github.repo.edit"} {
		if rapid.Bool().Draw(rt, name+" override of "+id) {
			ops = append(ops, fmt.Sprintf("%s: { permission: %s, categories: [%s] }", id, perm("override of "+id), pick("recorded for "+id, "write", "high_risk", "write, high_risk")))
		}
	}
	if len(ops) > 0 {
		svc = append(svc, "ops: { "+strings.Join(ops, ", ")+" }")
	}
	if len(svc) > 0 {
		b.WriteString("  services: { mine: { " + strings.Join(svc, ", ") + " } }\n")
	}
	var rules []string
	for _, id := range []string{"github.issue.create", "github.message.send"} {
		if o := pick("rule on "+id, "", "", "ask", "deny"); o != "" {
			rules = append(rules, fmt.Sprintf("{ id: r-%s, match: { op: { id: [%s] } }, outcome: %s }", strings.ReplaceAll(id, ".", "-"), id, o))
		}
	}
	for _, id := range []string{"github.message.reply", "github.repo.archive", "github.repo.edit"} {
		if o := pick("rule on "+id, "", "", "allow", "ask"); o != "" {
			rules = append(rules, fmt.Sprintf("{ id: r-%s, match: { op: { id: [%s] } }, outcome: %s }", strings.ReplaceAll(id, ".", "-"), id, o))
		}
	}
	if o := pick("exception", "", "", "op: { known: false }", "op: { known: false }, http: { methods: [GET] }", "op: { known: false }, http: { methods: [POST] }"); o != "" {
		rules = append(rules, "{ id: exception, match: { "+o+" }, outcome: allow }")
	}
	if rapid.Bool().Draw(rt, name+" rule on typed calls") {
		rules = append(rules, "{ id: typed, match: { tier: [op], op: { id: [github.repo.delete] } }, outcome: deny }")
	}
	b.WriteString("rules: [" + strings.Join(rules, ", ") + "]\n")
	return b.String()
}

// byName reports whether one of the documents sets op id by name.
func byName(docs []string, id string) bool {
	return slices.ContainsFunc(docs, func(d string) bool {
		return strings.Contains(d, id+": {") || strings.Contains(d, "id: ["+id+"] } }, outcome: allow")
	})
}

// Property: whatever somebody else changes in the permission settings and in rules naming exact actions, a call on mine is
// decided as the stricter of before and after: nothing loosens and every tightening holds, over several changes in a row,
// for typed calls and raw requests, in clean and tainted sessions, at the top level and below: what top_direct let a top
// token do without an ask it still may, and nobody else. An ask that only the person could answer stays theirs.
func TestKeptSettingsAreTheStricterOfBothProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		ops := map[string]OpCategories{core.OpsExplicit: {Own: []string{"github.odd.read"}}}
		for id, o := range keptCalls {
			d := personalDesc("mine", mineID, "personal", o)
			ops[id] = OpCategories{Own: d.Op.Categories()}
		}
		person := rapid.Bool().Draw(rt, "speaks as a person")
		if person {
			ops[core.OpsAsPerson] = OpCategories{}
		}
		ix := (&Store{opts: []Option{WithCovers(keptCovers)}}).withCovered(OpIndex{string(conID("mine")): ops, string(conID("team")): {}})
		con := mine(nil)
		if src := rapid.SampledFrom([]string{"", `{"shortcut": "full-access"}`, `{"shortcut": "approve-writes"}`,
			`{"rules": [{"id": "d", "match": {"op": {"kind": ["write"]}}, "outcome": "ask"}]}`}).Draw(rt, "owner"); src != "" {
			e, err := ParsePersonalEntry([]byte(src))
			if err != nil {
				rt.Fatal(err)
			}
			con.Entry = e
		}
		id := rapid.SampledFrom([]string{"github.issue.get", "github.issue.create", "github.repo.delete", "github.message.send",
			"github.odd.change", "github.odd.read", "github.message.reply", "github.repo.archive", "github.repo.edit"}).Draw(rt, "op")
		call, input := keptCalls[id], "none"
		if id == "github.repo.edit" {
			input = rapid.SampledFrom([]string{"none", "state", "note", "both", "absent"}).Draw(rt, "input")
		}
		raw := rapid.SampledFrom([]string{"", "known", "GET", "POST"}).Draw(rt, "raw")
		taint := rapid.SampledFrom([]core.Taint{core.TaintNone, core.TaintBase, core.TaintHigh}).Draw(rt, "taint")
		sink := rapid.Bool().Draw(rt, "public sink")
		level := rapid.SampledFrom([]core.Level{core.LevelStandard, core.LevelTop}).Draw(rt, "level")
		on := func(d *core.Descriptor) {
			call(d)
			d.Connection.AsPerson, d.Session.Taint, d.Principal.Level = person, taint, level
			d.Op.Explicit = id == "github.odd.read"
			if id == "github.repo.edit" {
				d.Args = editArgs[input]
			}
			if sink {
				d.Op.Flow = []string{"public_sink"}
			}
			switch raw {
			case "known":
				d.Tier, d.HTTP, d.Op.ClassifiedBy = core.TierHTTP, &core.HTTPRef{Method: "POST", Path: "/x"}, manifest.ByOp
			case "GET", "POST":
				d.Tier, d.HTTP, d.Op = core.TierHTTP, &core.HTTPRef{Method: raw, Path: "/x"}, nil
			}
		}
		src := settingsYAML(rt, "v0")
		doc := func(src string) *Document {
			d, err := documentNamed([]byte(src))
			if err != nil {
				rt.Fatalf("%v\n%s", err, src)
			}
			return d
		}
		cur := doc(src)
		trail := []string{src}
		want := decideMine(rt, cur, con, on)
		persons := func(d core.Decision) bool { return d.Outcome == core.OutcomeAsk && !d.Approvers.Reviewers }
		personOnly := persons(want)
		plain := con
		for i := range rapid.IntRange(1, 3).Draw(rt, "changes") {
			src = settingsYAML(rt, fmt.Sprint("v", i+1))
			next := doc(src)
			var e othersEffect
			con, e = withKept(cur, next, con, ix)
			trail = append(trail, src, fmt.Sprintf("kept: %+v", e.keep))
			if len(e.refused) > 0 {
				rt.Fatalf("settings are refused: %v", e.refused)
			}
			for _, r := range e.keep {
				if !isKept(r) || r.Outcome == core.OutcomeAllow {
					rt.Fatalf("a kept rule %+v", r)
				}
			}
			now, got := decideMine(rt, next, plain, on), decideMine(rt, next, con, on)
			// A marked action that nothing reaches is refused although nobody chose that. An ask does reach it, whether of a
			// setting or of a kept rule: then its owner is asked, and only they. A refusal that somebody chose still holds.
			if id == "github.odd.read" {
				undecided := func(d core.Decision) bool { return d.Rules[0] == unmatchedRuleID }
				if undecided(want) && !undecided(now) && now.Outcome == core.OutcomeDeny {
					want = now
				}
				if persons(got) && undecided(want) {
					want, personOnly = got, true
				}
				if persons(got) && undecided(now) {
					now = got
				}
			}
			if now.Outcome.Restrictiveness() > want.Outcome.Restrictiveness() {
				want, personOnly = now, persons(now)
			}
			personOnly = personOnly || now.Outcome == want.Outcome && persons(now)
			// A kept category also holds for an op that covers one of it, where the op's own setting by name had set it aside.
			covering := id == "github.message.reply" || id == "github.repo.archive" || id == "github.repo.edit" && (input != "none" || raw == "known")
			// A wider exception in place of an older one waits for the owner too, so what the older one let run can ask.
			excepted := raw == "POST" && strings.Contains(strings.Join(trail, ""), "id: exception") && got.Outcome == core.OutcomeAsk
			if got.Outcome.Restrictiveness() < want.Outcome.Restrictiveness() || got.Outcome != want.Outcome && (!covering || !byName(trail, id)) && !excepted {
				rt.Fatalf("mine: %s, want %s\n%s", got.Outcome, want.Outcome, strings.Join(trail, "\n"))
			}
			if personOnly && got.Approvers.Reviewers {
				rt.Fatalf("a reviewer may confirm what was the person's\n%s", strings.Join(trail, "\n"))
			}
			cur = next
		}
	})
}

// An ask that is kept leaves the calls top_direct let through as they were: an op of the list, called as the op by a top
// token. Everybody else, a raw request, another op, and an op put on the list by the loosening itself still ask, and in
// the upstream confirmation method, where top_direct is inert, everybody does.
func TestKeptAskLeavesTopDirect(t *testing.T) {
	src := func(direct, risky string) *Document {
		if direct != "" {
			direct = "top_direct: [" + direct + "]"
		}
		return mustDoc(t, "connections: { mine: { "+direct+" }, team: {} }\n"+
			"permissions: { read: allow, write: allow, outward: allow, high_risk: "+risky+" }\n")
	}
	deletion := op("github.repo.delete", "write", 4, "destructive")
	other := op("github.key.delete", "write", 4, "destructive")
	level := func(l core.Level) func(*core.Descriptor) { return func(d *core.Descriptor) { d.Principal.Level = l } }
	raw := func(d *core.Descriptor) {
		d.Tier, d.HTTP, d.Op.ClassifiedBy = core.TierHTTP, &core.HTTPRef{Method: "DELETE", Path: "/x"}, manifest.ByOp
	}
	for name, c := range map[string]struct {
		before, after string // top_direct
		inert         bool
		call          []func(*core.Descriptor)
		want          core.Outcome
	}{
		"a top token":             {"github.repo.delete", "github.repo.delete", false, []func(*core.Descriptor){deletion, level(core.LevelTop)}, core.OutcomeAllow},
		"a standard one":          {"github.repo.delete", "github.repo.delete", false, []func(*core.Descriptor){deletion, level(core.LevelStandard)}, core.OutcomeAsk},
		"a raw request":           {"github.repo.delete", "github.repo.delete", false, []func(*core.Descriptor){deletion, level(core.LevelTop), raw}, core.OutcomeAsk},
		"another op":              {"github.repo.delete", "github.repo.delete", false, []func(*core.Descriptor){other, level(core.LevelTop)}, core.OutcomeAsk},
		"put on the list with it": {"", "github.repo.delete", false, []func(*core.Descriptor){deletion, level(core.LevelTop)}, core.OutcomeAsk},
		"taken off the list":      {"github.repo.delete", "", false, []func(*core.Descriptor){deletion, level(core.LevelTop)}, core.OutcomeAllow},
		"confirmed at a provider": {"github.repo.delete", "github.repo.delete", true, []func(*core.Descriptor){deletion, level(core.LevelTop)}, core.OutcomeAsk},
	} {
		prev, next, con := src(c.before, "ask"), src(c.after, "allow"), mine(nil)
		e := effectOnOthers(prev, next, con, nil, c.inert, testkit.Epoch)
		if len(e.keep) == 0 || len(e.refused) > 0 {
			t.Fatalf("%s: %+v", name, e)
		}
		con.Entry = &PersonalEntry{Rules: e.keep}
		call := func(d *core.Descriptor) {
			for _, o := range c.call {
				o(d)
			}
		}
		if got := decideMine(t, next, con, call).Outcome; got != c.want {
			t.Errorf("%s: %s, want %s; kept %+v", name, got, c.want, e.keep)
		}
	}
}

// What the property above found: an op set by name no longer follows the category of what it covers, and what
// asked the person because it covers a high-risk op still does.
func TestKeptThroughCovers(t *testing.T) {
	src := func(direct, risky, archive string) *Document {
		if direct != "" {
			direct = "top_direct: [" + direct + "]"
		}
		return mustDoc(t, "connections: { mine: { "+direct+" }, team: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: "+risky+", confirm_by: { write: [person, reviewer] }, services: { mine: { "+archive+" } } }\n")
	}
	archive := func(permission string) string {
		return "ops: { github.repo.archive: { permission: " + permission + ", categories: [write] } }"
	}
	ops := map[string]OpCategories{core.OpsExplicit: {}}
	for id, o := range keptCalls {
		ops[id] = OpCategories{Own: personalDesc("mine", mineID, "personal", o).Op.Categories()}
	}
	ix := (&Store{opts: []Option{WithCovers(keptCovers)}}).withCovered(OpIndex{string(conID("mine")): ops, string(conID("team")): {}})
	top := func(d *core.Descriptor) { keptCalls["github.repo.archive"](d); d.Principal.Level = core.LevelTop }
	for name, c := range map[string]struct {
		prev, next *Document
		call       func(*core.Descriptor)
		want       core.Outcome
	}{
		"a covered op's category": {src("", "deny", ""), src("", "deny", archive("allow")), keptCalls["github.repo.archive"], core.OutcomeDeny},
		"an allow rule by name": {src("", "deny", ""), mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: deny }\n"+
			"rules: [{ id: a, match: { op: { id: [github.repo.archive] } }, outcome: allow }]\n"), keptCalls["github.repo.archive"], core.OutcomeDeny},
		"the person's ask of a top token": {src("github.repo.delete", "ask", archive("ask")), src("", "allow", archive("ask")), top, core.OutcomeAsk},
	} {
		before := decideMine(t, c.prev, mine(nil), c.call)
		con, _ := withKept(c.prev, c.next, mine(nil), ix)
		got := decideMine(t, c.next, con, c.call)
		if before.Outcome != c.want || got.Outcome != c.want || got.Approvers.Reviewers {
			t.Errorf("%s: %s before and %s after (reviewers: %v), want %s", name, before.Outcome, got.Outcome, got.Approvers.Reviewers, c.want)
		}
		if loose := decideMine(t, c.next, mine(nil), c.call); loose.Outcome == c.want && !loose.Approvers.Reviewers {
			t.Errorf("%s: nothing would loosen, so the case shows nothing", name)
		}
	}
}

// What is kept through an op covered only with a part of the input holds for the calls that use the part, and for those
// that don't show it. One that doesn't use it stays as it was, and so does the op in the catalog.
func TestKeptThroughCoversWhen(t *testing.T) {
	src := func(risky, edit string) *Document {
		return mustDoc(t, "connections: { mine: {}, team: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: "+risky+
			", services: { mine: { "+edit+" } } }\n")
	}
	ops := map[string]OpCategories{core.OpsExplicit: {}}
	for id, o := range keptCalls {
		ops[id] = OpCategories{Own: personalDesc("mine", mineID, "personal", o).Op.Categories()}
	}
	ix := (&Store{opts: []Option{WithCovers(keptCovers)}}).withCovered(OpIndex{string(conID("mine")): ops, string(conID("team")): {}})
	named := "ops: { github.repo.edit: { permission: allow, categories: [write] } }"
	for _, risky := range []string{"ask", "deny"} {
		prev, next := src(risky, ""), src(risky, named)
		con, e := withKept(prev, next, mine(nil), ix)
		if len(e.keep) != 1 {
			t.Fatalf("%s: keeps %+v", risky, e.keep)
		}
		for input, want := range map[string]core.Outcome{"none": core.OutcomeAllow, "note": core.OutcomeAllow, "state": core.Outcome(risky),
			"both": core.Outcome(risky), "absent": core.Outcome(risky)} {
			call := func(d *core.Descriptor) { keptCalls["github.repo.edit"](d); d.Args = editArgs[input] }
			before, got := decideMine(t, prev, mine(nil), call).Outcome, decideMine(t, next, con, call).Outcome
			if before != want || got != want {
				t.Errorf("%s, %s: %s before and %s after, want %s; kept %+v", risky, input, before, got, want, e.keep)
			}
		}
		raw := func(d *core.Descriptor) {
			keptCalls["github.repo.edit"](d)
			d.Args, d.Tier, d.HTTP, d.Op.ClassifiedBy = editArgs["none"], core.TierHTTP, &core.HTTPRef{Method: "PATCH", Path: "/x"}, manifest.ByOp
		}
		if got := decideMine(t, next, con, raw).Outcome; got != core.Outcome(risky) {
			t.Errorf("%s: a raw request: %s", risky, got)
		}
		p, err := Compile(next, WithCovers(keptCovers))
		if err != nil {
			t.Fatal(err)
		}
		eff, errs := p.WithPersonal([]PersonalConnection{con}, WithCovers(keptCovers))
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		d := personalDesc("mine", mineID, "personal", keptCalls["github.repo.edit"])
		d.Args = map[string]any{}
		if got := Evaluate(eff, d, core.DecisionContext{DryRun: true, Listing: true}).Decision.Outcome; got != core.OutcomeAllow {
			t.Errorf("%s: listed as %s", risky, got)
		}
	}
}

// The condition of a kept rule holds for exactly the calls that reach the covered op: for every pair a shipped connector
// declares, with the arguments the op's own code gives, and where the input doesn't show it.
func TestWhenReachedIsReachedBy(t *testing.T) {
	check := func(name string, o coveredOp, d core.Descriptor) {
		t.Helper()
		prg, err := compileWhen(whenReached(o.when), true, true, nil)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, whenReached(o.when))
		}
		res, spent := prg.eval(newActivation(&d), CostLimitPerDecision)
		if (res != whenFalse) != o.reachedBy(&d) || res == whenOverBudget {
			t.Errorf("%s with %v: the condition says %v (cost %d), the cover %v\n%s", name, d.Args, res, spent, o.reachedBy(&d), whenReached(o.when))
		}
	}
	ix, ops, connectorOf := NewCoverIndex(catalogManifests(t)...), map[string]manifest.Op{}, map[string]string{}
	for _, m := range catalogManifests(t) {
		for _, op := range m.Ops {
			ops[op.ID], connectorOf[op.ID] = op, m.ID
		}
	}
	for _, c := range whenCases {
		for _, o := range ix.Covered(c.op) {
			if len(o.when) == 0 {
				continue
			}
			for _, part := range c.parts {
				for _, v := range slices.Concat(part.reaching, part.other) {
					d := described(t, connectorOf[c.op], ops[c.op], strings.Replace(c.input, "%s", v, 1))
					check(c.op+" "+o.ID, o, d)
					d.Tier = core.TierHTTP
					check(c.op+" "+o.ID+", raw", o, d)
				}
			}
		}
	}
	state := manifest.CoversWhen{Input: "fields.state", Not: []string{"open", `a"\b`}}
	for _, when := range [][]manifest.CoversWhen{{state}, {{Input: "fields.state"}}, {state, {Input: "sick"}}, {{Input: "a.b.c", Not: []string{""}}}} {
		for _, args := range []map[string]any{nil, {}, {"n": 1}, {"fields": nil}, {"fields": "state"}, {"fields": []any{"state"}}, {"fields": 7},
			{"fields": map[string]any{}}, {"fields": map[string]any{"state": "open"}}, {"fields": map[string]any{"state": `a"\b`}},
			{"fields": map[string]any{"state": "shut"}}, {"fields": map[string]any{"state": nil}}, {"fields": map[string]any{"state": 7}},
			{"fields": map[string]any{"state": []any{"open"}}}, {"fields": map[string]any{"state": map[string]any{}}},
			{"fields": map[string]any{"State": "open"}}, {"fields": map[string]any{"ſtate": "open"}}, {"fields": map[string]any{"state": "open"}, "FIELDS": 1},
			{"n": 1, "sick": nil}, {"n": 1, "SICK": 1}, {"n": 1, "ſicK": 1}, {"n": 1, "sick2": 1},
			{"a": map[string]any{"b": map[string]any{"c": ""}}}, {"a": map[string]any{"b": map[string]any{"c": "x"}}}, {"a": map[string]any{"b": 1}},
			{"a": map[string]any{"B": map[string]any{}}}, {"a": map[string]any{"c": "x"}}} {
			d := personalDesc("mine", mineID, "personal", op("github.x.y", "write", 2))
			d.Args = args
			check(fmt.Sprint(when), coveredOp{when: when}, d)
		}
	}
}

// What somebody else may not loosen for mine, and what loosens for it as for everybody.
func TestEffectOnOthers(t *testing.T) {
	const (
		tool    = `tools: { draft_message: "sha256:abababababababababababababababababababababababababababababababab" }`
		pattern = `patterns: [{ id: gh.search, match: { http: { methods: [GET], path: "/search/**" } }, as: read }]`
	)
	services := func(label, body string) string {
		return strings.Replace(personalBase, "permissions: { shortcut: approve-writes }",
			"permissions: { shortcut: approve-writes, services: { "+label+": { "+body+" } } }", 1)
	}
	trusts := func(connectors string) string {
		return strings.Replace(personalBase, "trust:\n", "trust:\n  connectors: "+connectors+"\n", 1)
	}
	for name, c := range map[string]struct {
		next              string
		refused, loosened string
	}{
		"an author by the connection": {next: strings.Replace(personalBase, "[corp.example]", "[corp.example, other.example]", 1), refused: "trust.connections.mine"},
		"an author by the service":    {next: trusts(`{ github: { authors: [a@other.example] } }`), refused: "trust.connectors.github"},
		"the taint switched off":      {next: strings.Replace(personalBase, "mine: { mode: enforce }", "mine: { mode: enforce, taint: off }", 1), refused: "switches taint off"},
		"a pattern":                   {next: services("mine", pattern), refused: "pattern gh.search"},
		"a pinned tool":               {next: services("mine", tool), refused: "tool draft_message"},

		"an author on the shared connections": {next: trusts(`{ github: { shared: { authors: [a@other.example] } } }`)},
		"an author of another service":        {next: trusts(`{ slack: { authors: [a@other.example] } }`)},
		"a pattern on another connection":     {next: services("team", pattern)},
		"a tool on another connection":        {next: services("team", tool)},

		"a content lock":        {next: strings.Replace(personalBase, "  locks:\n    - { connection: mine, never_pass: [otp, auth_link] }\n", "", 1), loosened: "lock"},
		"a rule by kind":        {next: addLine(personalBase, "rules:\n", "  - { id: w, match: { op: { kind: [write] } }, outcome: allow }\n"), loosened: "rule w"},
		"touches for one group": {next: strings.Replace(personalBase, "shortcut: approve-writes }", "shortcut: approve-writes, high_risk_touch: group }", 1), loosened: "high_risk_touch"},
	} {
		e := effectOnOthers(mustDoc(t, personalBase), mustDoc(t, c.next), mine(nil), nil, false, testkit.Epoch)
		if len(e.keep) != 0 {
			t.Errorf("%s: keeps %+v", name, e.keep)
		}
		for what, x := range map[string]struct {
			got  []string
			want string
		}{"refused": {e.refused, c.refused}, "loosened": {e.loosened, c.loosened}} {
			if x.want == "" && len(x.got) != 0 || x.want != "" && !slices.ContainsFunc(x.got, func(r string) bool { return strings.Contains(byLabel(r), x.want) }) {
				t.Errorf("%s: %s %q, want %q", name, what, x.got, x.want)
			}
		}
	}
}

// A marked rule that its owner writes back unchanged keeps the mark; one they change, or write themselves, is theirs, so
// following the workspace again leaves it alone.
func TestOwnersChangeTakesTheMark(t *testing.T) {
	cur := *mustEntry(t, `{"rules": [{"id": "kept-write", "match": {}, "when": "op.risk >= 2", "outcome": "ask"}, {"id": "kept-actions", "match": {"op": {"id": ["a.b"]}}, "outcome": "ask"}]}`)
	next := mustEntry(t, `{"rules": [{"id": "kept-write", "match": {}, "when": "op.risk >= 2", "outcome": "ask"}, {"id": "kept-actions", "match": {"op": {"id": ["a.b"]}}, "outcome": "deny"}, {"id": "kept-mine", "match": {"op": {"id": ["c.d"]}}, "outcome": "deny"}]}`)
	var ids []string
	for _, r := range ownKept(next, cur).Rules {
		ids = append(ids, r.ID)
	}
	if want := []string{"kept-write", "own-actions", "own-mine"}; !slices.Equal(ids, want) {
		t.Fatalf("rules %v, want %v", ids, want)
	}
}

// The ready form for a version that trusts more for a whole service: what it newly trusts moves to the shared
// connections, what the active version trusts stays for all, nothing else changes, and it no longer reaches a personal
// connection.
func TestShareTrust(t *testing.T) {
	prev := mustDoc(t, "connections: { team: {}, mine: {} }\ntrust: { connectors: { github: { orgs: [acme] } } }\n")
	for name, src := range map[string]string{
		"block": "version: 1\n# who\nconnections: { team: {}, mine: {} }\ntrust:\n  connectors:\n    github:\n      orgs: [acme, other] # ours\n      collaborators: true\n    slack:\n      authors: U1\n",
		"flow":  "{version: 1, connections: {team: {}, mine: {}}, trust: {connectors: {github: {orgs: [acme, other], collaborators: true}, slack: {authors: [U1]}}}}",
		"more":  "version: 1\nconnections: { team: {}, mine: {} }\ntrust: { connectors: { github: { orgs: [acme, other], collaborators: true, shared: { orgs: [third] } }, slack: { authors: [U1] } } }\n",
	} {
		out, err := ShareTrust(byID([]byte(src)), prev)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		next, err := documentNamed([]byte(out.Source))
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out.Source)
		}
		g, s := next.Trust.Connectors["github"], next.Trust.Connectors["slack"]
		if !slices.Equal(g.Orgs, List{"acme"}) || g.Collaborators || g.Shared == nil || !g.Shared.Collaborators || !slices.Contains(g.Shared.Orgs, "other") ||
			len(s.Authors) != 0 || s.Shared == nil || !slices.Equal(s.Shared.Authors, List{"U1"}) {
			t.Fatalf("%s:\n%s", name, out.Source)
		}
		if name == "block" && (!strings.Contains(out.Source, "# who") || out.Line == 0) {
			t.Errorf("comments or the line are lost: line %d\n%s", out.Line, out.Source)
		}
		con := mine(nil)
		written, err := documentNamed([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if e := effectOnOthers(prev, written, con, nil, false, testkit.Epoch); len(e.refused) == 0 {
			t.Errorf("%s: the version as written isn't refused", name)
		}
		if e := effectOnOthers(prev, next, con, nil, false, testkit.Epoch); len(e.refused)+len(e.loosened)+len(e.keep) != 0 {
			t.Errorf("%s: the ready form still reaches mine: %+v", name, e)
		}
	}
	same := string(byID([]byte("version: 1\nconnections: { team: {}, mine: {} }\n")))
	if out, err := ShareTrust([]byte(same), prev); err != nil || out.Source != same {
		t.Fatalf("nothing to move: %q %v", out.Source, err)
	}
	if _, err := ShareTrust(byID([]byte("version: 1\nconnections: { team: {} }\ntrust:\n  connectors:\n    github: &g { orgs: [other] }\n    slack: *g\n")), prev); err == nil || !strings.Contains(err.Error(), "anchors") {
		t.Fatal("a shared YAML node is rewritten")
	}
}

// The refusal names the connection; it gives the ready form only when that is the whole way out.
func TestRefusedDetail(t *testing.T) {
	more := map[string]TrustSpec{"google": {Domains: List{"corp.example"}}}
	byService := personalLine(PersonalConnection{ID: "bob-mail"}, "trust.connectors.google.domains adds an entry")
	d := refusedDetail([]string{byService}, more)
	i := strings.Index(d, `{"trust"`)
	if i < 0 || !strings.Contains(d, "bob-mail") || !strings.Contains(d, "--trust-shared") {
		t.Fatal(d)
	}
	var form Document
	if err := json.NewDecoder(strings.NewReader(d[i:])).Decode(&form); err != nil || form.Trust.Connectors["google"].Shared == nil ||
		!slices.Equal(form.Trust.Connectors["google"].Shared.Domains, List{"corp.example"}) {
		t.Fatalf("the form: %v in %s", err, d)
	}
	if d := refusedDetail([]string{byService, personalLine(PersonalConnection{ID: "bob-mail"}, "modes.connections.bob-mail switches taint off")}, more); strings.Contains(d, "--trust-shared") {
		t.Fatalf("offers a form that doesn't cure it: %s", d)
	}
}
