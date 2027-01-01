package policy

// Kept settings (14 Personal connections): what a personal connection keeps when somebody else loosens the workspace.
//
//   - Kept: the permission settings that reach the connection (the categories, "Send as you", who confirms, single
//     actions, requests kelso doesn't recognise, marked actions, tool definitions, the protection against steering) and
//     the rules naming exact op ids.
//     Each former value the change would loosen is written into the owner's entry as a rule that asks or refuses,
//     marked by its id (keptPrefix). The strictest rule wins, so a kept one holds and every later tightening does too.
//   - Refused: more trusted authors, reads that no longer taint, and request patterns or pinned tools, when they reach
//     another person's personal connection. No rule can stand for them: they decide whose text may steer the owner's
//     agent and what a request counts as, which the kept rules themselves rely on.
//   - Loosened: everything else the workspace gave (its other rules, the content rules, files, the mode).

import (
	"cmp"
	"context"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// keptPrefix marks a rule of an owner's entry that a loosening by somebody else wrote. The database lets anyone but the
// owner add only rules marked so (migration 0033), and a rule the owner changes loses it (ownKept).
const keptPrefix = "kept-"

func isKept(r Rule) bool { return strings.HasPrefix(r.ID, keptPrefix) }

// keptInput names the kept rules that hold only for calls using a part of the input (whenReached).
const keptInput = "input"

// forInput reports whether r is one of them. Like the cover it stands for, it says nothing before a call has an input
// (DecisionContext.Listing).
func (c *compiledRule) forInput() bool {
	return strings.HasPrefix(c.src.ID, ownerPrefix+keptPrefix+keptInput)
}

func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// ruleSet collects the rules to keep: those neither existing nor an earlier one already covers.
type ruleSet struct {
	have  []Rule
	added []Rule
	since string
}

func (s *ruleSet) add(name, why string, r Rule) {
	all := append(slices.Clone(s.have), s.added...)
	if holds(all, "", r) {
		return
	}
	s.put(name, why, r)
}

// stand adds rule r, which matches no call and stands for a strict value (reachOf), unless a rule that does is there: one that
// only looks the same, as its owner changed it (ownKept), stands for nothing.
func (s *ruleSet) stand(name, why string, r Rule) {
	if !slices.ContainsFunc(s.have, func(o Rule) bool { return strings.HasPrefix(o.ID, keptPrefix+name) }) {
		s.put(name, why, r)
	}
}

func (s *ruleSet) put(name, why string, r Rule) {
	r.ID = uniqueRuleID(keptPrefix+name, append(slices.Clone(s.have), s.added...))
	r.Reason = why
	if tail := " (kept since " + s.since + ", when somebody else loosened the workspace)"; len(why)+len(tail) <= maxStringBytes {
		r.Reason += tail
	}
	s.added = append(s.added, r)
}

// holds reports whether one of rules asks or refuses at least what r does, for the same calls.
func holds(rules []Rule, scope string, r Rule) bool {
	return heldBy(effectiveRules(&Document{Rules: rules}), scope, r)
}

func heldBy(rules []effRule, scope string, r Rule) bool {
	e := effectiveRules(&Document{Rules: []Rule{r}})[0]
	key := matcherKey(scope, r)
	return slices.ContainsFunc(rules, func(o effRule) bool { return o.matcherKey == key && atLeastAsStrict(o, e) })
}

// permValue is what the permission settings answer: the permission and, for an ask, whether a reviewer agent may
// confirm it.
type permValue struct {
	outcome   core.Outcome
	reviewers bool
}

// looserThan reports whether v lets through what o didn't, or lets a reviewer confirm what o left to the person.
func (v permValue) looserThan(o permValue) bool {
	if a, b := v.outcome.Restrictiveness(), o.outcome.Restrictiveness(); a != b {
		return a < b
	}
	return v.outcome == core.OutcomeAsk && v.reviewers && !o.reviewers
}

func (v permValue) rule(m Match, when string) Rule {
	r := Rule{Match: m, When: when, Outcome: v.outcome}
	if v.outcome == core.OutcomeAsk && v.reviewers {
		r.Approvers = &Approvers{Reviewers: true}
	}
	return r
}

// settingsOf are d's permission settings as they reach connection label.
type settingsOf struct {
	p      *Permissions
	label  string
	person bool // the connection speaks as a person (ConnectionRef.AsPerson)
	d      *Document
	ix     OpIndex
}

func newSettingsOf(d *Document, label string, ix OpIndex) settingsOf {
	p := d.Permissions
	if p == nil {
		p = defaultPermissions()
	}
	return settingsOf{p: p, label: label, person: ix.speaksAsPerson(label), d: d, ix: ix}
}

func (s settingsOf) category(c string) permValue {
	v := permValue{outcome: s.p.effective(s.label, c)}
	v.reviewers = s.p.confirmBy(s.label).reviewer(c)
	if c == manifest.CategoryOutward && s.person {
		v.reviewers = false
		if o := s.p.sendAsYou(s.label); o.Restrictiveness() > v.outcome.Restrictiveness() {
			v.outcome = o
		}
	}
	return v
}

// op is what the settings answer for op id, which is in cats now (permissionRule), without what it covers.
func (s settingsOf) op(id string, cats []string) permValue {
	v, _ := s.decide(id, cats)
	return v
}

// decide is op, and whether the action's own setting decides.
func (s settingsOf) decide(id string, cats []string) (v permValue, set bool) {
	v = permValue{outcome: core.OutcomeAllow, reviewers: true}
	for _, c := range cats {
		x := s.category(c)
		if x.outcome.Restrictiveness() > v.outcome.Restrictiveness() {
			v.outcome = x.outcome
		}
		v.reviewers = v.reviewers && x.reviewers
	}
	explicit := s.ix.explicit(s.label, id) && s.p.marked(s.label) != MarkedFollow
	if id == core.OpBrowserOpen().ID && v.outcome == core.OutcomeAllow {
		v.outcome, explicit = s.p.openBrowser(s.label), false
	}
	if ov, ok := s.p.Services[s.label].Ops[id]; ok && (ov.Permission.Restrictiveness() >= v.outcome.Restrictiveness() || subsetOf(cats, ov.Categories)) {
		v.outcome, explicit, set = ov.Permission, false, true
	}
	if v.outcome == core.OutcomeAllow && explicit {
		v.outcome = unmatched(s.d) // a category's allow doesn't reach it
	}
	return v, set
}

// allowed are the allow rules by op id that set the op by name for c (compiledRule.allowsByName).
func allowed(d *Document, c PersonalConnection) map[string][]Rule {
	out := map[string][]Rule{}
	for _, r := range slices.Concat(d.Rules, d.Connections[c.key()].Rules) {
		if r.Outcome == core.OutcomeAllow && !r.limited && r.Match.Op != nil {
			for _, id := range r.Match.Op.ID {
				out[id] = append(out[id], r)
			}
		}
	}
	return out
}

// setAside is what was's settings said, through the ops that op id covers, about a call that is sets by name: then a
// covered op's category no longer counts, only its own setting (07 Covered ops, Set by name). The keys are the calls it
// said that about: a condition (whenReached), empty for every call. A covered op that loosens itself is not in it: what is
// kept for that one reaches the call as well. before and after are the op's allow rules.
func setAside(was, is settingsOf, id string, cats []string, before, after []Rule) map[string]permValue {
	_, setBefore := was.decide(id, cats)
	now, setAfter := is.decide(id, cats)
	for _, r := range before { // one without a condition sets every call
		setBefore = setBefore || r.When == "" && sameJSONAny(r.Match, Match{Op: &OpMatch{ID: r.Match.Op.ID}})
	}
	added := slices.ContainsFunc(after, func(r Rule) bool {
		return !slices.ContainsFunc(before, func(o Rule) bool { return sameJSONAny(o, r) })
	})
	becomes := !setBefore && (setAfter || added)
	maySet := setAfter || len(after) > 0
	own := was.op(id, cats)
	out := map[string]permValue{}
	for _, o := range was.ix[was.label][id].covers {
		when := whenReached(o.when)
		v, had := out[when]
		if !had {
			v = permValue{outcome: core.OutcomeAllow, reviewers: true}
		}
		_, namedBefore := was.p.Services[was.label].Ops[o.ID]
		_, namedAfter := is.p.Services[is.label].Ops[o.ID]
		x := was.op(o.ID, o.Categories())
		// Set by name, a call still asked the person because it covers a high-risk op (evaluated.person), a top token's
		// too. What is kept for the covered op leaves out the calls of its top_direct, so this is kept on the call's op.
		if (setBefore || len(before) > 0) && !namedBefore && own.outcome == core.OutcomeAsk && x.outcome != core.OutcomeAllow &&
			slices.Contains(o.Categories(), manifest.CategoryHighRisk) && slices.Contains(was.d.Connections[was.label].TopDirect, o.ID) &&
			(namedAfter || !maySet || is.op(o.ID, o.Categories()).outcome == core.OutcomeAllow) {
			v.reviewers = false
			if v.outcome == core.OutcomeAllow {
				v.outcome = core.OutcomeAsk
			}
			out[when] = v
		}
		if namedAfter || !becomes && (!namedBefore || !maySet) {
			continue
		}
		if x.outcome == core.OutcomeAllow || !now.looserThan(x) {
			continue
		}
		if x.outcome.Restrictiveness() > v.outcome.Restrictiveness() {
			v.outcome = x.outcome
		}
		v.reviewers = v.reviewers && x.reviewers
		out[when] = v
	}
	return out
}

// whenReached is coveredOp.reachedBy as a condition of a rule on the op that covers: the calls that use one of the parts.
// Empty: every call. What it can't evaluate counts as used, as a rule that asks or refuses then holds.
func whenReached(when []manifest.CoversWhen) string {
	if len(when) == 0 {
		return ""
	}
	var uses []string
	for _, w := range when {
		uses = append(uses, whenUses("args", strings.Split(w.Input, "."), w.Not))
	}
	slices.Sort(uses)
	out := `tier != "` + string(core.TierOp) + `" || size(args) == 0 || ` + strings.Join(slices.Compact(uses), " || ")
	if len(out) > MaxWhenBytes {
		return "" // too much to say: it holds for every call
	}
	return out
}

// whenUses is usesInput as a condition: in is the expression of the object that the path starts in. (?i) compares names as
// strings.EqualFold does.
func whenUses(in string, path, not []string) string {
	name := strconv.Quote(path[0])
	there, next := name+" in "+in, in+"["+name+"]"
	if len(path) > 1 {
		there += " && (type(" + next + ") != map || " + whenUses(next, path[1:], not) + ")"
	} else if len(not) > 0 {
		quoted := make([]string, len(not))
		for i, n := range not {
			quoted[i] = strconv.Quote(n)
		}
		there += " && !(" + next + " in [" + strings.Join(quoted, ", ") + "])"
	}
	return in + ".exists(k, k != " + name + " && k.matches(" + strconv.Quote("(?i)^"+regexp.QuoteMeta(path[0])+"$") + ")) || " + there
}

// The conditions of the kept rules, over the op as the engine normalises it (normaliseDescriptor): an unknown read is
// of kind raw and risk 1. They say what manifest.OpCategories computes.
const (
	whenReads   = `(op.kind == "read" || (op.kind == "raw" && op.risk == 1))`
	whenPlain   = `(` + whenReads + ` && op.risk == 1 && size(op.effects) == 0)`
	whenAnyKind = `(!op.known || op.effects.exists(e, !(e in ["outward", "destructive", "irreversible", "security", "money", "cost"])))`
	whenRisky   = `(op.risk < 1 || op.risk >= 4 || op.effects.exists(e, e in ["destructive", "irreversible", "security", "money", "cost"]))`
	whenOutward = `((op.risk >= 3 && "outward" in op.effects) || (op.risk == 3 && !` + whenRisky + `))`
)

var whenCategory = map[string]string{
	manifest.CategoryRead:     whenReads,
	manifest.CategoryWrite:    `!` + whenPlain + ` && (` + whenAnyKind + ` || !(` + whenRisky + ` || ` + whenOutward + `))`,
	manifest.CategoryOutward:  `!` + whenPlain + ` && (` + whenAnyKind + ` || ` + whenOutward + `)`,
	manifest.CategoryHighRisk: `!` + whenPlain + ` && (` + whenAnyKind + ` || ` + whenRisky + `)`,
}

// asking is condition when for a rule that keeps an ask of the settings: without the calls that d's top_direct let a top
// token make although the settings asked (Evaluate, the one relaxation), so that these stay as they are. In the upstream
// confirmation method (inert) there are none. A rule of an entry would end the relaxation for them.
func asking(when string, d *Document, label string, inert bool) string {
	ops := d.Connections[label].TopDirect
	if inert || len(ops) == 0 {
		return when
	}
	quoted := make([]string, len(ops))
	for i, id := range ops {
		quoted[i] = `"` + id + `"`
	}
	slices.Sort(quoted)
	direct := `!(principal.level == "` + string(core.LevelTop) + `" && tier == "` + string(core.TierOp) + `" && action == "` + string(core.ActionCall) +
		`" && op.id in [` + strings.Join(quoted, ", ") + `] && (` + whenCategory[manifest.CategoryHighRisk] + `))`
	with := direct
	if when != "" {
		with = "(" + when + ") && " + direct
	}
	if len(with) > MaxWhenBytes {
		return when // too long a list to name: they ask like everybody else, rather than stop the change
	}
	return with
}

// keptRules are the rules that hold c to what prev's settings and exact-op rules said where next is looser: both as they
// reach c with its owner's entry (mergePersonal). inert: top_direct is inert (asking).
func keptRules(prev, next *Document, c PersonalConnection, ix OpIndex, inert bool, now time.Time) (rules []Rule, copied []string) {
	set := &ruleSet{since: now.UTC().Format(time.DateOnly)}
	if c.Entry != nil {
		set.have = c.Entry.Rules
	}
	was, is := newSettingsOf(prev, c.key(), ix), newSettingsOf(next, c.key(), ix)
	if was.p.marked(c.key()) != MarkedFollow && is.p.marked(c.key()) == MarkedFollow {
		set.stand(keptMarked, "marked actions needed a choice of their own", Rule{When: "false", Outcome: core.OutcomeDeny})
		is.p = is.p.withMarked(c.key(), MarkedOwnChoice) // so nothing more has to be kept for them below
	}
	if was.p.toolDefinitions(c.key()) != ToolDefinitionsAny && is.p.toolDefinitions(c.key()) == ToolDefinitionsAny {
		set.stand(keptTools, "tools ran only on the definition the owner pinned",
			Rule{Match: Match{Tier: List{string(core.TierMCP)}}, When: "false", Outcome: core.OutcomeDeny})
	}
	if was.p.sensitive(c.key()) != SensitiveMark && is.p.sensitive(c.key()) == SensitiveMark {
		set.stand(keptHold, "sign-in codes, links and keys were held back", Rule{When: "false", Outcome: core.OutcomeDeny})
	}

	pd, nd := projectOnto(prev, c), projectOnto(next, c)
	before, after := allowed(pd, c), allowed(nd, c)

	// Single actions first: a category's rule leaves out those that were looser than it.
	ops := ix[c.key()]
	ids := map[string][]string{}
	if c.Connector == core.ConnectorBrowser {
		ids[core.OpBrowserOpen().ID] = []string{manifest.CategoryHighRisk}
	}
	for _, s := range []settingsOf{was, is} {
		for id, ov := range s.p.Services[c.key()].Ops {
			ids[id] = ov.Categories
		}
		for _, id := range s.d.Connections[c.key()].TopDirect {
			ids[id] = manifest.Categories
		}
	}
	for id := range after {
		ids[id] = manifest.Categories
	}
	for id := range ids {
		if cats, ok := ops[id]; ok {
			ids[id] = cats.Own
		} else if len(ids[id]) == 0 {
			ids[id] = manifest.Categories
		}
	}
	type kind struct {
		permValue
		covered bool   // through what the ops cover: top_direct on the op itself didn't lift that
		when    string // for which calls (whenReached)
	}
	single := map[kind][]string{}
	keepOp := func(id string, k kind) {
		k.reviewers = k.outcome == core.OutcomeAsk && k.reviewers
		single[k] = append(single[k], id)
	}
	for id, cats := range ids {
		for when, v := range setAside(was, is, id, cats, before[id], after[id]) {
			keepOp(id, kind{v, true, when})
		}
		v := was.op(id, cats)
		direct := v.outcome == core.OutcomeAsk && !slices.Contains(prev.Connections[c.key()].TopDirect, id) &&
			slices.Contains(next.Connections[c.key()].TopDirect, id)
		if direct || is.op(id, cats).looserThan(v) {
			keepOp(id, kind{v, false, ""})
		}
	}
	kinds := slices.SortedFunc(maps.Keys(single), func(a, b kind) int { // the strictest first
		return cmp.Or(b.outcome.Restrictiveness()-a.outcome.Restrictiveness(), boolOrder(a.reviewers, b.reviewers),
			boolOrder(a.covered, b.covered), strings.Compare(a.when, b.when))
	})
	for _, k := range kinds {
		slices.Sort(single[k])
		name, when := "actions", k.when
		if when != "" {
			name = keptInput
		} else if k.outcome == core.OutcomeAsk && !k.covered {
			when = asking("", prev, c.key(), inert)
		}
		set.add(name, "single actions were "+permissionName(k.outcome), k.rule(Match{Op: &OpMatch{ID: single[k]}}, when))
	}
	for _, cat := range manifest.Categories {
		v := was.category(cat)
		if !is.category(cat).looserThan(v) {
			continue
		}
		var but []string
		for id := range was.p.Services[c.key()].Ops {
			if was.op(id, ids[id]).looserThan(v) {
				but = append(but, `"`+id+`"`)
			}
		}
		when := whenCategory[cat]
		if len(but) > 0 {
			slices.Sort(but)
			when = "(" + when + ") && !(op.id in [" + strings.Join(but, ", ") + "])"
		}
		if v.outcome == core.OutcomeAsk {
			when = asking(when, prev, c.key(), inert)
		}
		set.add(strings.ReplaceAll(cat, "_", "-"), categoryName(cat)+" was "+permissionName(v.outcome), v.rule(Match{}, when))
	}

	if a, b := was.p.unknown(c.key()), is.p.unknown(c.key()); unknownLooseness(b) > unknownLooseness(a) {
		switch a {
		case UnknownDeny:
			set.add("unknown", "requests kelso doesn't recognise were Forbidden", Rule{When: "!op.known", Outcome: core.OutcomeDeny})
		case UnknownReads:
			set.add("unknown", "changes kelso doesn't recognise were Forbidden", Rule{When: "!op.known && !" + whenReads, Outcome: core.OutcomeDeny})
		default:
			set.add("unknown", "changes kelso doesn't recognise asked", Rule{When: "!op.known && !" + whenReads, Outcome: core.OutcomeAsk})
		}
	}
	// Changes kelso doesn't recognise ask where an action is stricter (mayBeStricter). An exception the workspace makes now
	// waits for the owner, unless one that holds here already allows as much; which calls ask is decided at each call, so
	// older exceptions go on as they were.
	if was.p.unknown(c.key()) == UnknownAllow && is.p.unknown(c.key()) == UnknownAllow && namesOps(pd, c.key()) {
		waits := func(r Rule) bool { return slices.ContainsFunc(set.have, func(k Rule) bool { return k.setsAside(&r) }) }
		old := slices.DeleteFunc(workspaceRules(pd), func(o Rule) bool { return !o.allowsUnknown() || waits(o) })
		for _, r := range workspaceRules(nd) {
			if r.allowsUnknown() && !waits(r) && !slices.ContainsFunc(old, func(o Rule) bool { return noWider(r, o) }) {
				set.put(keptException, "the workspace added or widened an exception for changes kelso doesn't recognise, and single actions are stricter here", exceptionKept(r))
			}
		}
	}
	if was.p.steering(c.key()) != SteeringOff && is.p.steering(c.key()) == SteeringOff { // taintGate, as rules
		tainted := List{string(core.TaintBase), string(core.TaintHigh)}
		const why = "the protection against steering was on"
		set.add("steering", why, Rule{Match: Match{Session: &SessionMatch{Taint: tainted},
			Tier: List{string(core.TierGraphQL), string(core.TierHTTP), string(core.TierMCP)}}, When: "!" + whenReads, Outcome: core.OutcomeDeny})
		set.add("steering", why, Rule{Match: Match{Session: &SessionMatch{Taint: tainted}}, When: `"public_sink" in op.flow`, Outcome: core.OutcomeAsk})
		set.add("steering", why, Rule{Match: Match{Session: &SessionMatch{Taint: List{string(core.TaintHigh)}}}, When: "!" + whenReads, Outcome: core.OutcomeAsk})
	}

	// Rules of the workspace that name exact op ids.
	left := effectiveRules(nd)
	keep := func(scope, prefix string, r Rule) {
		if r.Outcome == core.OutcomeAllow || strings.HasPrefix(r.ID, ownerPrefix) || !namesExactOps(r.Match) || heldBy(left, scope, r) {
			return
		}
		why := r.Reason
		if why == "" {
			why = "rule " + r.ID
		}
		copied = append(copied, prefix+r.ID)
		r.Match.Connection = nil
		set.add("rule-"+r.ID, why, r)
	}
	for _, r := range pd.Rules {
		keep("", "", r)
	}
	for _, r := range pd.Connections[c.key()].Rules {
		keep(c.key(), "connections."+c.key()+".", r)
	}
	return set.added, copied
}

// workspaceRules are d's rules that reach connection label's calls, without its owner's.
func workspaceRules(d *Document) []Rule {
	out := slices.Clone(d.Rules)
	for _, cp := range d.Connections { // d is projected onto one connection
		out = append(out, cp.Rules...)
	}
	return slices.DeleteFunc(out, func(r Rule) bool { return strings.HasPrefix(r.ID, ownerPrefix) })
}

// noWider reports whether allow rule n lets through nothing on a connection that o, which reaches it too, doesn't. It may miss
// one that isn't wider: only a matcher that o doesn't have, and a shorter list of the same names, paths or methods, count as
// narrower.
func noWider(n, o Rule) bool {
	if o.When != "" && n.When != o.When {
		return false
	}
	shorter := func(n, o List) bool {
		return len(o) == 0 || len(n) > 0 && !slices.ContainsFunc(n, func(x string) bool { return !slices.Contains(o, x) })
	}
	a, b := n.Match, o.Match
	if !shorter(a.Tier, b.Tier) || !shorter(a.Action, b.Action) ||
		b.HTTP != nil && (a.HTTP == nil || !shorter(a.HTTP.Methods, b.HTTP.Methods) || !shorter(a.HTTP.Path, b.HTTP.Path)) ||
		b.GraphQL != nil && (a.GraphQL == nil || !shorter(a.GraphQL.Type, b.GraphQL.Type) || !shorter(a.GraphQL.Roots, b.GraphQL.Roots)) ||
		b.MCP != nil && (a.MCP == nil || !shorter(a.MCP.Server, b.MCP.Server) || !shorter(a.MCP.Tool, b.MCP.Tool)) {
		return false
	}
	return sameJSONAny(a.Op, b.Op) && (b.Principal == nil || sameJSONAny(a.Principal, b.Principal)) &&
		(b.Session == nil || sameJSONAny(a.Session, b.Session)) && (len(b.Targets) == 0 || sameJSONAny(a.Targets, b.Targets)) &&
		(len(b.Args) == 0 || sameJSONAny(a.Args, b.Args)) && (b.File == nil || sameJSONAny(a.File, b.File))
}

func namesOps(d *Document, label string) bool {
	return d.Permissions != nil && slices.ContainsFunc(slices.Collect(maps.Values(d.Permissions.Services[label].Ops)), OpPermission.strict) ||
		slices.ContainsFunc(workspaceRules(d), func(r Rule) bool { return r.namesOps() })
}

func namesExactOps(m Match) bool {
	return m.Op != nil && len(m.Op.ID) > 0 && !slices.ContainsFunc(m.Op.ID, func(id string) bool { return strings.ContainsAny(id, "*?[") })
}

// othersEffect is what a change by somebody else does to personal connection c.
type othersEffect struct {
	keep     []Rule   // what its owner's entry gets
	refused  []string // why the change can't be made
	loosened []string // what loosens for it as for everybody
}

// effectOnOthers works out othersEffect for next in place of prev. A connection that next has no entry for is stopped by
// it; what it had is kept all the same, as a later version can write an empty entry back.
func effectOnOthers(prev, next *Document, c PersonalConnection, ix OpIndex, inert bool, now time.Time) othersEffect {
	pe, ne := personalPair(prev, next, c)
	var e othersEffect
	var copied []string
	e.keep, copied = keptRules(pe, ne, c, ix, inert, now)
	pp, np := projectOnto(pe, c), projectOnto(ne, c)
	e.refused = append(e.refused, trustWidening(pp.Trust, np.Trust)...)
	e.refused = append(e.refused, classificationReasons(pp.Permissions, np.Permissions, true, c.key())...)
	if k := c.key(); taintSwitch(pp, k) && !taintSwitch(np, k) {
		e.refused = append(e.refused, "modes.connections."+k+" switches taint off")
	}
	for _, r := range personalReasons(pe, ne, ix, c) {
		if slices.Contains(e.refused, r) || strings.HasPrefix(r, "permissions") && !strings.HasPrefix(r, "permissions.high_risk_touch") ||
			strings.HasSuffix(r, ".top_direct adds an op") ||
			slices.ContainsFunc(copied, func(id string) bool { return strings.HasPrefix(r, "restriction "+id+" (") }) {
			continue
		}
		e.loosened = append(e.loosened, r)
	}
	return e
}

func taintSwitch(d *Document, key string) bool {
	return d.Modes == nil || taintOn(d.Modes.Connections[key].Taint)
}

// personalPair is prev and next with c's entry applied, each with a connection entry for c.
func personalPair(prev, next *Document, c PersonalConnection) (pe, ne *Document) {
	with := func(d *Document) *Document {
		if _, ok := d.Connections[c.key()]; !ok {
			d = withEntry(d, c.ID, ConnectionPolicy{}, nil)
		}
		return mergePersonal(d, []PersonalConnection{c})
	}
	return with(prev), with(next)
}

// ownKept is e as its owner wrote it over cur: a marked rule that isn't exactly one cur has is the owner's own, so it
// loses the mark.
func ownKept(e *PersonalEntry, cur PersonalEntry) *PersonalEntry {
	out := *e
	out.Rules = slices.Clone(e.Rules)
	for i, r := range out.Rules {
		if isKept(r) && !slices.ContainsFunc(cur.Rules, func(o Rule) bool { return sameJSONAny(o, r) }) {
			out.Rules[i].ID = uniqueRuleID("own-"+strings.TrimPrefix(r.ID, keptPrefix), out.Rules)
		}
	}
	return &out
}

// personalLine is one reason a version widens a personal connection, as views, change sets and step-up screens list
// it. It holds the connection's id, so that what an owner confirmed for one connection never covers another that got its
// name.
func personalLine(c PersonalConnection, reason string) string {
	return personalPrefix + string(c.ID) + ": " + reason
}

const personalPrefix = "personal connection "

// WithPersonalNote adds to reasons, a change's as somebody confirms them who isn't known yet, for whom the personal
// connections among them loosen.
func WithPersonalNote(reasons []string) []string {
	if !slices.ContainsFunc(reasons, func(r string) bool { return strings.HasPrefix(r, personalPrefix) }) {
		return reasons
	}
	return append(slices.Clone(reasons), "a personal connection follows only if its owner is the one who confirms or opened the "+
		"setup mode; otherwise it keeps its permission settings")
}

// personalLines are the lines of c for next in place of prev: why it widens c. None when it doesn't.
func personalLines(prev, next *Document, ix OpIndex, c PersonalConnection) []string {
	reasons := PersonalWidening(prev, next, ix, []PersonalConnection{c})[c.ID]
	for i, r := range reasons {
		reasons[i] = personalLine(c, r)
	}
	return reasons
}

// ownedBy reports whether the person behind ctx's request owns c.
func ownedBy(ctx context.Context, c PersonalConnection) bool {
	p, ok := core.PrincipalFrom(ctx)
	return ok && c.Owner != "" && string(p.Root()) == string(c.Owner)
}
