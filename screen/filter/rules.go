package filter

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/detectors"
	"viakelso.com/kelso/screen/items"
)

// rank orders actions by restrictiveness (10 Data rules): drop > withhold > hash > pseudonymize > mask > flag.
func rank(a screen.Action) int {
	switch a {
	case screen.ActionDrop:
		return 6
	case screen.ActionWithhold:
		return 5
	case screen.ActionHash:
		return 4
	case screen.ActionPseudonymize:
		return 3
	case screen.ActionMask:
		return 2
	case screen.ActionFlag:
		return 1
	}
	return 0
}

func unitRank(u screen.Unit) int {
	switch u {
	case screen.UnitItem:
		return 3
	case screen.UnitField:
		return 2
	}
	return 1
}

// protectedKinds may be kept only by admin-written rules; presets can't keep them (10 Data rules).
var protectedKinds = map[string]bool{screen.KindSecret: true, screen.KindOTP: true, screen.KindAuthLink: true,
	screen.ItemAuthMail: true}

// rule is a compiled DataRule.
type rule struct {
	screen.DataRule
	path    *Path
	value   *regexp.Regexp // compiled Value.Regex
	custom  *detectors.Custom
	spec    int
	index   int
	builtin bool
}

// kind returns the finding kind the rule's detector names ("" when it has none).
func (r *rule) kind() string {
	switch {
	case r.Match.Detector == nil:
		return ""
	case r.custom != nil:
		return "custom"
	default:
		return r.Match.Detector.Kind
	}
}

// defaultUnit is span for detectors, item for item classes, field for paths and values.
func (r *rule) unit() screen.Unit {
	if r.Unit != "" {
		return r.Unit
	}
	switch {
	case r.Match.Item != "":
		return screen.UnitItem
	case r.Match.Detector != nil:
		return screen.UnitSpan
	}
	return screen.UnitField
}

func (r *rule) kindOnly() bool { return r.Marker == "kind" }

// inSink reports whether the rule applies to sink ("response" or "log"). The log applies every restricting
// rule whatever its sinks, and a keep rule only when it also applies to the response, so the log never reveals
// what the response removes.
func (r *rule) inSink(sink string) bool {
	if len(r.Sinks) == 0 {
		return true
	}
	if sink == sinkLog {
		return r.Action != screen.ActionKeep || r.listsSink(sinkResponse)
	}
	return r.listsSink(sink)
}

func (r *rule) listsSink(sink string) bool {
	return slices.Contains(r.Sinks, sink)
}

// specificity counts the match conditions; keep applies only from a rule with a narrower match.
func specificity(m screen.Match) int {
	n := 0
	if len(m.Op) > 0 {
		n++
	}
	if m.Path != "" {
		n++
	}
	n += len(m.Scope)
	if len(m.From) > 0 {
		n++
	}
	if m.Value != nil {
		n++
	}
	if m.Item != "" {
		n++
	}
	if m.Detector != nil {
		n++
	}
	if m.MinScore > 0 {
		n++
	}
	if m.Principal != nil {
		for _, l := range [][]string{m.Principal.Kinds, m.Principal.Roles, m.Principal.Apps, m.Principal.Of} {
			if len(l) > 0 {
				n++
			}
		}
	}
	return n
}

var validActions = map[screen.Action]bool{screen.ActionDrop: true, screen.ActionWithhold: true,
	screen.ActionMask: true, screen.ActionFlag: true, screen.ActionKeep: true}

var validUnits = map[screen.Unit]bool{"": true, screen.UnitSpan: true, screen.UnitField: true, screen.UnitItem: true}

// compile checks and compiles one rule.
func compile(d screen.DataRule, index int) (*rule, error) {
	r := &rule{DataRule: d, index: index, spec: specificity(d.Match)}
	name := d.Name
	if name == "" {
		return nil, errors.New("filter: rule without a name")
	}
	if !validActions[d.Action] {
		if d.Action == screen.ActionHash || d.Action == screen.ActionPseudonymize {
			return nil, fmt.Errorf("filter: rule %q: action %q is not available", name, d.Action)
		}
		return nil, fmt.Errorf("filter: rule %q: unknown action %q", name, d.Action)
	}
	if !validUnits[d.Unit] {
		return nil, fmt.Errorf("filter: rule %q: unknown unit %q", name, d.Unit)
	}
	if d.Marker != "" && d.Marker != "full" && d.Marker != "kind" {
		return nil, fmt.Errorf("filter: rule %q: marker must be full or kind", name)
	}
	for _, s := range d.Sinks {
		if s != sinkResponse && s != sinkLog {
			return nil, fmt.Errorf("filter: rule %q: unknown sink %q", name, s)
		}
	}
	if d.TTL != "" {
		if t, err := time.ParseDuration(d.TTL); err != nil || t <= 0 {
			return nil, fmt.Errorf("filter: rule %q: bad ttl", name)
		}
	}
	if d.Match.Path != "" {
		p, err := ParsePath(d.Match.Path)
		if err != nil {
			return nil, fmt.Errorf("filter: rule %q: %w", name, err)
		}
		r.path = &p
	}
	if v := d.Match.Value; v != nil {
		set := 0
		for _, s := range []string{v.Equals, v.Glob, v.Regex} {
			if s != "" {
				set++
			}
		}
		if set != 1 {
			return nil, fmt.Errorf("filter: rule %q: value needs exactly one of equals, glob, regex", name)
		}
		if v.Regex != "" {
			if len(v.Regex) > detectors.MaxCustomPattern {
				return nil, fmt.Errorf("filter: rule %q: value regex too long", name)
			}
			re, err := regexp.Compile(v.Regex)
			if err != nil {
				return nil, fmt.Errorf("filter: rule %q: value regex: %w", name, err)
			}
			r.value = re
		}
	}
	if dm := d.Match.Detector; dm != nil {
		switch {
		case dm.Regex != "":
			c, err := detectors.NewCustom(dm.Name, dm.Regex)
			if err != nil {
				return nil, fmt.Errorf("filter: rule %q: %w", name, err)
			}
			r.custom = &c
		case detectors.Supported(dm.Kind):
		default:
			return nil, fmt.Errorf("filter: rule %q: detector %q is not available in this version", name, dm.Kind)
		}
	}
	if d.Match.Item != "" && d.Match.Item != screen.ItemAuthMail {
		return nil, fmt.Errorf("filter: rule %q: unknown item class %q", name, d.Match.Item)
	}
	if d.Match.MinScore < 0 || d.Match.MinScore > 1 {
		return nil, fmt.Errorf("filter: rule %q: min_score must be in [0, 1]", name)
	}
	return r, nil
}

// ValidateRules checks data rules and locks as the policy loader should before saving them: actions, units,
// markers, sinks, paths, value patterns and detectors available in this version.
func ValidateRules(rules []screen.DataRule, locks []screen.Lock) error {
	var errs []error
	for i, d := range rules {
		if _, err := compile(d, i); err != nil {
			errs = append(errs, err)
		}
	}
	for _, l := range locks {
		if l.Connection == "" {
			errs = append(errs, errors.New("filter: lock without a connection"))
		}
		for _, c := range l.NeverPass {
			if c != screen.KindOTP && c != screen.KindAuthLink && c != screen.ItemAuthMail && c != screen.KindSecret {
				errs = append(errs, fmt.Errorf("filter: lock on %q: unknown class %q", l.Connection, c))
			}
		}
	}
	return errors.Join(errs...)
}

// Glob matches s against a pattern with '*' (any run) and '?' (one rune), ignoring case.
func Glob(pattern, s string) bool {
	return globMatch([]rune(strings.ToLower(pattern)), []rune(strings.ToLower(s)))
}

func globMatch(p, s []rune) bool {
	// iterative wildcard matching with backtracking to the last '*': O(len(p)*len(s)) worst case
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func anyGlob(patterns []string, s string) bool {
	for _, p := range patterns {
		if Glob(p, s) {
			return true
		}
	}
	return false
}

// target is what a rule is matched against.
type target struct {
	path    string              // concrete path ("" for the whole output)
	author  string              // author or sender, raw
	scope   map[string][]string // partition values
	value   any                 // the field value, for value rules
	item    string              // item class of the item, if classified
	kind    string              // finding kind
	label   string              // finding label (custom detector name)
	score   float32             // finding score
	pathSet map[*rule]bool      // rules whose path matches this target
}

// opMatches checks the call-level conditions: op and principal.
func (r *rule) opMatches(op screen.Op) bool {
	if len(r.Match.Op) > 0 && !anyGlob(r.Match.Op, op.ID) {
		return false
	}
	if pm := r.Match.Principal; pm != nil {
		if len(pm.Kinds) > 0 && !anyGlob(pm.Kinds, op.PrincipalKind) {
			return false
		}
		if len(pm.Roles) > 0 {
			ok := op.Of == screen.OfWorkspace && r.Action != screen.ActionKeep
			for _, have := range op.Roles {
				if anyGlob(pm.Roles, have) {
					ok = true
				}
			}
			if !ok {
				return false
			}
		}
		if len(pm.Of) > 0 && !slices.Contains(pm.Of, op.Of) {
			return false
		}
		if len(pm.Apps) > 0 && (op.App == "" || !anyGlob(pm.Apps, op.App)) {
			return false
		}
	}
	return true
}

func fromMatches(globs []string, author string) bool {
	if author == "" {
		return false
	}
	if addr := items.Address(author); addr != "" {
		return anyGlob(globs, addr)
	}
	if strings.ContainsAny(author, "@<>") {
		// Mail-like text that is not exactly one mailbox: the sender is unknown, and the raw text (which the
		// sender wrote) never decides a match.
		return false
	}
	return anyGlob(globs, strings.TrimSpace(author)) // a login or user id
}

// matchesTarget checks the per-target conditions (op and principal are checked once per call).
func (r *rule) matchesTarget(t *target) bool {
	m := r.Match
	if r.path != nil && !t.pathSet[r] {
		return false
	}
	if len(m.Scope) > 0 && !lockScope(m.Scope, t.scope) {
		return false
	}
	if len(m.From) > 0 && !fromMatches(m.From, t.author) {
		return false
	}
	if m.Item != "" && m.Item != t.item {
		return false
	}
	if m.Detector != nil {
		if r.custom != nil {
			if t.kind != "custom" || t.label != r.custom.Name {
				return false
			}
		} else if m.Detector.Kind != t.kind {
			return false
		}
		if m.MinScore > 0 && t.score < float32(m.MinScore) {
			return false
		}
	}
	if m.Value != nil && !r.valueMatches(t.value) {
		return false
	}
	return true
}

func (r *rule) valueMatches(v any) bool {
	s, ok := scalarString(v)
	if !ok {
		return false
	}
	vm := r.Match.Value
	switch {
	case vm.Equals != "":
		return s == vm.Equals
	case vm.Glob != "":
		return Glob(vm.Glob, s)
	case r.value != nil:
		return r.value.MatchString(s)
	}
	return false
}

// decision is the resolved action on one target.
type decision struct {
	action   screen.Action
	unit     screen.Unit
	rule     string
	kindOnly bool
	locked   bool
}

// resolve picks the action for a target from the rules that matched it (10 Data rules): keep rules cancel less
// specific restrictive rules (only admin-written keeps may cancel protected kinds); the most restrictive remaining
// action wins, with the widest unit among its rules. A lock forces drop for its classes whatever the rules say.
func resolve(matched []*rule, protected, locked bool) (decision, bool) {
	ds := resolveAll(matched, protected, locked)
	if len(ds) == 0 {
		return decision{}, false
	}
	return ds[0], true
}

// resolveAll is resolve followed by the decisions of wider units the winner doesn't cover. The winner is picked by
// action first, so without them a more restrictive action on a narrower unit (drop a span) would hide a less
// restrictive one on a wider unit (withhold the item), and raising one rule's action, or adding a rule, could reveal
// more than before. With them, the restrictions of every unit apply: adding a restricting rule, raising a rule's
// action or widening its unit never returns a value the configuration didn't return before (the widening check of
// the policy document relies on it). The first decision is resolve's; the others are ordered from the narrowest unit
// up. Flags at wider units restrict nothing and are not added.
func resolveAll(matched []*rule, protected, locked bool) []decision {
	var keeps, restrictive []*rule
	for _, r := range matched {
		if r.Action == screen.ActionKeep {
			if locked || (protected && !r.AdminOnly) {
				continue
			}
			keeps = append(keeps, r)
			continue
		}
		restrictive = append(restrictive, r)
	}
	var live []*rule
	for _, r := range restrictive {
		if !cancelled(r, keeps) {
			live = append(live, r)
		}
	}
	var best *rule
	for _, r := range live {
		if best == nil || beats(r, best) {
			best = r
		}
	}
	var first decision
	switch {
	case locked:
		first = decision{action: screen.ActionDrop, unit: screen.UnitSpan, rule: "lock", locked: true}
		if best != nil && unitRank(best.unit()) > unitRank(first.unit) && (best.Action == screen.ActionDrop || best.Action == screen.ActionWithhold) {
			first.unit, first.rule, first.kindOnly = best.unit(), best.Name, best.kindOnly()
		}
	case best == nil:
		return nil
	default:
		first = decision{action: best.Action, unit: best.unit(), rule: best.Name, kindOnly: best.kindOnly()}
	}
	out := []decision{first}
	for _, u := range []screen.Unit{screen.UnitField, screen.UnitItem} {
		if unitRank(u) <= unitRank(first.unit) {
			continue
		}
		var w *rule
		for _, r := range live {
			// Inside a lock nothing is masked (a mask's hint would show what the lock drops) or withheld (a withheld
			// value could be released): such a rule's unit still applies, as a drop, the lock's own action. Skipping
			// a wider mask instead would let a lock reveal what the mask hid around the locked value.
			if r.unit() != u || r.Action == screen.ActionFlag {
				continue
			}
			if w == nil || beats(r, w) {
				w = r
			}
		}
		if w != nil {
			d := decision{action: w.Action, unit: u, rule: w.Name, kindOnly: w.kindOnly(), locked: locked}
			if locked {
				d.action = screen.ActionDrop
			}
			out = append(out, d)
		}
	}
	return out
}

// cancelled reports whether one of keeps, the keep rules that matched the same target, cancels the restrictive rule
// r: a keep applies only from a rule with a narrower match.
func cancelled(r *rule, keeps []*rule) bool {
	for _, k := range keeps {
		if k.spec > r.spec {
			return true
		}
	}
	return false
}

// beats orders rules for resolution: a more restrictive action, then a wider unit, then a kind-only marker; the
// first in order wins among equals.
func beats(r, o *rule) bool {
	if rank(r.Action) != rank(o.Action) {
		return rank(r.Action) > rank(o.Action)
	}
	if unitRank(r.unit()) != unitRank(o.unit()) {
		return unitRank(r.unit()) > unitRank(o.unit())
	}
	return r.kindOnly() && !o.kindOnly()
}

// Applies reports whether a data rule's call-level conditions (its op globs and principal) hold for op. The
// output-level conditions (path, value, detector, scope, sender, item class) are matched while screening.
func Applies(r screen.DataRule, op screen.Op) bool {
	return (&rule{DataRule: r}).opMatches(op)
}

// EffectiveUnit returns the unit a data rule acts on: its own, else item for item classes, span for detectors and
// field for paths and values.
func EffectiveUnit(r screen.DataRule) screen.Unit {
	return (&rule{DataRule: r}).unit()
}
