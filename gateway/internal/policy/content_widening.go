package policy

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/screen"
)

// Classify classifies activating next in place of prev (07 Policy lifecycle; 10 Data rules): Widening when next
// could let through something prev did not, with the reasons (rule ids, rule names, connection labels and section
// names, never values). Activating a widening change needs step-up. A nil prev (no active version yet) is a
// widening. See WideningReasons.
func Classify(prev, next *Document) Change {
	r := WideningReasons(prev, next)
	return Change{Widening: len(r) > 0, Reasons: r}
}

// contentWideningReasons is the structured diff of the content sections: masking (data rules and locks), trust and
// modes. It is sound and conservative: only changes provably narrowing pass, namely
//
//   - adding a drop, withhold or mask rule;
//   - removing a keep or flag rule (a keep turned restrictive too);
//   - keeping a rule's name and match while raising its action (keep < flag < mask < withhold < drop, by the content
//     filter's order: drop > withhold > mask > flag), widening its unit, showing less in its marker (full to kind),
//     applying it to more sinks or shortening a withhold's ttl;
//   - adding a lock, a class to a lock's never_pass, or (by replacing it) a lock of the same connection with every
//     scope value "*";
//   - removing trusted authors, domains or orgs, or a trust flag;
//   - moving a mode towards enforce (permissive < audit < enforce), or switching taint on.
//
// Anything else is a widening: removing a restricting rule or a lock, adding a keep or flag rule, moving an action
// down, narrowing a unit, a sink set or a match, adding a trusted author, domain, org or flag, moving a mode from
// enforce towards audit or permissive, switching taint off, and any change to masking.profiles or masking.assign
// (stored, not interpreted). The content filter makes this sound: its resolution applies the restriction of every
// unit (filter.resolveAll), so adding a restricting rule or raising one never returns a value the old configuration
// didn't return (property-tested on a corpus).
func contentWideningReasons(prev, next *Document) []string {
	var out []string
	out = append(out, maskingWidening(prev.Masking, next.Masking)...)
	out = append(out, trustWidening(prev.Trust, next.Trust)...)
	out = append(out, modesWidening(prev.Modes, next.Modes)...)
	return out
}

func maskingWidening(prev, next *Masking) []string {
	var pm, nm Masking
	if prev != nil {
		pm = *prev
	}
	if next != nil {
		nm = *next
	}
	var out []string
	if !sameJSONAny(pm.Profiles, nm.Profiles) {
		out = append(out, "masking.profiles changed")
	}
	if !sameJSONAny(pm.Assign, nm.Assign) {
		out = append(out, "masking.assign changed")
	}
	newBy := map[string]DataRule{}
	for _, r := range nm.Rules {
		newBy[r.Name] = r
	}
	oldBy := map[string]DataRule{}
	for _, o := range pm.Rules {
		oldBy[o.Name] = o
		n, ok := newBy[o.Name]
		if !ok || !sameMatch(o, n) {
			if o.Action != ActionKeep && o.Action != ActionFlag {
				out = append(out, "masking rule "+o.Name+" ("+string(o.Action)+") was removed or its match changed")
			}
			continue
		}
		if why := ruleWidens(o, n); why != "" {
			out = append(out, "masking rule "+o.Name+": "+why)
		}
	}
	for _, n := range nm.Rules {
		if o, ok := oldBy[n.Name]; ok && sameMatch(o, n) {
			continue
		}
		if n.Action == ActionKeep || n.Action == ActionFlag {
			out = append(out, "masking rule "+n.Name+" ("+string(n.Action)+") is new or its match changed")
		}
	}
	// Every old lock must be covered by a new lock of the same connection: the same or more classes, and a scope at
	// least as wide (the same partitions with the same globs, or "*").
	for _, o := range uncoveredLocks(pm.Locks, nm.Locks) {
		out = append(out, lockReason(o, nm.Locks))
	}
	return out
}

// uncoveredLocks lists the locks of prev that no lock of next covers (removed or narrowed).
func uncoveredLocks(prev, next []Lock) []Lock {
	var out []Lock
	for _, o := range prev {
		if !slices.ContainsFunc(next, func(n Lock) bool { return lockCovers(n, o) }) {
			out = append(out, o)
		}
	}
	return out
}

// neverPassWords names the never-pass classes of a lock in plain words.
var neverPassWords = map[string]string{"auth_mail": "sign-in mail", "auth_link": "sign-in links", "otp": "one-time codes"}

// lockReason says in one line what goes with a lock of prev that next doesn't cover: what it kept from agents
// that no lock of its connection keeps now (all of it when the lock is removed), and, for a removed lock, that its
// connection's binary files lose the lock's default of asking (said once here, rather than as one files line per
// connection the files sections name).
func lockReason(o Lock, next []Lock) string {
	var kept []string
	removed := true
	for _, n := range next {
		if n.Connection == o.Connection {
			removed = false
			kept = append(kept, n.NeverPass...)
		}
	}
	var lost []string
	for _, c := range o.NeverPass {
		if removed || !slices.Contains(kept, c) {
			if w, ok := neverPassWords[c]; ok {
				c = w
			}
			lost = append(lost, c)
		}
	}
	if removed {
		return "the lock of connection " + o.Connection + " is removed: " + andList(lost) + " may reach agents, " +
			"and its binary files no longer need approval by default"
	}
	if len(lost) > 0 {
		return "the lock of connection " + o.Connection + " is narrowed: " + andList(lost) + " may reach agents"
	}
	return "the lock of connection " + o.Connection + " covers less of the connection (its scope): " +
		andList(func() []string {
			var w []string
			for _, c := range o.NeverPass {
				if x, ok := neverPassWords[c]; ok {
					c = x
				}
				w = append(w, c)
			}
			return w
		}()) + " outside it may reach agents"
}

// andList joins words as "a, b and c".
func andList(w []string) string {
	switch len(w) {
	case 0:
		return "what it kept from agents"
	case 1:
		return w[0]
	}
	return strings.Join(w[:len(w)-1], ", ") + " and " + w[len(w)-1]
}

// sameMatch reports whether two rules match the same targets: equal matchers (the connection included).
func sameMatch(a, b DataRule) bool {
	ja, errA := json.Marshal(a.Match)
	jb, errB := json.Marshal(b.Match)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

// actionRank orders data actions by restrictiveness, keep lowest (the content filter's order).
func actionRank(a DataAction) int {
	switch a {
	case ActionDrop:
		return 6
	case ActionWithhold:
		return 5
	case ActionHash:
		return 4
	case ActionPseudonymize:
		return 3
	case ActionMask:
		return 2
	case ActionFlag:
		return 1
	}
	return 0
}

// effectiveUnit is the unit the filter uses: the rule's, else item for item classes, span for detectors, field
// otherwise.
func effectiveUnit(r DataRule) int {
	u := screen.Unit(r.Unit)
	if u == "" {
		switch {
		case r.Match.Item != "":
			u = screen.UnitItem
		case r.Match.Detector != nil:
			u = screen.UnitSpan
		default:
			u = screen.UnitField
		}
	}
	switch u {
	case screen.UnitItem:
		return 3
	case screen.UnitField:
		return 2
	}
	return 1
}

// sinkSet is a rule's effective sinks.
func sinkSet(r DataRule) []string {
	if len(r.Sinks) == 0 {
		return []string{"log", "response"}
	}
	return r.Sinks
}

func ttlOf(r DataRule) time.Duration {
	if r.TTL == 0 {
		return DefaultDataRuleTTL
	}
	return time.Duration(r.TTL)
}

// ruleWidens compares a rule kept by name and match; "" means n is at least as restrictive as o.
func ruleWidens(o, n DataRule) string {
	if o.Action == ActionKeep {
		if n.Action == ActionKeep {
			// A keep restricted to fewer sinks keeps less; anything else about it may keep more.
			if !subset(sinkSet(n), sinkSet(o)) {
				return "a keep rule applies to more sinks"
			}
			return ""
		}
		return "" // a keep turned restrictive
	}
	switch {
	case n.Action == ActionKeep || actionRank(n.Action) < actionRank(o.Action):
		return "the action moved down (" + string(o.Action) + " to " + string(n.Action) + ")"
	case effectiveUnit(n) < effectiveUnit(o):
		return "the unit is narrower"
	case o.Marker == "kind" && n.Marker != "kind":
		return "the marker shows more"
	case !subset(sinkSet(o), sinkSet(n)):
		return "the rule applies to fewer sinks"
	case n.Action == ActionWithhold && o.Action == ActionWithhold && ttlOf(n) > ttlOf(o):
		return "withheld values are kept longer"
	}
	return ""
}

// subset reports whether every element of a is in b.
func subset(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// lockCovers reports whether lock n protects at least what lock o does: the same connection, every class of o, and
// on each partition o names either the same glob or "*" (a partition n doesn't name is unrestricted).
func lockCovers(n, o Lock) bool {
	if n.Connection != o.Connection && n.Connection != "*" {
		return false
	}
	if !subset(o.NeverPass, n.NeverPass) {
		return false
	}
	for k, g := range n.Scope {
		if g == "*" {
			continue
		}
		if og, ok := o.Scope[k]; !ok || og != g {
			return false
		}
	}
	return true
}

func trustWidening(prev, next *Trust) []string {
	var p, n Trust
	if prev != nil {
		p = *prev
	}
	if next != nil {
		n = *next
	}
	var out []string
	check := func(section string, ps, ns map[string]TrustSpec) {
		keys := slices.Sorted(maps.Keys(ns))
		for _, k := range keys {
			o, nw := ps[k], ns[k]
			path := "trust." + section + "." + k
			if !subset(nw.Domains, o.Domains) {
				out = append(out, path+" adds a trusted domain")
			}
			if !subset(nw.Authors, o.Authors) {
				out = append(out, path+" adds a trusted author")
			}
			if !subset(nw.Orgs, o.Orgs) {
				out = append(out, path+" adds a trusted org")
			}
			if nw.Collaborators && !o.Collaborators {
				out = append(out, path+" trusts collaborators")
			}
			if nw.OwnChats && !o.OwnChats {
				out = append(out, path+" trusts own chats")
			}
		}
	}
	check("connectors", p.Connectors, n.Connectors)
	// What the shared connections trust more, beyond the lines above.
	ps, ns := map[string]TrustSpec{}, map[string]TrustSpec{}
	for k, nw := range n.Connectors {
		if nw.Shared != nil {
			o := p.Connectors[k]
			ps[k+".shared"], ns[k+".shared"] = o.OnShared().plus(nw), nw.OnShared()
		}
	}
	check("connectors", ps, ns)
	check("connections", p.Connections, n.Connections)
	// A connection's entry may be all that stands between it and a wider entry of its connector, which the document
	// can't tell apart from here (labels don't name connectors): removing one is a widening while connectors have
	// entries.
	if len(n.Connectors) > 0 {
		for _, k := range slices.Sorted(maps.Keys(p.Connections)) {
			if _, ok := n.Connections[k]; !ok {
				out = append(out, "trust.connections."+k+" was removed")
			}
		}
	}
	return out
}

// modeRank orders modes by protection: enforce > audit > permissive. An unset mode is DefaultMode (enforce), as
// FilterConnection applies it.
func modeRank(m Mode) int {
	if m == "" {
		m = DefaultMode
	}
	switch m {
	case ModeEnforce:
		return 2
	case ModePermissive:
		return 0
	}
	return 1
}

func modesWidening(prev, next *Modes) []string {
	var p, n Modes
	if prev != nil {
		p = *prev
	}
	if next != nil {
		n = *next
	}
	var out []string
	if modeRank(n.Default) < modeRank(p.Default) {
		out = append(out, "modes.default moved towards "+string(n.Default))
	}
	labels := map[string]bool{}
	for l := range p.Connections {
		labels[l] = true
	}
	for l := range n.Connections {
		labels[l] = true
	}
	keys := slices.Sorted(maps.Keys(labels))
	for _, l := range keys {
		po, pin := p.Connections[l]
		no, nin := n.Connections[l]
		pm, nmode := p.Default, n.Default
		if pin {
			pm = po.Mode
		}
		if nin {
			nmode = no.Mode
		}
		path := "modes.connections." + l
		if modeRank(nmode) < modeRank(pm) {
			out = append(out, path+" moved towards "+string(nmode))
		}
		scopes := map[string]bool{}
		for s := range po.Scopes {
			scopes[s] = true
		}
		for s := range no.Scopes {
			scopes[s] = true
		}
		for _, s := range slices.Sorted(maps.Keys(scopes)) {
			ps, ok := po.Scopes[s]
			if !ok {
				ps = pm
			}
			ns, ok := no.Scopes[s]
			if !ok {
				ns = nmode
			}
			if modeRank(ns) < modeRank(ps) {
				out = append(out, path+".scopes: a scope moved towards "+string(ns))
			}
		}
		if taintOn(po.Taint) && !taintOn(no.Taint) {
			out = append(out, path+" switches taint off")
		}
	}
	return out
}

func taintOn(b *bool) bool { return b == nil || *b }

func sameJSONAny(a, b any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}
