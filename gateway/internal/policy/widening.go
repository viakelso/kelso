package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// IsWidening reports whether activating next in place of prev could allow something prev did not (07 Policy
// lifecycle: widening needs passkey step-up). The check is a structured diff and is sound but conservative: it never
// misses a widening, and it may report one for an edit that only looks wider (for example an allow rule whose
// matchers were narrowed). `kelso policy test` replays real traffic to show what actually changes.
//
// Because `when` conditions share one cost budget per decision, removing, reordering or changing a rule with a `when`
// can let a later condition run that failed closed before; any such edit is widening. Adding one is not: it can only
// starve later conditions, and a starved condition fails closed. The content sections (masking, trust, modes) are
// compared structurally (contentWideningReasons); the audit section is not interpreted here, so any change to it is
// widening.
//
// A nil prev (no active version yet) makes any next widening.
func IsWidening(prev, next *Document) bool {
	return len(WideningReasons(prev, next)) > 0
}

// WideningReasons lists why next widens prev; empty means next only narrows or keeps prev. The reasons name rule
// ids and connection labels, never values.
func WideningReasons(prev, next *Document) []string {
	if next == nil {
		return nil
	}
	if prev == nil {
		return []string{"no active policy yet"}
	}
	var out []string
	if unmatched(next).Restrictiveness() < unmatched(prev).Restrictiveness() {
		out = append(out, "defaults.unmatched is less restrictive")
	}
	pr, nr := effectiveRules(prev), effectiveRules(next)
	byMatcher := func(rs []effRule) map[string][]effRule {
		m := map[string][]effRule{}
		for _, r := range rs {
			m[r.matcherKey] = append(m[r.matcherKey], r)
		}
		return m
	}
	prevBy, nextBy := byMatcher(pr), byMatcher(nr)
	// A rule that can now produce a less restrictive outcome than before: an added allow, ask or ask_judge rule,
	// unless prev had the same matchers with an outcome no more restrictive (and, for asks, approvers no narrower).
	for _, r := range nr {
		if r.outcome == core.OutcomeDeny {
			continue
		}
		if !slices.ContainsFunc(prevBy[r.matcherKey], func(o effRule) bool { return atLeastAsStrict(r, o) }) {
			out = append(out, "rule "+r.id+" ("+string(r.outcome)+") is new or less restrictive")
		}
	}
	// A restriction that went away: a deny, ask or ask_judge rule of prev with no rule in next with the same
	// matchers that is at least as restrictive.
	for _, o := range pr {
		if o.outcome == core.OutcomeAllow {
			continue
		}
		if !slices.ContainsFunc(nextBy[o.matcherKey], func(r effRule) bool { return atLeastAsStrict(r, o) }) {
			out = append(out, "restriction "+o.id+" ("+string(o.outcome)+") was removed or relaxed")
		}
	}
	if !subsequence(whenStream(prev), whenStream(next)) {
		out = append(out, "a rule with a when condition was removed, reordered or changed (the CEL budget is shared)")
	}
	out = append(out, permissionsWideningReasons(prev, next)...) // 30 (permissions.go)
	out = append(out, contentWideningReasons(prev, next)...)
	// A lock that goes takes its files default with it: its line says so once (lockReason), and the files sections
	// are compared as if the lock stayed, so only what else changed in them is listed.
	out = append(out, filesWideningReasons(prev, withLocks(next, uncoveredLocks(locksOf(prev), locksOf(next))))...) // files_widening.go
	if !sameJSON(prev.Audit, next.Audit) {
		out = append(out, "the audit section changed")
	}
	for label, cp := range next.Connections {
		old := prev.Connections[label].TopDirect
		for _, op := range cp.TopDirect {
			if !slices.Contains(old, op) {
				out = append(out, "connections."+label+".top_direct adds an op")
				break
			}
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// whenStream lists the matcher keys of the rules with a `when`, in evaluation order: workspace rules, then each
// connection's rules (by label). The evaluation order of one decision is the workspace part followed by one
// connection's part, a projection of this list, so a subsequence here is a subsequence there.
func whenStream(d *Document) []string {
	var out []string
	add := func(scope string, rs []Rule) {
		for _, r := range rs {
			if r.When != "" {
				out = append(out, matcherKey(scope, r))
			}
		}
	}
	add("", d.Rules)
	labels := make([]string, 0, len(d.Connections))
	for l := range d.Connections {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	for _, l := range labels {
		add(l, d.Connections[l].Rules)
	}
	return out
}

// subsequence reports whether a is a subsequence of b.
func subsequence(a, b []string) bool {
	i := 0
	for _, x := range b {
		if i < len(a) && a[i] == x {
			i++
		}
	}
	return i == len(a)
}

func sameJSON(a, b map[string]any) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

func unmatched(d *Document) core.Outcome {
	if d.Defaults.Unmatched == "" {
		return core.OutcomeDeny
	}
	return d.Defaults.Unmatched
}

// effRule is a rule as evaluated: connection scope explicit. The permission settings are compared on their own
// (permissionsWideningReasons).
type effRule struct {
	id         string
	matcherKey string // scope + match + when: what the rule applies to
	outcome    core.Outcome
	approvers  Approvers
	expires    time.Duration
}

func effectiveRules(d *Document) []effRule {
	var out []effRule
	add := func(scope, id string, r Rule) {
		e := effRule{id: id, matcherKey: matcherKey(scope, r), outcome: r.Outcome, expires: time.Duration(r.Expires)}
		if e.expires == 0 {
			e.expires = DefaultExpires
		}
		if r.Approvers != nil {
			e.approvers = *r.Approvers
		}
		out = append(out, e)
	}
	for _, r := range d.Rules {
		add("", r.ID, r)
	}
	for label, cp := range d.Connections {
		for _, r := range cp.Rules {
			add(label, "connections."+label+"."+r.ID, r)
		}
	}
	return out
}

// matcherKey identifies what a rule applies to: scope, matchers, `when` and polarity. The polarity is part of the
// key: targets, args and matchesTarget hold for more requests on a restrictive rule than on an allow, so an allow
// turned into an ask matches a different set.
func matcherKey(scope string, r Rule) string {
	mk, err := json.Marshal(struct {
		Scope       string `json:"scope"`
		Match       Match  `json:"match"`
		When        string `json:"when"`
		Restrictive bool   `json:"restrictive"`
	}{scope, r.Match, r.When, r.Outcome != core.OutcomeAllow})
	if err != nil {
		// Unreachable for a parsed document; a key unique to this call makes the rule count as new (widening).
		return fmt.Sprintf("unencodable:%p", &r)
	}
	return string(mk)
}

// atLeastAsStrict reports whether r (in next) is at least as restrictive as o (in prev) for the same matchers.
func atLeastAsStrict(r, o effRule) bool {
	if r.outcome.Restrictiveness() != o.outcome.Restrictiveness() {
		return r.outcome.Restrictiveness() > o.outcome.Restrictiveness()
	}
	if r.outcome == core.OutcomeAsk || r.outcome == core.OutcomeAskJudge {
		return approversNoWider(r.approvers, o.approvers) && r.expires <= o.expires
	}
	return true
}

// approversNoWider reports whether the approver spec n admits no decider that o did not, and no easier decision.
// Explicit and default specs are only comparable to their own kind (the default's members are not known here).
func approversNoWider(n, o Approvers) bool {
	explicit := func(a Approvers) bool { return len(a.Roles) > 0 || len(a.Users) > 0 || a.ConnectionOwner }
	if explicit(n) != explicit(o) {
		return false
	}
	subset := func(a, b List) bool {
		for _, x := range a {
			if !slices.Contains(b, x) {
				return false
			}
		}
		return true
	}
	return subset(n.Roles, o.Roles) && subset(n.Users, o.Users) &&
		(!n.ConnectionOwner || o.ConnectionOwner) && (!n.Reviewers || o.Reviewers) &&
		(!n.AllowSelf || o.AllowSelf) && max(n.Min, 1) >= max(o.Min, 1) &&
		(n.KelsoPageOnly || !o.KelsoPageOnly && stepUpNoWider(n.ClientStepUp, o.ClientStepUp))
}

// stepUpNoWider reports whether the client step-up methods n accept no method o didn't (35 Client approvals): no
// list accepts any method, so dropping a list or adding a method widens.
func stepUpNoWider(n, o List) bool {
	if len(o) == 0 {
		return true
	}
	if len(n) == 0 {
		return false
	}
	for _, m := range n {
		if !slices.Contains(o, m) {
			return false
		}
	}
	return true
}

func locksOf(d *Document) []Lock {
	if d == nil || d.Masking == nil {
		return nil
	}
	return d.Masking.Locks
}

// withLocks is d with locks added (a copy; d is not changed).
func withLocks(d *Document, locks []Lock) *Document {
	if len(locks) == 0 {
		return d
	}
	c := *d
	m := Masking{}
	if d.Masking != nil {
		m = *d.Masking
	}
	m.Locks = append(slices.Clone(m.Locks), locks...)
	c.Masking = &m
	return &c
}
