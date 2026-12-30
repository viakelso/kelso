package managed

import (
	"math"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
)

// opPattern is an operation's id, or the part of it up to a dot and then "*".
var opPattern = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)*(\.\*)?$`)

// check refuses a ceiling that leaves out what the operator must say, or names what doesn't exist, and answers it with
// its lists sorted and without repeats.
func (r *Registry) check(c Ceiling) (Ceiling, error) {
	switch {
	case c.Automation != core.AutomationInteractive && c.Automation != core.AutomationAutomated:
		return c, invalid("automation: interactive or automated must be stated")
	case c.MintTaintFloor != core.TaintNone && c.MintTaintFloor != core.TaintBase && c.MintTaintFloor != core.TaintHigh:
		return c, invalid("mint_taint_floor: none, base or high must be stated")
	case c.Steering != "ask" && c.Steering != "off":
		return c, invalid("steering: ask or off")
	}
	for name, n := range map[string]int{"users_per_hour": c.UsersPerHour, "destructions_per_hour": c.DestructionsPerHour} {
		if n != Unlimited && (n < 1 || n > math.MaxInt32) {
			return c, invalid("%s: a number from 1, or none, must be stated", name)
		}
	}
	for name, o := range map[string]core.Outcome{"read": c.Loosest.Read, "write": c.Loosest.Write, "outward": c.Loosest.Outward,
		"high_risk": c.Loosest.HighRisk} {
		if strictness(o) < 0 {
			return c, invalid("loosest %s: allow, ask or deny", name)
		}
	}
	c.Scopes, c.Connectors, c.Operations = sorted(c.Scopes), sorted(c.Connectors), sorted(c.Operations)
	for _, s := range c.Scopes {
		if !slices.Contains(Scopes, s) {
			return c, invalid("scope %q: one of %s", s, strings.Join(Scopes, ", "))
		}
	}
	for _, id := range c.Connectors {
		if !slices.Contains(r.cfg.Connectors, id) {
			return c, invalid("connector %q: this gateway has %s", id, strings.Join(r.cfg.Connectors, ", "))
		}
	}
	for _, p := range c.Operations {
		connector, _, dotted := strings.Cut(p, ".")
		if !dotted || !opPattern.MatchString(p) {
			return c, invalid("operation %q: an operation's id, or the start of one and .*, such as github.issue.*", p)
		}
		if !slices.Contains(c.Connectors, connector) {
			return c, invalid("operation %q: its connector isn't among the ceiling's", p)
		}
	}
	return c, nil
}

func sorted(s []string) []string {
	s = slices.Compact(slices.Sorted(slices.Values(s)))
	if s == nil {
		return []string{}
	}
	return s
}

// strictness orders the permissions; -1 is none of them.
func strictness(o core.Outcome) int {
	return slices.Index([]core.Outcome{core.OutcomeAllow, core.OutcomeAsk, core.OutcomeDeny}, o)
}

func (c Ceiling) equal(o Ceiling) bool { return reflect.DeepEqual(c, o) }

// covers reports whether an allowed pattern takes in all that p does.
func covers(allowed, p string) bool {
	prefix, open := strings.CutSuffix(allowed, "*")
	return allowed == p || open && strings.HasPrefix(p, prefix)
}

// narrows reports whether c takes away anything that was allowed before, or treats it more strictly. The hourly limits
// and the grace period don't count: nothing that waits depends on them.
func (c Ceiling) narrows(before Ceiling) bool {
	gone := func(now, was []string) bool {
		return slices.ContainsFunc(was, func(s string) bool { return !slices.Contains(now, s) })
	}
	stricter := func(now, was core.Outcome) bool { return strictness(now) > strictness(was) }
	taints := []core.Taint{core.TaintNone, core.TaintBase, core.TaintHigh}
	return gone(c.Scopes, before.Scopes) || gone(c.Connectors, before.Connectors) ||
		slices.ContainsFunc(before.Operations, func(p string) bool {
			return !slices.ContainsFunc(c.Operations, func(a string) bool { return covers(a, p) })
		}) ||
		before.RawHTTP && !c.RawHTTP || before.RawGraphQL && !c.RawGraphQL || before.MCPTools && !c.MCPTools ||
		stricter(c.Loosest.Read, before.Loosest.Read) || stricter(c.Loosest.Write, before.Loosest.Write) ||
		stricter(c.Loosest.Outward, before.Loosest.Outward) || stricter(c.Loosest.HighRisk, before.Loosest.HighRisk) ||
		before.Steering == "off" && c.Steering == "ask" ||
		before.Automation == core.AutomationInteractive && c.Automation == core.AutomationAutomated ||
		slices.Index(taints, c.MintTaintFloor) > slices.Index(taints, before.MintTaintFloor)
}
