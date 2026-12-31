package manifest

import (
	"maps"
	"math"
	"slices"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// Rate groups of calls (23 Cadence, budgets and backoff: "Polls draw from the same rate groups as
// calls"). A watch kind names the group its polls draw from (WatchSpec.RateGroup); an op names the group its calls
// draw from (Op.RateGroup), and a route may name its own (Route.RateGroup) for a service whose limits are per
// method. Raw requests that match no such route draw from Raw.RateGroup (or Raw.PrefixRateGroups), raw GraphQL from
// GraphQL.RateGroup; each falls back to the manifest's only group. The broker charges every request of a call to
// its group's budget, the one polls of that group share (broker/internal/ceiling, Groups).

// GroupWindow is how many seconds of a group's rate its bucket holds when the group declares no burst.
const GroupWindow = 10

// BurstOf returns the burst of g: its declared burst, else GroupWindow seconds of its rate, at least one request.
func (g RateGroup) BurstOf() float64 {
	if g.Burst > 0 {
		return math.Max(g.Burst, 1)
	}
	return math.Max(g.RPS*GroupWindow, 1)
}

// ShareOf returns g's poll share, DefaultPollShare when it declares none.
func (g RateGroup) ShareOf() float64 {
	if g.PollShare > 0 {
		return g.PollShare
	}
	return DefaultPollShare
}

// ForCeiling returns g as it applies to a connection whose ceiling rate is r: for a group with CeilingRate, the
// ceiling's rps and burst (a ceiling without a rate leaves g as declared); any other group unchanged.
func (g RateGroup) ForCeiling(r brokerlocal.Rate) RateGroup {
	if !g.CeilingRate || r.RPS == 0 {
		return g
	}
	g.RPS, g.Burst = float64(r.RPS), float64(r.Burst)
	return g
}

// ForConnection returns m with its CeilingRate groups at the connection's ceiling rate r (RateGroup.ForCeiling),
// for the broker's rate group budgets. A manifest without such a group is returned as it is; otherwise a shallow
// copy with its own RateGroups map, so m is never changed.
func (m *Manifest) ForConnection(r brokerlocal.Rate) *Manifest {
	if m == nil || r.RPS == 0 || !m.hasCeilingRate() {
		return m
	}
	c := *m
	c.RateGroups = make(map[string]RateGroup, len(m.RateGroups))
	for name, g := range m.RateGroups {
		c.RateGroups[name] = g.ForCeiling(r)
	}
	return &c
}

func (m *Manifest) hasCeilingRate() bool {
	for _, g := range m.RateGroups {
		if g.CeilingRate {
			return true
		}
	}
	return false
}

// CallRateGroup returns the rate group a request of op on route rt draws from: the route's, else the op's, else
// the manifest's only rate group; "" when none applies (a manifest with several groups and an op that names none,
// or no rate groups at all).
func (m *Manifest) CallRateGroup(op Op, rt Route) string {
	switch {
	case rt.RateGroup != "":
		return rt.RateGroup
	case op.RateGroup != "":
		return op.RateGroup
	}
	return m.soleRateGroup()
}

// RawRateGroup returns the rate group a raw request to path draws from when no matched op route names one: the
// group of the longest raw prefix in Raw.PrefixRateGroups that covers path, else Raw.RateGroup, else the
// manifest's only group.
func (m *Manifest) RawRateGroup(path string) string {
	if m.Raw != nil {
		best := ""
		for p := range m.Raw.PrefixRateGroups {
			if RawPrefixHolds(p, path) && len(p) > len(best) {
				best = p
			}
		}
		if best != "" {
			return m.Raw.PrefixRateGroups[best]
		}
		if m.Raw.RateGroup != "" {
			return m.Raw.RateGroup
		}
	}
	return m.soleRateGroup()
}

// GraphQLRateGroup returns the rate group a raw GraphQL request draws from: GraphQL.RateGroup, else the manifest's
// only group.
func (m *Manifest) GraphQLRateGroup() string {
	if m.GraphQL != nil && m.GraphQL.RateGroup != "" {
		return m.GraphQL.RateGroup
	}
	return m.soleRateGroup()
}

func (m *Manifest) soleRateGroup() string {
	if len(m.RateGroups) == 1 {
		for name := range m.RateGroups {
			return name
		}
	}
	return ""
}

// BackgroundShare is the most of a rate group that background ops may take, together (Op.Background).
const BackgroundShare = 0.5

// BackgroundRoom is how many requests a full bucket of g leaves background work: what is above BackgroundShare of the
// burst and above the part polls leave to calls.
func (g RateGroup) BackgroundRoom() float64 {
	return min(BackgroundShare, g.ShareOf()) * g.BurstOf()
}

// lintBackground checks an op marked background: it is a read, and each of its routes draws from a group that ever has
// room for it. Without a group nothing would hold it back.
func (l *linter) lintBackground(p string, op Op) {
	if !op.Background {
		return
	}
	p += ".background"
	if op.Kind != KindRead {
		l.add(p, "op_background_write", "only a read can be background work")
	}
	for _, rt := range op.Routes {
		name := l.m.CallRateGroup(op, rt)
		g := l.m.RateGroups[name]
		switch {
		case !(g.RPS > 0):
			l.add(p, "op_background_no_rate", "%s %s draws from no rate group with a rate", rt.Method, rt.Path)
		case g.BackgroundRoom() < 1:
			l.add(p, "op_background_burst", "rate group %q never has room for a background request: raise its burst", name)
		}
	}
}

// lintCallRateGroup checks that an op, a route or a tier names a declared rate group, if any.
func (l *linter) lintCallRateGroup(p string, name string) {
	if name == "" {
		return
	}
	if _, ok := l.m.RateGroups[name]; !ok {
		l.add(p, "op_rate_group_unknown", "rate group %q is not declared in rate_groups", name)
	}
}

// rateGroupsOfCalls checks the groups of the raw tiers and every group's burst (rate groups of
// calls):
//
//   - raw.rate_group, raw.prefix_rate_groups and graphql.rate_group name declared groups, and a prefix of
//     prefix_rate_groups is one of raw.prefixes (op_rate_group_unknown, raw_rate_group_prefix);
//   - a manifest with several rate groups and the raw tier names the group raw requests draw from (raw.rate_group,
//     and graphql.rate_group with a graphql section): an unmatched raw request must charge some group
//     (raw_rate_group_missing);
//   - burst is not negative (rate_group_burst);
//   - a watch's requests_per_poll fits the group's poll share of the burst, so a poll is admitted while the calls'
//     reserve is left (rate_group_burst_poll; 23: a call never waits behind a poll).
func (l *linter) rateGroupsOfCalls() {
	m := l.m
	if m.Raw != nil {
		l.lintCallRateGroup("raw.rate_group", m.Raw.RateGroup)
		for _, p := range slices.Sorted(maps.Keys(m.Raw.PrefixRateGroups)) {
			l.lintCallRateGroup("raw.prefix_rate_groups."+p, m.Raw.PrefixRateGroups[p])
			if !slices.Contains(m.Raw.AllPrefixes(), p) {
				l.add("raw.prefix_rate_groups."+p, "raw_rate_group_prefix", "%q is not one of raw.prefixes", p)
			}
		}
		if len(m.RateGroups) > 1 && m.Raw.RateGroup == "" {
			l.add("raw.rate_group", "raw_rate_group_missing",
				"a manifest with several rate groups names the group raw requests draw from")
		}
	}
	if m.GraphQL != nil {
		l.lintCallRateGroup("graphql.rate_group", m.GraphQL.RateGroup)
		if len(m.RateGroups) > 1 && m.GraphQL.RateGroup == "" {
			l.add("graphql.rate_group", "raw_rate_group_missing",
				"a manifest with several rate groups names the group raw GraphQL requests draw from")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(m.RateGroups)) {
		if m.RateGroups[name].Burst < 0 {
			l.add("rate_groups."+name+".burst", "rate_group_burst", "burst must not be negative")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(m.Watches)) {
		w := m.Watches[name]
		g, ok := m.RateGroups[w.RateGroup]
		if !ok || !(g.RPS > 0) {
			continue
		}
		if rpp := float64(max(w.RequestsPerPoll, 1)); rpp > g.ShareOf()*g.BurstOf() {
			l.add("watches."+name+".requests_per_poll", "rate_group_burst_poll",
				"requests_per_poll %g exceeds the poll share of rate group %q's burst (%g × %g): raise its burst",
				rpp, w.RateGroup, g.ShareOf(), g.BurstOf())
		}
	}
}
