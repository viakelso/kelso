package manifest

import (
	"cmp"
	"maps"
	"math"
	"slices"
	"strings"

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

// CallRateCost returns how much a request of op on route rt takes from its rate group: the route's cost, else the op's,
// else 1.
func CallRateCost(op Op, rt Route) int {
	return max(cmp.Or(rt.RateCost, op.RateCost), 1)
}

// RawMatchRate returns the rate group a raw request on the op routes in matches draws from, the first one's, and the
// highest cost any of them has there: several ops can share a route and ask it for more or less (Gmail's messages.get),
// and a raw request may ask for the most. Without a group it returns "" and 1.
func (m *Manifest) RawMatchRate(matches []RouteMatch) (string, int) {
	if len(matches) == 0 {
		return "", 1
	}
	group, cost := m.CallRateGroup(matches[0].Op, matches[0].Route), 1
	for _, mt := range matches {
		if m.CallRateGroup(mt.Op, mt.Route) == group {
			cost = max(cost, CallRateCost(mt.Op, mt.Route), mt.Route.RawRateCost)
		}
	}
	return group, cost
}

// RawRateCost returns how much a raw request to path that matches no op route takes from its group (RawRateGroup).
func (m *Manifest) RawRateCost(path string) int {
	if m.Raw == nil || m.Raw.RateCost == 0 {
		return 1
	}
	for p := range m.Raw.PrefixRateGroups {
		if RawPrefixHolds(p, path) {
			return 1
		}
	}
	return m.Raw.RateCost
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

// RateShare says who shares the service's limits (39 Budget).
type RateShare struct {
	By string `json:"by"` // RateShareAccount or RateShareApp
	// Within is, for RateShareApp, the pointer of account.id that names the place the service counts an app's requests in
	// (Slack: the workspace).
	Within string `json:"within,omitempty"`
}

// Values of RateShare.By.
const (
	RateShareAccount = "account" // the service counts all requests of one account together, whatever token they carry
	RateShareApp     = "app"     // the service counts all requests of one app in one place together
)

// RateSharePlace returns the part of a pinned account id that RateShare.Within names.
func (m *Manifest) RateSharePlace(account string) (string, bool) {
	if m.RateShare == nil || m.Account == nil {
		return "", false
	}
	parts := strings.Split(account, ":")
	i := slices.Index(m.Account.ID, m.RateShare.Within)
	if i < 0 || len(parts) != len(m.Account.ID) || parts[i] == "" {
		return "", false
	}
	return parts[i], true
}

// lintRateShare checks rate_share: by an account the manifest pins, on one server; or by an app, within a part of the
// account id.
func (l *linter) lintRateShare() {
	m := l.m
	if m.RateShare == nil {
		return
	}
	var ids []string
	if m.Account != nil {
		ids = m.Account.ID
	}
	switch s := *m.RateShare; {
	case len(m.RateGroups) == 0:
		l.add("rate_share", "rate_share", "there are no rate_groups to share")
	case s.By == RateShareAccount && (len(ids) == 0 || s.Within != "" || TakesConfig(m)):
		l.add("rate_share", "rate_share", "by account needs an account id on one server and takes no within")
	case s.By == RateShareApp && !slices.Contains(ids, s.Within):
		l.add("rate_share.within", "rate_share", "%q is not one of the pointers of account.id", s.Within)
	case s.By != RateShareAccount && s.By != RateShareApp:
		l.add("rate_share.by", "rate_share", "%q is neither account nor app", s.By)
	}
}

// BackgroundShare is the most of a rate group that background ops may take, together (Op.Background).
const BackgroundShare = 0.5

// IsBackground reports whether ref ("<op>@<version>") names an op marked background.
func (m *Manifest) IsBackground(ref string) bool {
	id, version, err := ParseOpRef(ref)
	return err == nil && slices.ContainsFunc(m.Ops, func(o Op) bool { return o.Background && o.ID == id && o.Version == version })
}

// lintBackground checks an op marked background: it is a read, and each of its routes draws from a group with a
// rate. Without a group nothing would hold it back.
func (l *linter) lintBackground(p string, op Op) {
	if !op.Background {
		return
	}
	p += ".background"
	if op.Kind != KindRead {
		l.add(p, "op_background_write", "only a read can be background work")
	}
	for _, rt := range op.Routes {
		g := l.m.RateGroups[l.m.CallRateGroup(op, rt)]
		if !(g.RPS > 0) {
			l.add(p, "op_background_no_rate", "%s %s draws from no rate group with a rate", rt.Method, rt.Path)
		} else if c := CallRateCost(op, rt); c > 1 && float64(c) > min(BackgroundShare, g.ShareOf())*g.BurstOf() {
			l.add(p, "op_background_rate_cost", "%s %s costs %d, more than background work may ever take at once", rt.Method, rt.Path, c)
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

// lintRateCost checks what a request takes from rate group group: not negative, and no more than the group's bucket ever
// holds, since such a request would be refused for good.
func (l *linter) lintRateCost(p string, cost int, group string) {
	switch g, ok := l.m.RateGroups[group]; {
	case cost == 0:
	case cost < 0:
		l.add(p, "rate_cost", "rate_cost must not be negative")
	case !ok:
		l.add(p, "rate_cost", "rate_cost without a rate group to take it from")
	case float64(cost) > g.BurstOf():
		l.add(p, "rate_cost", "rate_cost %d is more than rate group %q holds (%g): raise its burst", cost, group, g.BurstOf())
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
		l.lintRateCost("raw.rate_cost", m.Raw.RateCost, cmp.Or(m.Raw.RateGroup, m.soleRateGroup()))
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
		// Polls are admitted by their number of requests, so one that costs more would exceed the budget unseen.
		for _, op := range m.Ops {
			if OpRef(op) == w.Op && slices.ContainsFunc(op.Routes, func(rt Route) bool { return CallRateCost(op, rt) > 1 }) {
				l.add("watches."+name+".op", "watch_rate_cost", "a poll counts one per request: %s must cost 1", w.Op)
			}
		}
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
