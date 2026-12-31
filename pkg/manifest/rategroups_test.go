package manifest

import (
	"testing"

	"viakelso.com/kelso/pkg/brokerlocal"
)

func TestCallRateGroup(t *testing.T) {
	op := Op{ID: "x.issue.get"}
	rt := Route{Method: "GET", Path: "/issues"}
	one := &Manifest{RateGroups: map[string]RateGroup{"core": {RPS: 1}}}
	two := &Manifest{RateGroups: map[string]RateGroup{"core": {RPS: 1}, "search": {RPS: 0.5}}}
	none := &Manifest{}
	named := op
	named.RateGroup = "search"
	routed := rt
	routed.RateGroup = "core"
	for _, c := range []struct {
		name string
		m    *Manifest
		op   Op
		rt   Route
		want string
	}{
		{"sole group by default", one, op, rt, "core"},
		{"several groups, none named", two, op, rt, ""},
		{"no groups", none, op, rt, ""},
		{"op names its group", two, named, rt, "search"},
		{"route overrides the op", two, named, routed, "core"},
	} {
		if got := c.m.CallRateGroup(c.op, c.rt); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A group with ceiling_rate runs at the connection's ceiling rate; other groups, and a ceiling without a rate, keep
// the manifest's. ForConnection never changes the manifest it is given.
func TestForCeiling(t *testing.T) {
	own := RateGroup{RPS: 5, Burst: 20, CeilingRate: true}
	vendor := RateGroup{RPS: 2}
	r := brokerlocal.Rate{RPS: 40, Burst: 80, Concurrency: 4}
	if g := own.ForCeiling(r); g.RPS != 40 || g.Burst != 80 || g.BurstOf() != 80 {
		t.Errorf("ceiling group %+v", g)
	}
	if g := own.ForCeiling(brokerlocal.Rate{}); g != own {
		t.Errorf("a ceiling without a rate changed the group: %+v", g)
	}
	if g := vendor.ForCeiling(r); g != vendor {
		t.Errorf("a vendor group followed the ceiling: %+v", g)
	}
	m := &Manifest{RateGroups: map[string]RateGroup{"imap": own, "other": vendor}}
	c := m.ForConnection(r)
	if c == m || c.RateGroups["imap"].RPS != 40 || c.RateGroups["other"] != vendor || m.RateGroups["imap"] != own {
		t.Errorf("ForConnection %+v, manifest now %+v", c.RateGroups, m.RateGroups)
	}
	plain := &Manifest{RateGroups: map[string]RateGroup{"core": vendor}}
	if plain.ForConnection(r) != plain {
		t.Error("a manifest without a ceiling group was copied")
	}
}

// A raw request on a route that several ops share may be the dearest of them, or dearer than any (RawRateCost), and one that
// no op names counts as the dearest of those. Counted as the first op's, raw requests would get past the service's limit.
func TestRawRequestsCostTheMostTheyCanBe(t *testing.T) {
	route := Route{Method: "GET", Path: "/messages/{id}"}
	cheap, whole := route, route
	cheap.RateCost, whole.RawRateCost = 10, 60
	list, get := Op{ID: "x.list", RateGroup: "mail", RateCost: 3}, Op{ID: "x.get", RateGroup: "mail", RateCost: 30}
	m := &Manifest{RateGroups: map[string]RateGroup{"mail": {RPS: 25}, "calendar": {RPS: 5}}, Raw: &Raw{
		RateGroup: "mail", RateCost: 25, PrefixRateGroups: map[string]string{"/calendar/": "calendar"}}}
	for name, c := range map[string]struct {
		matches []RouteMatch
		want    int
	}{
		"the dearest op":     {[]RouteMatch{{Op: list, Route: cheap}, {Op: get, Route: route}}, 30},
		"dearer than the op": {[]RouteMatch{{Op: get, Route: whole}}, 60},
		"no cost stated":     {[]RouteMatch{{Op: Op{RateGroup: "mail"}, Route: route}}, 1},
	} {
		if group, cost := m.RawMatchRate(c.matches); group != "mail" || cost != c.want {
			t.Errorf("%s: %q %d, want mail %d", name, group, cost, c.want)
		}
	}
	if c := CallRateCost(list, cheap); c != 10 {
		t.Errorf("the route's cost: %d, want 10", c)
	}
	if a, b := m.RawRateCost("/threads"), m.RawRateCost("/calendar/events"); a != 25 || b != 1 {
		t.Errorf("no op route: %d and %d, want 25 and 1", a, b)
	}
}
