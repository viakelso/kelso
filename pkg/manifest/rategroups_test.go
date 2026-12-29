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
