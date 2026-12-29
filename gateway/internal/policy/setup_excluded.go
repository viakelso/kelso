package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// SetupExcludedReasons lists what next changes against prev that setup mode never covers (30 Never in setup): a trust
// change (a source or author marked trusted), a tier-2 classification (a request pattern or a pinned tool), and turning
// the protection against steering off, for the workspace or a connection. They stay in change sets, where the owner
// sees each one. Empty means setup mode may activate next. A nil prev counts as the defaults.
func SetupExcludedReasons(prev, next *Document) []string {
	if next == nil {
		return nil
	}
	var pt *Trust
	pp := defaultPermissions()
	prevConns := map[string]ConnectionPolicy{}
	if prev != nil {
		pt = prev.Trust
		if prev.Permissions != nil {
			pp = prev.Permissions
		}
		prevConns = prev.Connections
	}
	np := next.Permissions
	if np == nil {
		np = defaultPermissions()
	}
	out := trustWidening(pt, next.Trust)
	if np.steering("") == SteeringOff && pp.steering("") != SteeringOff {
		out = append(out, "permissions.steering turns the protection against steering off")
	}
	for _, l := range slices.Sorted(maps.Keys(next.Connections)) {
		// A new connection that follows the workspace's protection turns nothing off; one whose own entry is off
		// while the workspace asks does.
		was := np.steering("")
		if _, existed := prevConns[l]; existed {
			was = pp.steering(l)
		}
		if np.steering(l) == SteeringOff && was != SteeringOff {
			out = append(out, fmt.Sprintf("permissions for %s: the protection against steering is off", l))
		}
	}
	// Classification is what the unknown-requests check reports about patterns and pinned tools.
	prevDoc := prev
	if prevDoc == nil {
		prevDoc = &Document{}
	}
	for _, r := range unknownWideningReasons(pp, np, prevDoc, next, slices.Sorted(maps.Keys(next.Connections))) {
		if strings.Contains(r, ": pattern ") || strings.Contains(r, ": tool ") {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
