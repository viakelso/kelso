package policy

import (
	"fmt"
	"maps"
	"slices"
)

// SetupExcludedReasons lists what next changes against prev that setup mode never covers (30 Never in setup): a trust
// change (a source or author marked trusted), a tier-2 classification (a request pattern, a pinned tool, or tools running
// on any definition), letting recognised sign-in codes, links and keys through, changes kelso doesn't recognise without a person (unknown: allow), and turning the protection
// against steering off, for the workspace or a connection. They stay in change sets, where the owner sees each one.
// Empty means setup mode may activate next. A nil prev counts as the defaults.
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
	anyTool, anyChange := "%s: tools run on any definition, reviewed or not", "%s: changes kelso doesn't recognise run without a person"
	if np.toolDefinitions("") == ToolDefinitionsAny && pp.toolDefinitions("") != ToolDefinitionsAny {
		out = append(out, fmt.Sprintf(anyTool, "permissions"))
	}
	if np.unknown("") == UnknownAllow && pp.unknown("") != UnknownAllow {
		out = append(out, fmt.Sprintf(anyChange, "permissions"))
	}
	if np.sensitive("") == SensitiveMark && pp.sensitive("") != SensitiveMark {
		out = append(out, "permissions.sensitive "+letsSensitiveThrough)
	}
	for _, l := range slices.Sorted(maps.Keys(next.Connections)) {
		_, existed := prevConns[l]
		out = append(out, classificationReasons(pp, np, existed, l)...)
		// As for steering: a new connection that follows the workspace changes nothing here.
		wasTools, wasUnknown, wasSensitive := np.toolDefinitions(""), np.unknown(""), np.sensitive("")
		if existed {
			wasTools, wasUnknown, wasSensitive = pp.toolDefinitions(l), pp.unknown(l), pp.sensitive(l)
		}
		if np.toolDefinitions(l) == ToolDefinitionsAny && wasTools != ToolDefinitionsAny {
			out = append(out, fmt.Sprintf(anyTool, "permissions for "+l))
		}
		if np.unknown(l) == UnknownAllow && wasUnknown != UnknownAllow {
			out = append(out, fmt.Sprintf(anyChange, "permissions for "+l))
		}
		if np.sensitive(l) == SensitiveMark && wasSensitive != SensitiveMark {
			out = append(out, "permissions for "+l+": the setting for sensitive text "+letsSensitiveThrough)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
