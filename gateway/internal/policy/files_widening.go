package policy

import (
	"slices"

	"viakelso.com/kelso/gateway/internal/core"
)

// filesWideningReasons is the structured diff of the files sections (25 Policy: changing files.types, max_bytes or
// binary toward more is a widening). It compares the rules in force, so moving a value between the workspace-wide
// section and a connection's is judged by its effect: next must allow no family or type prev didn't, have a
// max_bytes no larger (absent is unlimited) and a binary no looser (allow < ask < deny). A lock added or removed
// changes the binary default with it, and is judged the same way.
//
// The rules are compared for every connection that either document names, in connections or in a lock, and for one that
// neither names.
func filesWideningReasons(prev, next *Document) []string {
	ids := map[string]bool{"": true}
	for _, d := range []*Document{prev, next} {
		if d == nil {
			continue
		}
		for id := range d.Connections {
			ids[id] = true
		}
		for _, l := range locksOf(d) {
			ids[l.Connection] = true
		}
	}
	var out []string
	for _, id := range sortedKeys(ids) {
		where := "files"
		if id != "" {
			where = "connections." + id + ".files"
		}
		con := core.ConnectionRef{ID: core.ConnectionID(id)}
		for _, why := range fileRulesWiden(fileRules(prev, con), fileRules(next, con)) {
			out = append(out, where+": "+why)
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// fileRulesWiden lists why n allows more than o.
func fileRulesWiden(o, n FileRules) []string {
	var out []string
	for _, t := range n.AllowList() {
		if !o.allow[t] {
			out = append(out, "types.allow adds "+t)
			break
		}
	}
	if n.MaxBytes != o.MaxBytes && (n.MaxBytes == 0 || o.MaxBytes != 0 && n.MaxBytes > o.MaxBytes) {
		out = append(out, "max_bytes is larger")
	}
	if n.Binary.rank() < o.Binary.rank() {
		out = append(out, "binary is looser")
	}
	return out
}
