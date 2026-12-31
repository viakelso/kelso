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
// A connection's rules depend on its label (its connections section, a lock naming the label) and its id (a lock
// naming the id), and a document alone doesn't say which label an id has. So the rules are compared for every
// identity a connection could have: each label either document names in connections or in a lock (or none, for
// a connection without a section), paired with each lock name used as an id (or none). A pairing that matches no
// real connection can only add reasons: the check fails closed.
func filesWideningReasons(prev, next *Document) []string {
	labels := map[string]bool{"": true}
	ids := map[string]bool{"": true}
	for _, d := range []*Document{prev, next} {
		if d == nil {
			continue
		}
		for l := range d.Connections {
			labels[l] = true
		}
		if d.Masking != nil {
			for _, l := range d.Masking.Locks {
				labels[l.Connection], ids[l.Connection] = true, true
			}
		}
	}
	ls, is := sortedKeys(labels), sortedKeys(ids)
	var out []string
	seen := map[string]bool{}
	for _, l := range ls {
		for _, id := range is {
			con := core.ConnectionRef{ID: core.ConnectionID(id), Label: l}
			where := "files"
			if l != "" {
				where = "connections." + l + ".files"
			}
			if id != "" && id != l {
				where += " (connection " + id + ")"
			}
			for _, why := range fileRulesWiden(fileRules(prev, con), fileRules(next, con)) {
				if r := where + ": " + why; !seen[r] {
					seen[r] = true
					out = append(out, r)
				}
			}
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
