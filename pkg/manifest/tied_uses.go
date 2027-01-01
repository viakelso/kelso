package manifest

import (
	"fmt"
	"slices"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// UseHistory is the one use that a manifest can tie to an app so far: a long read (39).
const UseHistory = brokerlocal.UseHistory

// TiedHistory says whether op is a long read that the service ties to the app and consumer together.
func (m *Manifest) TiedHistory(op Op) bool {
	return op.LongRead && slices.Contains(m.TiedUses, UseHistory)
}

func (l *linter) tiedUses() {
	seen := map[string]bool{}
	for i, use := range l.m.TiedUses {
		if use != UseHistory || seen[use] {
			l.add(fmt.Sprintf("tied_uses[%d]", i), "tied_use", "%q: a use is %q, and stands here once", use, UseHistory)
		}
		seen[use] = true
	}
}
