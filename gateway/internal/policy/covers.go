package policy

import (
	"slices"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// CoverIndex knows, for every op of the registered connectors, the ops it covers (manifest.Op.Covers), followed
// through more than one step. A policy compiled with it (WithCovers) decides an op as the strictest of itself and
// everything it covers, wherever the policy is asked (09 covers, 07 Covered ops).
//
// It belongs to the policy, not to the descriptor: a held call is decided again from a descriptor stored before a
// connector declared the cover, and must follow it too.
type CoverIndex struct {
	ops map[string][]core.OpRef // by op id, whatever its version: the covered ops, by id and version
}

// NewCoverIndex indexes the covers of the given manifests. A circle ends where it closes. A name no op has is refused
// by the manifest check; here it stays a covered op of its own with the class of the op naming it, so a rule on that
// name still closes the op.
func NewCoverIndex(ms ...*manifest.Manifest) *CoverIndex {
	ix := &CoverIndex{ops: map[string][]core.OpRef{}}
	for _, m := range ms {
		if m == nil {
			continue
		}
		byID := map[string][]manifest.Op{}
		for _, op := range m.Ops {
			byID[op.ID] = append(byID[op.ID], op)
		}
		for id, vs := range byID {
			seen := map[string]bool{id: true}
			var out []core.OpRef
			for todo := slices.Clone(vs); len(todo) > 0; todo = todo[1:] {
				for _, c := range todo[0].Covers {
					if seen[c] {
						continue
					}
					seen[c] = true
					covered := byID[c]
					if len(covered) == 0 {
						unknown := vs[len(vs)-1]
						unknown.ID, unknown.Covers = c, nil
						covered = []manifest.Op{unknown}
					}
					for _, op := range covered {
						out = append(out, coveredRef(op))
					}
					todo = append(todo, covered...)
				}
			}
			if len(out) == 0 {
				continue
			}
			slices.SortFunc(out, func(a, b core.OpRef) int {
				if c := strings.Compare(a.ID, b.ID); c != 0 {
					return c
				}
				return a.Version - b.Version
			})
			ix.ops[id] = out
		}
	}
	return ix
}

// coveredRef is the op part of a descriptor for a covered op.
func coveredRef(op manifest.Op) core.OpRef {
	o := core.OpRef{ID: op.ID, Version: op.Version, Kind: op.Kind, Risk: op.Risk, Effects: append([]string{}, op.Effects...),
		Flow: append([]string{}, op.Flow...), Wire: op.Wire, Explicit: op.Explicit}
	if o.Wire == "" {
		o.Wire = manifest.WireMulti
	}
	switch {
	case manifest.IsDownload(op):
		o.Transfer = core.TransferDownload
	case manifest.IsUpload(op):
		o.Transfer = core.TransferUpload
	}
	return o
}

// WithCovers makes a compiled policy follow the covers of ix.
func WithCovers(ix *CoverIndex) Option { return func(o *options) { o.covers = ix } }

// Covered returns the ops the op id covers. Callers must not modify it.
func (ix *CoverIndex) Covered(id string) []core.OpRef {
	if ix == nil {
		return nil
	}
	return ix.ops[id]
}

// covering returns the ids of the ops that cover an op one of the globs matches and that no glob matches itself.
func (ix *CoverIndex) covering(gs globs) []string {
	if ix == nil {
		return nil
	}
	var out []string
	for id, covered := range ix.ops {
		if !gs.match(id) && slices.ContainsFunc(covered, func(o core.OpRef) bool { return gs.match(o.ID) }) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}
