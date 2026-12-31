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
	// answers has, by op id, the read whose item the op's answer shows (manifest.Op.AnswersWith) and what that covers.
	// A call isn't decided as those: the pipeline leaves the item out of the answer. Data rules on them hold for it.
	answers map[string][]core.OpRef
}

// NewCoverIndex indexes the covers of the given manifests. A circle ends where it closes. A name no op has is refused
// by the manifest check; here it stays a covered op of its own with the class of the op naming it, so a rule on that
// name still closes the op.
func NewCoverIndex(ms ...*manifest.Manifest) *CoverIndex {
	ix := &CoverIndex{ops: map[string][]core.OpRef{}, answers: map[string][]core.OpRef{}}
	for _, m := range ms {
		if m == nil {
			continue
		}
		byID := map[string][]manifest.Op{}
		for _, op := range m.Ops {
			byID[op.ID] = append(byID[op.ID], op)
		}
		for id, vs := range byID {
			var covers, answers []string
			for _, op := range vs {
				covers = append(covers, op.Covers...)
				if op.AnswersWith != nil {
					answers = append(answers, op.AnswersWith.Op)
				}
			}
			if out := reached(byID, id, covers); len(out) > 0 {
				ix.ops[id] = out
			}
			if out := reached(byID, id, answers); len(out) > 0 {
				ix.answers[id] = out
			}
		}
	}
	return ix
}

// reached returns the ops named by first and what they cover, for the op id.
func reached(byID map[string][]manifest.Op, id string, first []string) []core.OpRef {
	seen := map[string]bool{id: true}
	var out []core.OpRef
	for todo := first; len(todo) > 0; todo = todo[1:] {
		c := todo[0]
		if seen[c] {
			continue
		}
		seen[c] = true
		covered := byID[c]
		if len(covered) == 0 {
			unknown := byID[id][len(byID[id])-1]
			unknown.ID, unknown.Covers = c, nil
			covered = []manifest.Op{unknown}
		}
		for _, op := range covered {
			out = append(out, coveredRef(op))
			todo = append(todo, op.Covers...)
		}
	}
	slices.SortFunc(out, func(a, b core.OpRef) int {
		if c := strings.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		return a.Version - b.Version
	})
	return out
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

// covering returns the ids of the ops that no glob matches itself and that cover an op one of them matches, or answer
// with its item.
func (ix *CoverIndex) covering(gs globs) []string {
	if ix == nil {
		return nil
	}
	var out []string
	for _, ops := range []map[string][]core.OpRef{ix.ops, ix.answers} {
		for id, covered := range ops {
			if !gs.match(id) && slices.ContainsFunc(covered, func(o core.OpRef) bool { return gs.match(o.ID) }) {
				out = append(out, id)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
