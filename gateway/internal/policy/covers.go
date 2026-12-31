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
	ops map[string][]coveredOp // by op id, whatever its version: the covered ops, by id and version
	// answers has, by op id, the ids of the read whose item the op's answer shows (manifest.Op.AnswersWith) and of what
	// that covers. A call isn't decided as those: the pipeline leaves the item out of the answer. Data rules on them hold
	// for it.
	answers map[string][]string
}

// coveredOp is an op another one covers.
type coveredOp struct {
	core.OpRef
	// when holds the parts of the input that make the call reach it, any of them; empty: every call does.
	when []manifest.CoversWhen
}

// NewCoverIndex indexes the covers of the given manifests. A circle ends where it closes. A name no op has is refused
// by the manifest check; here it stays a covered op of its own with the class of the op naming it, so a rule on that
// name still closes the op.
//
// Through several steps, only the first step's input is the call's. What a later step depends on is a field of another
// op, which the call doesn't have, so that step counts as taken.
func NewCoverIndex(ms ...*manifest.Manifest) *CoverIndex {
	ix := &CoverIndex{ops: map[string][]coveredOp{}, answers: map[string][]string{}}
	for _, m := range ms {
		if m == nil {
			continue
		}
		byID := map[string][]manifest.Op{}
		for _, op := range m.Ops {
			byID[op.ID] = append(byID[op.ID], op)
		}
		for id, vs := range byID {
			var answers []string
			for _, op := range vs {
				if op.AnswersWith != nil {
					answers = append(answers, op.AnswersWith.Op)
				}
			}
			for read := range reachedFrom(byID, id, answers) {
				ix.answers[id] = append(ix.answers[id], read)
			}
			always := reachedFrom(byID, id, everyCall(vs))
			when := map[string][]manifest.CoversWhen{}
			for _, op := range vs {
				for _, c := range op.CoversWhen {
					for reached := range reachedFrom(byID, id, []string{c.Op}) {
						if !always[reached] {
							when[reached] = append(when[reached], c)
						}
					}
				}
			}
			var out []coveredOp
			add := func(c string, when []manifest.CoversWhen) {
				covered := byID[c]
				if len(covered) == 0 {
					unknown := vs[len(vs)-1]
					unknown.ID = c
					covered = []manifest.Op{unknown}
				}
				for _, op := range covered {
					out = append(out, coveredOp{OpRef: coveredRef(op), when: when})
				}
			}
			for c := range always {
				add(c, nil)
			}
			for c, w := range when {
				add(c, w)
			}
			if len(out) == 0 {
				continue
			}
			slices.SortFunc(out, func(a, b coveredOp) int {
				if a, b := len(a.when) > 0, len(b.when) > 0; a != b { // what every call reaches comes first
					if b {
						return -1
					}
					return 1
				}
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

// everyCall lists the ops that every call of an op with the versions vs reaches in one step.
func everyCall(vs []manifest.Op) []string {
	var out []string
	for _, op := range vs {
		out = append(out, op.Covers...)
	}
	return out
}

// reachedFrom follows covers from the ops in first through any number of steps, first included and id left out.
func reachedFrom(byID map[string][]manifest.Op, id string, first []string) map[string]bool {
	seen := map[string]bool{}
	for todo := slices.Clone(first); len(todo) > 0; todo = todo[1:] {
		c := todo[0]
		if c == id || seen[c] {
			continue
		}
		seen[c] = true
		for _, op := range byID[c] {
			todo = append(todo, op.Covers...)
			for _, w := range op.CoversWhen {
				todo = append(todo, w.Op)
			}
		}
	}
	return seen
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

// Covered returns the ops the op id covers, for every call or for some (reachedBy). Callers must not modify it.
func (ix *CoverIndex) Covered(id string) []coveredOp {
	if ix == nil {
		return nil
	}
	return ix.ops[id]
}

// covering returns the ids of the ops that no glob matches itself and that cover, for every call, an op one of them
// matches, or answer with its item. Data rules follow it: only a write covers an op for some calls, and its results are
// not that op's.
func (ix *CoverIndex) covering(gs globs) []string {
	if ix == nil {
		return nil
	}
	var out []string
	for id, covered := range ix.ops {
		if !gs.match(id) && slices.ContainsFunc(covered, func(o coveredOp) bool { return len(o.when) == 0 && gs.match(o.ID) }) {
			out = append(out, id)
		}
	}
	for id, reads := range ix.answers {
		if !gs.match(id) && slices.ContainsFunc(reads, gs.match) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// reachedBy reports whether the call d reaches the covered op. A call that uses none of the parts it depends on doesn't,
// and only a validated input shows that: with a raw request, or with no arguments at all, it does.
func (c coveredOp) reachedBy(d *core.Descriptor) bool {
	return len(c.when) == 0 || d.Tier != core.TierOp || len(d.Args) == 0 ||
		slices.ContainsFunc(c.when, func(w manifest.CoversWhen) bool { return usesInput(d.Args, w) })
}

// usesInput reports whether args use the input field w names. They don't when the field isn't there, or is one of the
// texts in w.Not. Anything else counts as used: another type on the way to it, or a name that differs only in case,
// which a service may read as the same field.
func usesInput(args map[string]any, w manifest.CoversWhen) bool {
	var v any = args
	for name := range strings.SplitSeq(w.Input, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return true
		}
		for k := range m {
			if k != name && strings.EqualFold(k, name) {
				return true
			}
		}
		if v, ok = m[name]; !ok {
			return false
		}
	}
	text, ok := v.(string)
	return !ok || !slices.Contains(w.Not, text)
}
