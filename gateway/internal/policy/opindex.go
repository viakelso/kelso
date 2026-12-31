package policy

import (
	"context"
	"fmt"
	"slices"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// OpIndex is the categories of the ops of a workspace's connections as they are now: connection label, op id,
// categories (30 Categories). The store judges per-action overrides against it.
type OpIndex map[string]map[string]OpCategories

// OpCategories is an op's own categories, and what an override on it sets aside (07 Covered ops, Set by name).
type OpCategories struct {
	Own    []string
	covers []coveredOp // the ops it covers, for every call or for some
	// covered is their categories; coversExplicit that one of those is explicit, so that no
	// category's allow reached it. The store fills both in (withCovered).
	covered        []string
	coversExplicit bool
}

// NewOpIndex returns the index of the given categories: connection label, op id, categories.
func NewOpIndex(cats map[string]map[string][]string) OpIndex {
	ix := OpIndex{}
	for label, ops := range cats {
		ix[label] = make(map[string]OpCategories, len(ops))
		for id, own := range ops {
			ix[label][id] = OpCategories{Own: own}
		}
	}
	return ix
}

// withCovered fills in what the ops cover under the policies the store compiles.
func (s *Store) withCovered(ix OpIndex) OpIndex {
	var o options
	for _, f := range s.opts {
		f(&o)
	}
	for _, ops := range ix {
		for id, c := range ops {
			c.covers = o.covers.Covered(id)
			for _, op := range c.covers {
				c.covered = append(c.covered, op.Categories()...)
				c.coversExplicit = c.coversExplicit || op.Explicit
			}
			ops[id] = c
		}
	}
	return ix
}

// speaksAsPerson and explicit take a connection the index doesn't know as the stricter case.
func (ix OpIndex) speaksAsPerson(label string) bool {
	c, known := ix[label]
	_, person := c[core.OpsAsPerson]
	return person || !known
}

func (ix OpIndex) explicit(label, id string) bool {
	c, known := ix[label]
	return !known || slices.Contains(c[core.OpsExplicit].Own, id)
}

// OpCategoriesFunc returns the OpIndex of a workspace: every connection, whatever its state, with every op of its
// connector's major.
type OpCategoriesFunc func(ctx context.Context, wsp core.WorkspaceID) (OpIndex, error)

// UseOpCategories sets the op index of a store that is not in use yet (the gateway passes its catalog's). Without
// one, an override is judged only by the categories it records.
func (s *Store) UseOpCategories(f OpCategoriesFunc) {
	s.opCats = f
}

// UseReplay sets StoreConfig.Replay on a store that is not in use yet (the gateway's replay source reads
// connections through the catalog, which is built after the store).
func (s *Store) UseReplay(r ReplaySource) {
	s.replay = r
}

// opIndex reads the workspace's op index; nil without one. It is read before the policy transaction, as it reads
// the connections in a transaction of its own.
func (s *Store) opIndex(ctx context.Context, wsp core.WorkspaceID) (OpIndex, error) {
	if s.opCats == nil {
		return nil, nil
	}
	ix, err := s.opCats(ctx, wsp)
	return s.withCovered(ix), err
}

// with returns ix with other's ops added; an op in both has the categories of either.
func (ix OpIndex) with(other OpIndex) OpIndex {
	out := OpIndex{}
	for _, src := range []OpIndex{ix, other} {
		for label, ops := range src {
			if out[label] == nil {
				out[label] = map[string]OpCategories{}
			}
			for id, cats := range ops {
				merged := out[label][id]
				merged.Own = slices.Clone(merged.Own)
				for _, c := range cats.Own {
					if !slices.Contains(merged.Own, c) {
						merged.Own = append(merged.Own, c)
					}
				}
				sortCategories(merged.Own)
				merged.covers = append(slices.Clone(merged.covers), cats.covers...)
				merged.covered = append(slices.Clone(merged.covered), cats.covered...)
				merged.coversExplicit = merged.coversExplicit || cats.coversExplicit
				out[label][id] = merged
			}
		}
	}
	return out
}

// wideningReasons is WideningReasons, plus what an ask override does to its op as the op is now (ix). The document
// check judges an override by the categories it records, which the author may set to anything; an ask applies
// whenever it is no looser than the op's current categories, and on an explicit op a category's allow decided
// nothing before, so an ask recording other categories than the op's could open it without counting as a
// loosening. It also takes the place of the categories of what the op covers. An override kept exactly as prev had it changes nothing. (An allow override counts as a loosening
// unless it narrows one prev had, whatever it records.)
func wideningReasons(prev, next *Document, ix OpIndex) []string {
	out := WideningReasons(prev, next)
	if prev == nil || next == nil || next.Permissions == nil || len(ix) == 0 {
		return out
	}
	pp := prev.Permissions
	if pp == nil {
		pp = defaultPermissions()
	}
	for label, s := range next.Permissions.Services {
		_, existed := prev.Connections[label]
		for id, n := range s.Ops {
			if n.Permission != core.OutcomeAsk {
				continue // a deny never loosens; an allow counts as a loosening already
			}
			if o, had := pp.Services[label].Ops[id]; had && existed && o.Permission == n.Permission &&
				slices.Equal(o.Categories, n.Categories) {
				continue
			}
			was := func(c string) core.Outcome {
				switch {
				case !existed || c == manifest.CategoryOutward && pp.sendAsYou(label) == core.OutcomeDeny:
					return core.OutcomeDeny
				default:
					return pp.effective(label, c)
				}
			}
			op := ix[label][id]
			// A category's allow doesn't reach an explicit op, unless marked actions followed their categories.
			covers := op.coversExplicit && (!existed || pp.marked(label) != MarkedFollow)
			if slices.ContainsFunc(op.Own, func(c string) bool { return was(c) != core.OutcomeAsk }) ||
				slices.ContainsFunc(op.covered, func(c string) bool { return was(c) == core.OutcomeDeny }) || covers {
				out = append(out, fmt.Sprintf("permissions for %s: the override of %s is looser", label, id))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
