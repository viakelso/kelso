package policy

import (
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen/filter"
)

// FieldMapIndex holds the connectors' field maps (10 Field maps) for the save-time checks of data rules and locks:
// a rule's path must reach a field some op it applies to declares, and a scope must name a partition some op
// declares, so a rule can't silently match nothing. Build it with NewFieldMapIndex from the registered manifests
// (contentcfg.FieldMaps does from the gateway's registry) and pass it with WithFieldMaps.
//
// The check is by shape (filter.Path.Shape): "headers[name=From].value" reaches the declared "headers[*].value". A
// path passes when its shape equals a declared path's, lies under one (a part of a declared field) or above one (a
// subtree holding a declared field). The candidate ops are those the rule's op globs match, every op without them;
// rules naming a connection are checked against every connector, since the document doesn't know which connector a
// label has.
type FieldMapIndex struct {
	ops  []indexedOp
	maps map[string]map[int]*manifest.ContentMap // by op id and op version
}

// FieldMap returns the field map of an op's newest version by op id (nil when the index has none). Several majors
// of a connector may declare the same op id in different versions; FieldMapAt picks one.
func (ix *FieldMapIndex) FieldMap(opID string) *manifest.ContentMap {
	if ix == nil {
		return nil
	}
	newest := -1
	var out *manifest.ContentMap
	for v, m := range ix.maps[opID] {
		if v > newest {
			newest, out = v, m
		}
	}
	return out
}

// FieldMapAt returns the field map of one version of an op (nil when the index has none).
func (ix *FieldMapIndex) FieldMapAt(opID string, version int) *manifest.ContentMap {
	if ix == nil {
		return nil
	}
	return ix.maps[opID][version]
}

type indexedOp struct {
	id         string
	shapes     []string // declared absolute paths, as shapes
	partitions []string // declared scope names
}

// NewFieldMapIndex indexes the field maps of the given manifests' read ops (and of any op with a content map).
func NewFieldMapIndex(ms ...*manifest.Manifest) *FieldMapIndex {
	ix := &FieldMapIndex{maps: map[string]map[int]*manifest.ContentMap{}}
	for _, m := range ms {
		if m == nil {
			continue
		}
		for _, op := range m.Ops {
			if op.Content == nil {
				continue
			}
			if ix.maps[op.ID] == nil {
				ix.maps[op.ID] = map[int]*manifest.ContentMap{}
			}
			if _, ok := ix.maps[op.ID][op.Version]; !ok {
				ix.maps[op.ID][op.Version] = op.Content
			}
			io := indexedOp{id: op.ID}
			add := func(p string) {
				// The whole output ("") is above every path; it would let any path pass.
				if pp, err := filter.ParsePath(p); err == nil && p != "" {
					io.shapes = append(io.shapes, pp.Shape())
				}
			}
			c := op.Content
			for _, p := range c.FreeText {
				add(p)
			}
			for k, v := range c.Authors {
				add(k)
				add(v)
			}
			for k := range c.PII {
				add(k)
			}
			if c.Conf != nil && c.Conf.FromField != "" {
				add(c.Conf.FromField)
			}
			for name, p := range c.Scope {
				add(p)
				io.partitions = append(io.partitions, name)
			}
			if it := c.Item; it != nil {
				join := func(rel string) string {
					switch {
					case rel == "":
						return it.Path
					case it.Path == "":
						return rel
					}
					return it.Path + "." + rel
				}
				add(it.Path)
				for _, rel := range []string{it.Sender, it.Subject, it.Headers} {
					if rel != "" {
						add(join(rel))
					}
				}
				for _, rel := range it.Keep {
					add(join(rel))
				}
				for _, rel := range it.Fields {
					add(join(rel))
				}
			}
			slices.Sort(io.shapes)
			io.shapes = slices.Compact(io.shapes)
			slices.Sort(io.partitions)
			ix.ops = append(ix.ops, io)
		}
	}
	return ix
}

// WithFieldMaps checks data rule paths and scopes against the connectors' field maps at save (see FieldMapIndex).
// A stored version that fails the check (a connector's field map changed in an upgrade) still loads, with a
// warning, like the other save-time checks.
func WithFieldMaps(ix *FieldMapIndex) Option { return func(o *options) { o.fieldMaps = ix } }

// candidates returns the indexed ops a rule with these op globs applies to.
func (ix *FieldMapIndex) candidates(ops List) ([]indexedOp, error) {
	if len(ops) == 0 {
		return ix.ops, nil
	}
	gs, err := compileGlobs(ops, globID)
	if err != nil {
		return nil, err
	}
	var out []indexedOp
	for _, op := range ix.ops {
		if gs.match(op.id) {
			out = append(out, op)
		}
	}
	return out, nil
}

// check runs the field-map checks over the masking section. Without an index it checks nothing.
func (ix *FieldMapIndex) check(o *options, doc *Document) error {
	if ix == nil || doc.Masking == nil {
		return nil
	}
	fail := func(err error) error {
		if o.report != nil {
			o.report(err)
			return nil
		}
		return err
	}
	for i, r := range doc.Masking.Rules {
		path := fmt.Sprintf("masking.rules[%d].match", i)
		cands, err := ix.candidates(r.Match.Op)
		if err != nil {
			return perr(path+".op", "invalid glob")
		}
		if len(r.Match.Op) > 0 && len(cands) == 0 {
			if err := fail(perr(path+".op", "matches no op with a field map")); err != nil {
				return err
			}
			continue
		}
		if r.Match.Path != "" && !reachesField(cands, r.Match.Path) {
			if err := fail(perr(path+".path", "reaches no field the field maps of the ops it applies to declare")); err != nil {
				return err
			}
		}
		if err := ix.checkScope(path+".scope", r.Match.Scope, cands, fail); err != nil {
			return err
		}
	}
	for i, l := range doc.Masking.Locks {
		if err := ix.checkScope(fmt.Sprintf("masking.locks[%d].scope", i), l.Scope, ix.ops, fail); err != nil {
			return err
		}
	}
	return nil
}

// callPartitions are the partitions the gateway sets per call from the connection itself, not from the output (the
// mailbox of a mail connection).
var callPartitions = []string{"mailbox"}

// checkScope refuses a scope naming, with any value but "*", a partition no candidate op declares: such a scope
// never matches, so the rule or lock would do nothing ("*" also matches an absent partition).
func (ix *FieldMapIndex) checkScope(path string, scope map[string]string, cands []indexedOp, fail func(error) error) error {
	keys := make([]string, 0, len(scope))
	for k := range scope {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if scope[k] == "*" || slices.Contains(callPartitions, k) {
			continue
		}
		found := slices.ContainsFunc(cands, func(op indexedOp) bool { return slices.Contains(op.partitions, k) })
		if !found {
			if err := fail(perr(path+"."+k, "no op it applies to declares this partition")); err != nil {
				return err
			}
		}
	}
	return nil
}

// reachesField reports whether a path, by shape, equals, lies under or lies above a field some candidate declares.
func reachesField(cands []indexedOp, path string) bool {
	pp, err := filter.ParsePath(path)
	if err != nil {
		return false
	}
	s := pp.Shape()
	for _, op := range cands {
		for _, d := range op.shapes {
			if s == d || under(s, d) || under(d, s) {
				return true
			}
		}
	}
	return false
}

// under reports whether shape a lies strictly under shape b ("" is the root, above everything).
func under(a, b string) bool {
	if b == "" {
		return a != ""
	}
	return strings.HasPrefix(a, b) && len(a) > len(b) && (a[len(b)] == '.' || a[len(b)] == '[')
}
