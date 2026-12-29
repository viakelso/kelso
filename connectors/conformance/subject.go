package conformance

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// LintSubjects checks each watch kind's subject declaration (manifest.WatchSubject) against the
// connector's Go side, which the manifest lint can't see:
//
//   - a field sourced from "{args.<name>}" is a property of the kind's argument schema;
//   - a field sourced from a JSON pointer resolves in the kind's read op output schema, inside one item;
//   - every op named takes every field as an input property of the same JSON type as its source, in every
//     version of the op the manifest lists.
//
// So subject.args are always a valid partial input of the ops the subject names.
func LintSubjects(c kit.Connector, m manifest.Manifest) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	ops := map[string][]kit.AnyOp{}
	for _, o := range c.Ops {
		d := o.Definition()
		ops[d.ID] = append(ops[d.ID], o)
	}
	kinds := map[string]kit.WatchKind{}
	for _, k := range c.Watches {
		kinds[k.Spec().Kind] = k
	}
	for _, name := range slices.Sorted(maps.Keys(m.Watches)) {
		w := m.Watches[name]
		if w.Subject == nil || len(w.Subject.Args) == 0 {
			continue
		}
		k, ok := kinds[name]
		if !ok {
			add("watches.%s: no Go watch kind", name)
			continue
		}
		args := decodeSchema(k.Spec().Args)
		read, item := itemSchema(m, c, w.Op)
		if item == nil {
			add("watches.%s.subject: the read op %s has no item schema", name, w.Op)
			continue
		}
		types := map[string][]string{}
		for _, f := range slices.Sorted(maps.Keys(w.Subject.Args)) {
			src, ok := manifest.ParseSubjectSource(w.Subject.Args[f])
			if !ok {
				add("watches.%s.subject.args.%s: invalid source", name, f)
				continue
			}
			var s *schemaNode
			if src.Arg != "" {
				s = args.prop(src.Arg)
				if s == nil {
					add("watches.%s.subject.args.%s: %s is not an argument of the kind", name, f, src.Arg)
					continue
				}
			} else if s = item.at(src.Pointer); s == nil {
				add("watches.%s.subject.args.%s: %s is not a field of %s's items", name, f, src.Pointer, read)
				continue
			}
			types[f] = s.scalarTypes()
			if len(types[f]) == 0 {
				add("watches.%s.subject.args.%s: the source is not a string, integer or boolean", name, f)
			}
		}
		for _, ref := range w.Subject.Ops {
			id, ver, _ := manifest.SubjectOp(ref)
			vs := slices.DeleteFunc(slices.Clone(ops[id]), func(o kit.AnyOp) bool {
				return ver != 0 && o.Definition().Version != ver // "<id>@<version>": that version only
			})
			if len(vs) == 0 {
				add("watches.%s.subject.ops: %s is not an op of the connector", name, ref)
			}
			for _, o := range vs {
				in := decodeSchema(o.Definition().InputSchema)
				for _, f := range slices.Sorted(maps.Keys(types)) {
					p := in.prop(f)
					switch {
					case p == nil:
						add("watches.%s.subject.ops: %s@%d has no input field %s", name, id, o.Definition().Version, f)
					case !slices.Equal(p.scalarTypes(), types[f]):
						add("watches.%s.subject.ops: %s@%d input %s is %v, the subject's source is %v", name, id,
							o.Definition().Version, f, p.scalarTypes(), types[f])
					}
				}
			}
		}
	}
	return out
}

// itemSchema returns the schema of one item of a read op's output (its identity's list pointer, then the array's
// items when the list is an array).
func itemSchema(m manifest.Manifest, c kit.Connector, ref string) (string, *schemaNode) {
	id, ver, err := manifest.ParseOpRef(ref)
	if err != nil {
		return ref, nil
	}
	var ident *manifest.ItemIdentity
	for _, o := range m.Ops {
		if o.ID == id && o.Version == ver {
			ident = o.Identity
		}
	}
	if ident == nil {
		return ref, nil
	}
	for _, o := range c.Ops {
		d := o.Definition()
		if d.ID != id || d.Version != ver {
			continue
		}
		s := decodeSchema(d.OutputSchema)
		if ident.List != "" {
			s = s.at(ident.List)
		}
		if s != nil && slices.Contains(s.scalarTypesAll(), "array") {
			s = s.Items
		}
		return ref, s
	}
	return ref, nil
}

// prop returns a property's schema.
func (n *schemaNode) prop(name string) *schemaNode {
	if n == nil {
		return nil
	}
	return n.Properties[name]
}

// at resolves a JSON pointer through properties (and an array's items for a numeric segment).
func (n *schemaNode) at(ptr string) *schemaNode {
	if ptr == "" {
		return n
	}
	for _, tok := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		if n == nil {
			return nil
		}
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		if p := n.Properties[tok]; p != nil {
			n = p
			continue
		}
		if n.Items != nil && tok != "" && strings.Trim(tok, "0123456789") == "" {
			n = n.Items
			continue
		}
		return nil
	}
	return n
}

// scalarTypesAll is the schema's types, null excluded, sorted.
func (n *schemaNode) scalarTypesAll() []string {
	if n == nil {
		return nil
	}
	var ts []string
	switch t := n.Type.(type) {
	case string:
		ts = []string{t}
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				ts = append(ts, s)
			}
		}
	}
	ts = slices.DeleteFunc(ts, func(s string) bool { return s == "null" })
	slices.Sort(ts)
	return ts
}

// scalarTypes is the schema's single scalar type (string, integer or boolean), or nil.
func (n *schemaNode) scalarTypes() []string {
	ts := n.scalarTypesAll()
	if len(ts) != 1 || (ts[0] != "string" && ts[0] != "integer" && ts[0] != "boolean") {
		return nil
	}
	return ts
}
