package filter

// the reading context of a withheld value, so a
// release screens it again in place, under the op, path, scope and author it was read with.

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/screen"
)

// cseg is one segment of a concrete path: a key or an index.
type cseg struct {
	key   string
	idx   int
	isIdx bool
}

var errConcretePath = errors.New("filter: not a concrete path")

// concrete parses a concrete path as childKey and childIndex write it: bare keys after '.', "[n]" indexes and
// ["<JSON string>"] keys.
func concrete(path string) ([]cseg, error) {
	var out []cseg
	i := 0
	for i < len(path) {
		switch path[i] {
		case '.':
			if i == 0 || i == len(path)-1 || path[i+1] == '.' || path[i+1] == '[' {
				return nil, errConcretePath
			}
			i++
		case '[':
			if i+1 < len(path) && path[i+1] == '"' {
				dec := json.NewDecoder(strings.NewReader(path[i+1:]))
				var k string
				if err := dec.Decode(&k); err != nil {
					return nil, errConcretePath
				}
				end := i + 1 + int(dec.InputOffset())
				if end >= len(path) || path[end] != ']' {
					return nil, errConcretePath
				}
				out = append(out, cseg{key: k})
				i = end + 1
				continue
			}
			j := strings.IndexByte(path[i:], ']')
			if j < 0 {
				return nil, errConcretePath
			}
			n, err := strconv.Atoi(path[i+1 : i+j])
			if err != nil || n < 0 || n > 1<<24 {
				return nil, errConcretePath
			}
			out = append(out, cseg{idx: n, isIdx: true})
			i += j + 1
		default:
			j := i
			for j < len(path) && path[j] != '.' && path[j] != '[' {
				j++
			}
			out = append(out, cseg{key: path[i:j]})
			i = j
		}
	}
	return out, nil
}

// MaxContextBytes bounds the reading contexts built for one output, all values together. A value whose context
// would pass the bound gets none (it is then not kept, so never released): an output with many withheld values
// can't make the gateway seal and store more than this.
const MaxContextBytes = 8 << 20

// maxContextIndex bounds an array index on a value's path: a context's arrays are restored to their indexes at
// release (ContextDoc), so the index decides what that costs.
const maxContextIndex = 1 << 20

var errContextBudget = errors.New("filter: reading contexts over budget")

// Contexts builds the reading contexts of the values withheld from one output. A context keeps only what screening
// the value again depends on, so its size is the value's own, not the output's:
//
//   - the path to the value: of each object on it the key it follows, of each array on it the path's own element
//     (an array that keeps only that element, at an index above 0, holds it alone; ContextDoc puts it back);
//   - the field map's item that holds the value, whole: item classes and item-unit rules read its other fields;
//   - what the filter reads for the value's scope and author, found as the filter finds it (the same patterns,
//     pinned by the same bindings), at its place;
//   - at the end of the path, the span's text in place of the field when the value is a span.
//
// Everything else of the output (other items, other fields) is left out. All contexts of one output share a budget
// of MaxContextBytes.
type Contexts struct {
	root      any
	partition map[string]string
	op        screen.Op
	fm        screen.FieldMap
	item      *Path
	scope     []*Path
	authors   []*Path
	left      int
}

// NewContexts returns the context builder of output (JSON) as read by op on conn with the field map fm.
func NewContexts(conn screen.Connection, op screen.Op, fm screen.FieldMap, output []byte) (*Contexts, error) {
	root, err := decodeNumbers(output)
	if err != nil {
		return nil, err
	}
	return newContexts(root, conn.Partition, op, fm), nil
}

func newContexts(root any, partition map[string]string, op screen.Op, fm screen.FieldMap) *Contexts {
	c := &Contexts{root: root, partition: partition, op: op, fm: fm, left: MaxContextBytes}
	if fm.Item != nil {
		c.item = parseOrNil(fm.Item.Path)
		if c.item == nil && fm.Item.Path == "" {
			c.item = &Path{}
		}
	}
	for _, s := range sortedValues(fm.Scope) {
		if p := parseOrNil(s); p != nil {
			c.scope = append(c.scope, p)
		}
	}
	for _, s := range sortedValues(fm.Authors) {
		if p := parseOrNil(s); p != nil {
			c.authors = append(c.authors, p)
		}
	}
	return c
}

func sortedValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// For returns the reading context of the value at the concrete path; binds are the array indexes the filter bound
// when it found the field (its free-text pattern's wildcards, in order), which pin its author and scope reads.
func (c *Contexts) For(path string, binds []int) (*screen.WithheldContext, error) {
	return c.forValue(path, nil, binds, nil)
}

// forValue builds a context; scope adds the value's resolved partitions (the first value of each) to the call's,
// for a partition the context can't resolve again.
func (c *Contexts) forValue(path string, span *string, binds []int, scope map[string][]string) (*screen.WithheldContext, error) {
	segs, err := concrete(path)
	if err != nil {
		return nil, err
	}
	for _, s := range segs {
		if s.isIdx && s.idx > maxContextIndex {
			return nil, errConcretePath
		}
	}
	v, ok := lookup(c.root, segs)
	if !ok {
		return nil, errConcretePath
	}
	t := &cnode{}
	// The item holding the value, whole; then the value (a span's text in its field).
	itemAt := -1
	if c.item != nil {
		for i := 0; i <= len(segs); i++ {
			if matchesConcrete(c.item.segs, segs[:i]) {
				itemAt = i
			}
		}
	}
	var itemVal any
	if itemAt >= 0 {
		itemVal, _ = lookup(c.root, segs[:itemAt])
		t.put(segs[:itemAt], itemVal)
	}
	if span != nil {
		t.put(segs, *span)
	} else {
		t.put(segs, v)
	}
	// What the filter reads for the value's scope and author (scopeOf, collect): scope item-relative first, then
	// from the root pinned by binds, the first hit only when nothing pins it; an author's first hit.
	for _, p := range c.scope {
		if itemAt >= 0 && len(p.resolve(itemVal, "", nil)) > 0 {
			continue // inside the item, which is kept whole
		}
		hits := p.resolve(c.root, "", binds)
		if len(hits) > 1 && itemAt < 0 && len(binds) == 0 {
			hits = hits[:1]
		}
		if err := t.hits(hits); err != nil {
			return nil, err
		}
	}
	for _, p := range c.authors {
		if hits := p.resolve(c.root, "", binds); len(hits) > 0 {
			if err := t.hits(hits[:1]); err != nil {
				return nil, err
			}
		}
	}
	b, err := encodeRaw(t.emit(segs))
	if err != nil {
		return nil, err
	}
	if len(b) > c.left {
		c.left = 0
		return nil, errContextBudget
	}
	c.left -= len(b)
	part := maps.Clone(c.partition)
	for k, vs := range scope {
		if _, set := part[k]; !set && len(vs) > 0 {
			if part == nil {
				part = map[string]string{}
			}
			part[k] = vs[0]
		}
	}
	return &screen.WithheldContext{Op: screen.Op{ID: c.op.ID, Version: c.op.Version}, FieldMap: c.fm, Partition: part,
		Doc: b}, nil
}

// lookup is the value at segs under v.
func lookup(v any, segs []cseg) (any, bool) {
	for _, s := range segs {
		switch x := v.(type) {
		case map[string]any:
			c, ok := x[s.key]
			if s.isIdx || !ok {
				return nil, false
			}
			v = c
		case []any:
			if !s.isIdx || s.idx >= len(x) {
				return nil, false
			}
			v = x[s.idx]
		default:
			return nil, false
		}
	}
	return v, true
}

// matchesConcrete reports whether the pattern matches the concrete path exactly.
func matchesConcrete(pat []seg, at []cseg) bool {
	if len(pat) != len(at) {
		return false
	}
	for i, s := range pat {
		c := at[i]
		switch s.kind {
		case segKey:
			if c.isIdx || c.key != s.key {
				return false
			}
		case segIndex:
			if !c.isIdx || c.idx != s.idx {
				return false
			}
		case segAll, segSelect:
			if !c.isIdx {
				return false
			}
		}
	}
	return true
}

// cnode is a context under construction: the kept places of the output and their values.
type cnode struct {
	val  any
	set  bool
	keys map[string]*cnode
	idx  map[int]*cnode
}

func (n *cnode) put(segs []cseg, v any) {
	for _, s := range segs {
		var next *cnode
		if s.isIdx {
			if n.idx == nil {
				n.idx = map[int]*cnode{}
			}
			if next = n.idx[s.idx]; next == nil {
				next = &cnode{}
				n.idx[s.idx] = next
			}
		} else {
			if n.keys == nil {
				n.keys = map[string]*cnode{}
			}
			if next = n.keys[s.key]; next == nil {
				next = &cnode{}
				n.keys[s.key] = next
			}
		}
		n = next
	}
	n.val, n.set = v, true
}

// hits keeps each hit at its place.
func (n *cnode) hits(hs []hit) error {
	for _, h := range hs {
		segs, err := concrete(h.path)
		if err != nil {
			return err
		}
		for _, s := range segs {
			if s.isIdx && s.idx > maxContextIndex {
				return errConcretePath
			}
		}
		n.put(segs, h.val)
	}
	return nil
}

// emit is the kept document. spine is the rest of the value's path: an array on it that keeps only the path's own
// element, at an index above 0, holds that element alone (ContextDoc puts it back); every other array keeps its
// elements' places, the others null.
func (n *cnode) emit(spine []cseg) any {
	onSpine := func(key string, idx int, isIdx bool) bool {
		return len(spine) > 0 && spine[0].isIdx == isIdx && spine[0].key == key && spine[0].idx == idx
	}
	if n.set && n.keys == nil && n.idx == nil {
		return n.val
	}
	switch {
	case n.keys != nil:
		out := map[string]any{}
		if m, ok := n.val.(map[string]any); ok && n.set {
			maps.Copy(out, m)
		}
		for k, c := range n.keys {
			on := onSpine(k, 0, false)
			var rest []cseg
			if on {
				rest = spine[1:]
			}
			out[k] = c.emitOn(rest, on)
		}
		return out
	case n.idx != nil:
		var base []any
		if a, ok := n.val.([]any); ok && n.set {
			base = slices.Clone(a)
		}
		if len(spine) > 0 && spine[0].isIdx && spine[0].idx > 0 && len(n.idx) == 1 && base == nil {
			if c, ok := n.idx[spine[0].idx]; ok {
				return []any{c.emitOn(spine[1:], true)}
			}
		}
		top := len(base) - 1
		for i := range n.idx {
			top = max(top, i)
		}
		out := make([]any, top+1)
		copy(out, base)
		for i, c := range n.idx {
			var rest []cseg
			on := onSpine("", i, true)
			if on {
				rest = spine[1:]
			}
			out[i] = c.emitOn(rest, on)
		}
		return out
	}
	return n.val
}

// emitOn emits a child: on the spine with the rest of it, or off it (no spine).
func (n *cnode) emitOn(rest []cseg, on bool) any {
	if !on {
		return n.emit(nil)
	}
	return n.emit(rest)
}

// ContextFor returns the reading context of the value at the concrete path of output, for a screener outside this
// package with a single value to place; NewContexts serves many values of one output.
func ContextFor(conn screen.Connection, op screen.Op, fm screen.FieldMap, output []byte, path string) (*screen.WithheldContext, error) {
	c, err := NewContexts(conn, op, fm, output)
	if err != nil {
		return nil, err
	}
	return c.For(path, nil)
}

// ContextDoc returns the document a release screens: the context's document with every array on the value's
// concrete path put back at its index (the elements before it null), so path rules and bindings see the value
// where it was read.
func ContextDoc(wc *screen.WithheldContext, path string) ([]byte, error) {
	if wc == nil {
		return nil, errConcretePath
	}
	segs, err := concrete(path)
	if err != nil {
		return nil, err
	}
	root, err := decodeNumbers(wc.Doc)
	if err != nil {
		return nil, err
	}
	if root, err = restore(root, segs); err != nil {
		return nil, err
	}
	return encodeRaw(root)
}

// restore puts back the element an array on segs holds alone: an array of one element where the path's index is
// above 0. Any other array kept its elements' places.
func restore(v any, segs []cseg) (any, error) {
	if len(segs) == 0 {
		return v, nil
	}
	s := segs[0]
	switch x := v.(type) {
	case map[string]any:
		c, ok := x[s.key]
		if s.isIdx || !ok {
			return nil, errConcretePath
		}
		r, err := restore(c, segs[1:])
		x[s.key] = r
		return x, err
	case []any:
		if !s.isIdx || s.idx > maxContextIndex {
			return nil, errConcretePath
		}
		if s.idx < len(x) {
			r, err := restore(x[s.idx], segs[1:])
			x[s.idx] = r
			return x, err
		}
		if len(x) != 1 {
			return nil, errConcretePath
		}
		full := make([]any, s.idx+1)
		r, err := restore(x[0], segs[1:])
		full[s.idx] = r
		return full, err
	}
	return nil, errConcretePath
}

// ValueAt returns the JSON value at the concrete path of a screened document. Where something on the path was
// replaced by a marker (an item dropped whole, say), the marker is the value.
func ValueAt(doc []byte, path string) (json.RawMessage, error) {
	segs, err := concrete(path)
	if err != nil {
		return nil, err
	}
	v, err := decodeNumbers(doc)
	if err != nil {
		return nil, err
	}
	for _, s := range segs {
		switch x := v.(type) {
		case map[string]any:
			c, ok := x[s.key]
			if s.isIdx || !ok {
				return nil, errConcretePath
			}
			v = c
		case []any:
			if !s.isIdx || s.idx >= len(x) {
				return nil, errConcretePath
			}
			v = x[s.idx]
		case string:
			return encodeRaw(x)
		default:
			return nil, errConcretePath
		}
	}
	return encodeRaw(v)
}

// decodeNumbers decodes JSON keeping numbers as written.
func decodeNumbers(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("filter: trailing data")
	}
	return v, nil
}

// encodeRaw encodes v without HTML escaping and without the trailing newline.
func encodeRaw(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimRight(buf.Bytes(), "\n")), nil
}
