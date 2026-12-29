package taint

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// The output path grammar of screen.FieldMap, resolved over a decoded op output: dot-separated keys, "[*]" for every
// array element, "[n]" for one element and "[key=value]" for the element of an array of objects whose key equals
// value. Concrete paths are spelled exactly as the content filter spells them in the screening block ("items[3].body";
// a key the grammar can't spell is written ["<JSON string>"]), so the injection entries and the delimiter address
// the same fields as the filter's entries.

type segKind uint8

const (
	segKey segKind = iota
	segAll
	segIndex
	segSelect
)

type seg struct {
	kind segKind
	key  string
	idx  int
	val  string
}

// maxPathLen bounds a path pattern or a concrete path.
const maxPathLen = 4096

var errPath = errors.New("taint: bad path")

// parsePattern parses a field-map path pattern; "" is the whole output.
func parsePattern(s string) ([]seg, error) {
	if len(s) > maxPathLen {
		return nil, errPath
	}
	var segs []seg
	expectKey := true
	for i := 0; i < len(s); {
		switch s[i] {
		case '[':
			j := strings.IndexByte(s[i:], ']')
			if j < 0 {
				return nil, errPath
			}
			in := s[i+1 : i+j]
			switch {
			case in == "*":
				segs = append(segs, seg{kind: segAll})
			case in != "" && strings.Trim(in, "0123456789") == "":
				n, err := strconv.Atoi(in)
				if err != nil || n > 1<<24 {
					return nil, errPath
				}
				segs = append(segs, seg{kind: segIndex, idx: n})
			case strings.Contains(in, "="):
				k, v, _ := strings.Cut(in, "=")
				if k == "" {
					return nil, errPath
				}
				segs = append(segs, seg{kind: segSelect, key: k, val: v})
			default:
				return nil, errPath
			}
			i += j + 1
			expectKey = false
		case '.':
			if expectKey {
				return nil, errPath
			}
			i++
			expectKey = true
		default:
			if !expectKey {
				return nil, errPath
			}
			j := i
			for j < len(s) && s[j] != '.' && s[j] != '[' {
				if s[j] == ']' || s[j] == '=' || s[j] == '"' {
					return nil, errPath
				}
				j++
			}
			segs = append(segs, seg{kind: segKey, key: s[i:j]})
			i = j
			expectKey = false
		}
	}
	if expectKey && len(s) > 0 {
		return nil, errPath
	}
	return segs, nil
}

func plainKey(k string) bool { return k != "" && !strings.ContainsAny(k, `.[]="`) }

// childKey is the concrete path of key k under parent.
func childKey(parent, k string) string {
	if !plainKey(k) {
		b, _ := json.Marshal(k)
		return parent + "[" + string(b) + "]"
	}
	if parent == "" {
		return k
	}
	return parent + "." + k
}

func childIndex(parent string, i int) string { return parent + "[" + strconv.Itoa(i) + "]" }

// hit is one resolved location: its concrete path, value and the array indexes bound by "[*]" and selectors.
type hit struct {
	path  string
	val   any
	binds []int
}

// resolve returns every location segs match under root. With binds, the k-th "[*]" or selector segment is pinned
// to binds[k] when present, so an author path follows the field it belongs to.
func resolve(segs []seg, root any, binds []int) []hit {
	var out []hit
	var walk func(v any, i int, path string, b []int)
	walk = func(v any, i int, path string, b []int) {
		if i == len(segs) {
			out = append(out, hit{path: path, val: v, binds: slices.Clone(b)})
			return
		}
		s := segs[i]
		switch s.kind {
		case segKey:
			if m, ok := v.(map[string]any); ok {
				if c, ok := m[s.key]; ok {
					walk(c, i+1, childKey(path, s.key), b)
				}
			}
		case segIndex:
			if a, ok := v.([]any); ok && s.idx < len(a) {
				walk(a[s.idx], i+1, childIndex(path, s.idx), b)
			}
		case segAll, segSelect:
			a, ok := v.([]any)
			if !ok {
				return
			}
			k := len(b)
			for j, c := range a {
				if k < len(binds) && binds[k] != j {
					continue
				}
				if s.kind == segSelect && !selects(c, s.key, s.val) {
					continue
				}
				walk(c, i+1, childIndex(path, j), append(b, j))
			}
		}
	}
	walk(root, 0, "", nil)
	return out
}

func selects(v any, key, want string) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	got, ok := scalar(m[key])
	return ok && got == want
}

// scalar returns strings, numbers and booleans as text.
func scalar(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		return strconv.FormatBool(x), true
	}
	return "", false
}

// step is one step of a concrete path: a key, or an index when isIndex.
type step struct {
	key     string
	idx     int
	isIndex bool
}

// parseConcrete parses a concrete path as the filter spells it ("items[3].body", `a["x.y"][0]`).
func parseConcrete(s string) ([]step, error) {
	if len(s) > maxPathLen {
		return nil, errPath
	}
	var out []step
	expectKey := true
	for i := 0; i < len(s); {
		switch s[i] {
		case '[':
			if i+1 < len(s) && s[i+1] == '"' {
				dec := json.NewDecoder(strings.NewReader(s[i+1:]))
				var k string
				if err := dec.Decode(&k); err != nil {
					return nil, errPath
				}
				end := i + 1 + int(dec.InputOffset())
				if end >= len(s) || s[end] != ']' {
					return nil, errPath
				}
				out = append(out, step{key: k})
				i = end + 1
			} else {
				j := strings.IndexByte(s[i:], ']')
				if j < 0 {
					return nil, errPath
				}
				n, err := strconv.Atoi(s[i+1 : i+j])
				if err != nil || n < 0 {
					return nil, errPath
				}
				out = append(out, step{idx: n, isIndex: true})
				i += j + 1
			}
			expectKey = false
		case '.':
			if expectKey {
				return nil, errPath
			}
			i++
			expectKey = true
		default:
			if !expectKey {
				return nil, errPath
			}
			j := i
			for j < len(s) && s[j] != '.' && s[j] != '[' {
				j++
			}
			out = append(out, step{key: s[i:j]})
			i = j
			expectKey = false
		}
	}
	if expectKey && len(s) > 0 {
		return nil, errPath
	}
	return out, nil
}

// at returns the value at a concrete path and a setter for it; ok is false when the path doesn't exist.
func at(root *any, steps []step) (any, func(any), bool) {
	cur := root
	set := func(v any) { *root = v }
	for _, st := range steps {
		switch x := (*cur).(type) {
		case map[string]any:
			if st.isIndex {
				return nil, nil, false
			}
			c, ok := x[st.key]
			if !ok {
				return nil, nil, false
			}
			k := st.key
			set = func(v any) { x[k] = v }
			cur = &c
		case []any:
			if !st.isIndex || st.idx >= len(x) {
				return nil, nil, false
			}
			i := st.idx
			set = func(v any) { x[i] = v }
			cur = &x[i]
		default:
			return nil, nil, false
		}
	}
	return *cur, set, true
}

// pointerPath turns a JSON pointer ("/items/3") into the concrete path of the same location ("items[3]"), using
// the document to tell array indexes from keys.
func pointerPath(root any, ptr string) (string, bool) {
	if ptr == "" {
		return "", true
	}
	if !strings.HasPrefix(ptr, "/") {
		return "", false
	}
	path, v := "", root
	for _, tok := range strings.Split(ptr[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch x := v.(type) {
		case map[string]any:
			c, ok := x[tok]
			if !ok {
				return "", false
			}
			path, v = childKey(path, tok), c
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(x) {
				return "", false
			}
			path, v = childIndex(path, i), x[i]
		default:
			return "", false
		}
	}
	return path, true
}

// under reports whether concrete path p is at or below concrete path parent.
func under(p, parent string) bool {
	if parent == "" || p == parent {
		return true
	}
	return strings.HasPrefix(p, parent) && (p[len(parent)] == '.' || p[len(parent)] == '[')
}
