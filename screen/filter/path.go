package filter

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The output path grammar (screen.FieldMap): dot-separated keys, "[*]" for every array element, "[n]" for one
// element, "[key=value]" for the element of an array of objects whose key equals value. Concrete paths use indexes
// ("items[3].body"); a key that the grammar can't spell (empty, or with '.', '[', ']', '=' or '"') is written as
// ["<JSON string>"], so concrete paths are unambiguous whatever keys the data has.

type segKind uint8

const (
	segKey segKind = iota
	segAll
	segIndex
	segSelect
)

type seg struct {
	kind   segKind
	key    string // segKey; segSelect: the field name
	idx    int    // segIndex
	selVal string // segSelect
}

// Path is a parsed output path pattern.
type Path struct {
	raw  string
	segs []seg
}

// String returns the pattern as written.
func (p Path) String() string { return p.raw }

// MaxPathLen bounds a path pattern.
const MaxPathLen = 512

// ParsePath parses a path pattern. "" is the whole output.
func ParsePath(s string) (Path, error) {
	if len(s) > MaxPathLen {
		return Path{}, fmt.Errorf("filter: path longer than %d bytes", MaxPathLen)
	}
	p := Path{raw: s}
	i := 0
	expectKey := true
	for i < len(s) {
		switch c := s[i]; c {
		case '[':
			j := strings.IndexByte(s[i:], ']')
			if j < 0 {
				return Path{}, fmt.Errorf("filter: path %q: unclosed '['", s)
			}
			in := s[i+1 : i+j]
			switch {
			case in == "*":
				p.segs = append(p.segs, seg{kind: segAll})
			case in != "" && strings.Trim(in, "0123456789") == "":
				n, err := strconv.Atoi(in)
				if err != nil || n > 1<<24 {
					return Path{}, fmt.Errorf("filter: path %q: bad index", s)
				}
				p.segs = append(p.segs, seg{kind: segIndex, idx: n})
			case strings.Contains(in, "="):
				k, v, _ := strings.Cut(in, "=")
				if k == "" {
					return Path{}, fmt.Errorf("filter: path %q: empty selector key", s)
				}
				p.segs = append(p.segs, seg{kind: segSelect, key: k, selVal: v})
			default:
				return Path{}, fmt.Errorf("filter: path %q: bad selector %q", s, in)
			}
			i += j + 1
			expectKey = false
		case '.':
			if expectKey {
				return Path{}, fmt.Errorf("filter: path %q: empty key", s)
			}
			i++
			expectKey = true
		default:
			if !expectKey {
				return Path{}, fmt.Errorf("filter: path %q: missing '.' before key", s)
			}
			j := i
			for j < len(s) && s[j] != '.' && s[j] != '[' {
				if s[j] == ']' || s[j] == '=' || s[j] == '"' {
					return Path{}, fmt.Errorf("filter: path %q: bad character in key", s)
				}
				j++
			}
			p.segs = append(p.segs, seg{kind: segKey, key: s[i:j]})
			i = j
			expectKey = false
		}
	}
	if expectKey && len(s) > 0 {
		return Path{}, fmt.Errorf("filter: path %q: trailing '.'", s)
	}
	return p, nil
}

// plainKey reports whether a key can be written bare in a concrete path.
func plainKey(k string) bool {
	return k != "" && !strings.ContainsAny(k, `.[]="`)
}

// childKey returns the concrete path of key k under parent.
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

// childIndex returns the concrete path of element i under parent.
func childIndex(parent string, i int) string { return parent + "[" + strconv.Itoa(i) + "]" }

// hit is one resolved location: its concrete path, its value and the array indexes bound by "[*]" and selector
// segments, in order.
type hit struct {
	path  string
	val   any
	binds []int
}

// resolve returns every location p matches under root (whose concrete path is base). With binds, the k-th "[*]"
// or selector segment is pinned to binds[k] when present, so author and scope paths follow the field they belong
// to.
func (p Path) resolve(root any, base string, binds []int) []hit {
	var out []hit
	var walk func(v any, i int, path string, b []int)
	walk = func(v any, i int, path string, b []int) {
		if i == len(p.segs) {
			out = append(out, hit{path: path, val: v, binds: slices.Clone(b)})
			return
		}
		s := p.segs[i]
		switch s.kind {
		case segKey:
			m, ok := v.(map[string]any)
			if !ok {
				return
			}
			if c, ok := m[s.key]; ok {
				walk(c, i+1, childKey(path, s.key), b)
			}
		case segIndex:
			a, ok := v.([]any)
			if !ok || s.idx >= len(a) {
				return
			}
			walk(a[s.idx], i+1, childIndex(path, s.idx), b)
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
				if s.kind == segSelect && !selects(c, s.key, s.selVal) {
					continue
				}
				walk(c, i+1, childIndex(path, j), append(b, j))
			}
		}
	}
	walk(root, 0, base, nil)
	return out
}

func selects(v any, key, want string) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	got, ok := scalarString(m[key])
	return ok && got == want
}

// scalarString returns strings and numbers as text.
func scalarString(v any) (string, bool) {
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

// Shape is the pattern with every array step written as "[*]": two patterns with equal shapes reach the same
// fields of some output ("headers[name=From].value" and "headers[*].value" both have the shape "headers[*].value").
// The policy checks a data rule's path against the connector's field map by shape. Keys are written bare: a pattern
// key can't hold '.', '[', ']', '=' or '"' (ParsePath refuses them), so the shape is unambiguous.
func (p Path) Shape() string {
	var b strings.Builder
	for i, s := range p.segs {
		switch s.kind {
		case segKey:
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s.key)
		default:
			b.WriteString("[*]")
		}
	}
	return b.String()
}
