package changeset

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strconv"
)

// notSet stands for a field one side doesn't have.
const notSet = "(not set)"

// plainKey is an object key written as is in a field's path; any other is quoted (["github.issue.list"]), so a key
// with a dot never reads as two.
var plainKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// FieldNamer names a document's fields for people. Name is a field's name from its keys, "" where it has none (the
// field then shows its path); Value is one of its values as shown, "" to show it as is.
type FieldNamer interface {
	Name(keys []string) string
	Value(keys []string, v string) string
}

// FieldDiff lists the leaf fields that differ between two JSON documents, each with its value before and after
// ("allow → ask", notSet for a side without it), sorted by path ("services.telegram.write"). A list is one value.
// n, when given, names each field and its values ("telegram · Write: Allowed → Ask me"); a field it has no name for
// shows its path. It is what a settings item changes, as the review page and the passkey dialog show it (30 A
// proposed change set), whatever document the request sends whole. An empty before is an empty document.
func FieldDiff(before, after json.RawMessage, n FieldNamer) ([]Field, error) {
	b, err := leaves(before)
	if err != nil {
		return nil, err
	}
	a, err := leaves(after)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(a)+len(b))
	for p := range b {
		paths = append(paths, p)
	}
	for p := range a {
		if _, ok := b[p]; !ok {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	out := []Field{}
	for _, p := range paths {
		was, inB := b[p]
		is, inA := a[p]
		if inB && inA && was.value == is.value {
			continue
		}
		keys := was.keys
		if !inB {
			keys = is.keys
		}
		f := Field{Name: p, Value: sideOf(n, keys, was.value, inB) + " → " + sideOf(n, keys, is.value, inA)}
		if n != nil {
			if name := n.Name(keys); name != "" {
				f.Name = name
			}
		}
		out = append(out, f)
	}
	return out, nil
}

// sideOf is one side of a field's change: its value, named by n when n has a name for it, or notSet.
func sideOf(n FieldNamer, keys []string, v string, set bool) string {
	if !set {
		return notSet
	}
	if n != nil {
		if s := n.Value(keys, v); s != "" {
			return s
		}
	}
	return v
}

// leaf is one leaf of a document: its keys from the top, and its value as shown.
type leaf struct {
	keys  []string
	value string
}

// leaves maps each leaf of a JSON document, by path, to its keys and its value as shown: a string as is, anything
// else as compact JSON.
func leaves(doc json.RawMessage) (map[string]leaf, error) {
	out := map[string]leaf{}
	if len(bytes.TrimSpace(doc)) == 0 {
		return out, nil
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(doc))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	var walk func(path string, keys []string, v any)
	walk = func(path string, keys []string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				walk(join(path, k), append(slices.Clip(keys), k), e)
			}
		case string:
			out[path] = leaf{keys, x}
		default:
			raw, _ := json.Marshal(x)
			out[path] = leaf{keys, string(raw)}
		}
	}
	walk("", nil, v)
	return out, nil
}

func join(path, key string) string {
	if !plainKey.MatchString(key) {
		return path + "[" + strconv.Quote(key) + "]"
	}
	if path == "" {
		return key
	}
	return path + "." + key
}
