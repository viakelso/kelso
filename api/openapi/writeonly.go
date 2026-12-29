package openapi

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Item is the path segment that stands for every item of an array in a write-only path.
const Item = "*"

// WriteOnlyPaths returns, for each operation ("METHOD /route" as the document writes it) whose JSON request body
// holds a property the schema marks writeOnly (a provider's client_secret), the paths of those properties in the
// body, sorted: values a client sends and the gateway never shows again. A step-up binds the value at each path by
// its digest (docs/design/36-contracts.md, Step-up request hash). A path is the property names from the body down, with
// Item for an array's items. Only these positions are write-only: a key of the same name elsewhere, such as a url in
// a free-form object (a personal policy's rules, a watch's args), is kept as it is.
//
// A property is writeOnly when its schema says so, through a $ref to a component schema or an allOf member that does.
// A write-only value without a fixed position (under additionalProperties or patternProperties, one member of an
// anyOf or oneOf, inside a recursive schema, or the whole body), a property marked both readOnly and writeOnly, a
// $ref this document does not resolve, a request body given as a $ref and a writeOnly property in a body that is not
// JSON are refused.
//
// Generated from it by `make generate`: sdk/go/writeonly_gen.go and web/packages/sdk-ts/src/gen/writeonly.ts.
func WriteOnlyPaths(spec []byte) (map[string][][]string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(spec, &doc); err != nil {
		return nil, fmt.Errorf("openapi: %w", err)
	}
	out := map[string][][]string{}
	if len(doc.Content) != 1 {
		return out, nil
	}
	root := doc.Content[0]
	r := resolver{schemas: map[string]*yaml.Node{}, cyclic: map[string]bool{}}
	if c := get(get(root, "components"), "schemas"); c != nil && c.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(c.Content); i += 2 {
			r.schemas[c.Content[i].Value] = c.Content[i+1]
		}
	}
	paths := get(root, "paths")
	if paths == nil || paths.Kind != yaml.MappingNode {
		return out, nil
	}
	for i := 0; i+1 < len(paths.Content); i += 2 {
		route, ops := paths.Content[i].Value, paths.Content[i+1]
		if ops.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(ops.Content); j += 2 {
			key := strings.ToUpper(ops.Content[j].Value) + " " + route
			w, err := r.bodyPaths(get(ops.Content[j+1], "requestBody"))
			if err != nil {
				return nil, fmt.Errorf("openapi: %s: %w", key, err)
			}
			if len(w) > 0 {
				out[key] = w
			}
		}
	}
	// A recursive schema has no fixed set of positions: one that holds a write-only value is refused.
	for _, name := range slices.Sorted(maps.Keys(r.cyclic)) {
		w, err := r.paths(r.schemas[name], []string{name}, []string{name})
		if err != nil {
			return nil, fmt.Errorf("openapi: %w", err)
		}
		if len(w) > 0 {
			return nil, fmt.Errorf("openapi: the recursive schema %s holds a writeOnly value", name)
		}
	}
	return out, nil
}

// jsonMedia is the media type of the request bodies a step-up hashes.
const jsonMedia = "application/json"

// bodyPaths returns the write-only paths of a request body: those of its JSON schema. A request body given as a $ref,
// and a writeOnly property in another media type (which a step-up never hashes, so the mark would bind nothing), are
// refused rather than skipped.
func (r resolver) bodyPaths(rb *yaml.Node) ([][]string, error) {
	if rb == nil {
		return nil, nil
	}
	if get(rb, "$ref") != nil {
		return nil, fmt.Errorf("a request body given as a $ref (line %d): write it inline", rb.Line)
	}
	content := get(rb, "content")
	if content == nil || content.Kind != yaml.MappingNode {
		return nil, nil
	}
	var out [][]string
	for i := 0; i+1 < len(content.Content); i += 2 {
		media := content.Content[i].Value
		w, err := r.paths(get(content.Content[i+1], "schema"), nil, nil)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", media, err)
		}
		if media == jsonMedia {
			out = w
		} else if len(w) > 0 {
			return nil, fmt.Errorf("%s: a writeOnly property in a body that is not %s (%s)", media, jsonMedia, show(w[0]))
		}
	}
	return out, nil
}

// resolver follows the document's component schemas.
type resolver struct {
	schemas map[string]*yaml.Node
	cyclic  map[string]bool // schemas a walk met again inside themselves
}

const schemaRef = "#/components/schemas/"

// target resolves a $ref to a component schema.
func (r resolver) target(ref *yaml.Node) (string, *yaml.Node, error) {
	name, ok := strings.CutPrefix(ref.Value, schemaRef)
	t := r.schemas[name]
	if !ok || t == nil {
		return "", nil, fmt.Errorf("$ref %q does not resolve to a component schema", ref.Value)
	}
	return name, t, nil
}

// paths returns the write-only paths in schema s, which sits at prefix; stack is the component schemas the walk is
// inside. The paths are sorted and distinct.
func (r resolver) paths(s *yaml.Node, prefix, stack []string) ([][]string, error) {
	if s == nil || s.Kind != yaml.MappingNode {
		return nil, nil
	}
	w, err := r.marked(s, "writeOnly", nil)
	if err != nil {
		return nil, err
	}
	if w {
		ro, err := r.marked(s, "readOnly", nil)
		switch {
		case err != nil:
			return nil, err
		case ro:
			return nil, fmt.Errorf("%s is both readOnly and writeOnly", show(prefix))
		case len(prefix) == 0:
			return nil, fmt.Errorf("the whole request body is writeOnly (line %d)", s.Line)
		}
		return [][]string{slices.Clone(prefix)}, nil
	}
	var out [][]string
	add := func(p [][]string, err error) error {
		out = append(out, p...)
		return err
	}
	if ref := get(s, "$ref"); ref != nil {
		name, t, err := r.target(ref)
		if err != nil {
			return nil, err
		}
		if slices.Contains(stack, name) {
			r.cyclic[name] = true
		} else if err := add(r.paths(t, prefix, append(slices.Clone(stack), name))); err != nil {
			return nil, err
		}
	}
	if all := get(s, "allOf"); all != nil {
		for _, m := range all.Content {
			if err := add(r.paths(m, prefix, stack)); err != nil {
				return nil, err
			}
		}
	}
	if props := get(s, "properties"); props != nil && props.Kind == yaml.MappingNode {
		for j := 0; j+1 < len(props.Content); j += 2 {
			if err := add(r.paths(props.Content[j+1], append(slices.Clone(prefix), props.Content[j].Value), stack)); err != nil {
				return nil, err
			}
		}
	}
	if items := get(s, "items"); items != nil {
		if err := add(r.paths(items, append(slices.Clone(prefix), Item), stack)); err != nil {
			return nil, err
		}
	}
	// Positions without a fixed name, and values a schema may or may not be: a write-only value there is refused.
	var loose []*yaml.Node
	if ap := get(s, "additionalProperties"); ap != nil {
		loose = append(loose, ap)
	}
	if pp := get(s, "patternProperties"); pp != nil && pp.Kind == yaml.MappingNode {
		for j := 1; j < len(pp.Content); j += 2 {
			loose = append(loose, pp.Content[j])
		}
	}
	for _, k := range []string{"anyOf", "oneOf"} {
		if alt := get(s, k); alt != nil {
			loose = append(loose, alt.Content...)
		}
	}
	for _, l := range loose {
		p, err := r.paths(l, append(slices.Clone(prefix), Item), stack)
		if err != nil {
			return nil, err
		}
		if len(p) > 0 {
			return nil, fmt.Errorf("a writeOnly value without a fixed position under %s (line %d)", show(prefix), l.Line)
		}
	}
	slices.SortFunc(out, slices.Compare)
	return slices.CompactFunc(out, slices.Equal), nil
}

// marked reports whether schema s sets the boolean keyword key (writeOnly or readOnly): by itself, its $ref's or an
// allOf member's.
func (r resolver) marked(s *yaml.Node, key string, seen []string) (bool, error) {
	if s == nil || s.Kind != yaml.MappingNode {
		return false, nil
	}
	if w := get(s, key); w != nil && w.Value == "true" {
		return true, nil
	}
	if ref := get(s, "$ref"); ref != nil {
		name, t, err := r.target(ref)
		if err != nil {
			return false, err
		}
		if !slices.Contains(seen, name) {
			if w, err := r.marked(t, key, append(slices.Clone(seen), name)); w || err != nil {
				return w, err
			}
		}
	}
	if all := get(s, "allOf"); all != nil {
		for _, m := range all.Content {
			if w, err := r.marked(m, key, seen); w || err != nil {
				return w, err
			}
		}
	}
	return false, nil
}

// show is a path for a message.
func show(p []string) string {
	if len(p) == 0 {
		return "the body"
	}
	return strings.Join(p, ".")
}

// get returns the value of key in mapping n, or nil.
func get(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
