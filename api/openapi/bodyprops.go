package openapi

import (
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// BodyShape is the top level of an operation's JSON request body: the property names it takes, or Open when it takes
// names of its own (additionalProperties, patternProperties, a union, a body that isn't an object with properties).
type BodyShape struct {
	Names []string
	Open  bool
}

// BodyProperties returns, for each operation ("METHOD /route") with a JSON request body, its top-level shape. A
// step-up refuses a key a closed body doesn't name: encoding/json would decode a case- or
// Unicode-folded spelling of a property into it, while the statement the person signs reads keys exactly.
func BodyProperties(spec []byte) (map[string]BodyShape, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(spec, &doc); err != nil {
		return nil, fmt.Errorf("openapi: %w", err)
	}
	out := map[string]BodyShape{}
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
			schema := get(get(get(get(ops.Content[j+1], "requestBody"), "content"), jsonMedia), "schema")
			if schema == nil {
				continue
			}
			key := strings.ToUpper(ops.Content[j].Value) + " " + route
			var shape BodyShape
			if err := r.shape(schema, &shape, nil); err != nil {
				return nil, fmt.Errorf("openapi: %s: %w", key, err)
			}
			if len(shape.Names) == 0 {
				shape.Open = true
			}
			slices.Sort(shape.Names)
			shape.Names = slices.Compact(shape.Names)
			out[key] = shape
		}
	}
	return out, nil
}

// shape adds schema s's top-level property names to out, through $ref and allOf.
func (r resolver) shape(s *yaml.Node, out *BodyShape, seen []string) error {
	if s == nil || s.Kind != yaml.MappingNode {
		return nil
	}
	if ref := get(s, "$ref"); ref != nil {
		name, t, err := r.target(ref)
		if err != nil {
			return err
		}
		if slices.Contains(seen, name) {
			out.Open = true
			return nil
		}
		if err := r.shape(t, out, append(slices.Clone(seen), name)); err != nil {
			return err
		}
	}
	if all := get(s, "allOf"); all != nil {
		for _, m := range all.Content {
			if err := r.shape(m, out, seen); err != nil {
				return err
			}
		}
	}
	if props := get(s, "properties"); props != nil && props.Kind == yaml.MappingNode {
		for j := 0; j+1 < len(props.Content); j += 2 {
			out.Names = append(out.Names, props.Content[j].Value)
		}
	}
	if ap := get(s, "additionalProperties"); ap != nil && ap.Value != "false" {
		out.Open = true
	}
	for _, k := range []string{"patternProperties", "anyOf", "oneOf"} {
		if get(s, k) != nil {
			out.Open = true
		}
	}
	return nil
}
