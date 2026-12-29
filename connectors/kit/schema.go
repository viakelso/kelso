package kit

import (
	"encoding/json"
	"math"
	"reflect"
)

// SchemaDialect is the JSON Schema dialect of every generated schema.
const SchemaDialect = "https://json-schema.org/draft/2020-12/schema"

// Schema returns the JSON Schema (2020-12) of a Go type as op inputs and outputs use it: objects are closed
// (additionalProperties false), fields without omitempty that are not pointers are required, descriptions come from
// doc tags, constraints from jsonschema tags, and the kelso tags of a field are listed in the "x-kelso" annotation.
// The output is deterministic (encoding/json sorts object keys).
func Schema(t reflect.Type) (json.RawMessage, error) {
	n, err := modelOf(t)
	if err != nil {
		return nil, err
	}
	s := n.schema(nil)
	s["$schema"] = SchemaDialect
	return json.Marshal(s)
}

func (n *node) schema(f *field) map[string]any {
	s := map[string]any{}
	var typ string
	switch n.kind {
	case kString:
		typ = "string"
	case kBool:
		typ = "boolean"
	case kInt:
		typ = "integer"
		if n.rt.Bits() < 64 {
			lo, hi := intBounds(n.rt)
			s["minimum"], s["maximum"] = lo, hi
		}
	case kUint:
		typ = "integer"
		s["minimum"] = 0
		if b := n.rt.Bits(); b < 64 {
			s["maximum"] = uint64(1)<<b - 1
		}
	case kFloat:
		typ = "number"
	case kTime:
		typ = "string"
		s["format"] = "date-time"
	case kBytes:
		typ = "string"
		s["contentEncoding"] = "base64"
	case kArray:
		typ = "array"
		s["items"] = n.elem.schema(nil)
	case kMap:
		typ = "object"
		s["additionalProperties"] = n.elem.schema(nil)
	case kObject:
		typ = "object"
		props := map[string]any{}
		required := []string{}
		for _, ff := range n.fields {
			props[ff.name] = ff.t.schema(ff)
			if ff.required {
				required = append(required, ff.name)
			}
		}
		s["properties"] = props
		s["additionalProperties"] = false
		if len(required) > 0 {
			s["required"] = required
		}
	case kAny:
		// any JSON value
	}
	if typ != "" {
		if n.nullable {
			s["type"] = []string{typ, "null"}
		} else {
			s["type"] = typ
		}
	}
	if f != nil {
		if f.doc != "" {
			s["description"] = f.doc
		}
		if tags := f.tags.list(); len(tags) > 0 {
			s["x-kelso"] = tags
		}
		if f.tags.sensitive {
			s["writeOnly"] = true
		}
		if f.cons.minItems != nil {
			s["minItems"] = *f.cons.minItems
		}
		if f.cons.maxItems != nil {
			s["maxItems"] = *f.cons.maxItems
		}
		target := s
		if n.kind == kArray {
			target = s["items"].(map[string]any)
		}
		f.cons.apply(target)
	}
	return s
}

func (c constraints) apply(s map[string]any) {
	if c.minLength != nil {
		s["minLength"] = *c.minLength
	}
	if c.maxLength != nil {
		s["maxLength"] = *c.maxLength
	}
	if c.minimum != nil {
		s["minimum"] = *c.minimum
	}
	if c.maximum != nil {
		s["maximum"] = *c.maximum
	}
	if c.pattern != "" {
		s["pattern"] = c.pattern
	}
	if len(c.enum) > 0 {
		s["enum"] = c.enum
	}
	if c.format != "" {
		s["format"] = c.format
	}
}

func intBounds(t reflect.Type) (int64, int64) {
	switch t.Bits() {
	case 8:
		return math.MinInt8, math.MaxInt8
	case 16:
		return math.MinInt16, math.MaxInt16
	case 32:
		return math.MinInt32, math.MaxInt32
	default:
		return math.MinInt64, math.MaxInt64
	}
}
