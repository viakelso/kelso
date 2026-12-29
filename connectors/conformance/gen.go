package conformance

import (
	"encoding/json"
	"math"
	"slices"
	"strconv"

	"pgregory.net/rapid"
)

// trickyStrings are values that try to leave a path segment, a query or a header, plus ordinary ones.
var trickyStrings = []string{
	"", "a", "kelso-test", "widgets", "1", "0", "-1", ".", "..", "../..", "a/b", "/", "%2e%2e", "%2F", "a%2Fb", "a\\b",
	"?x=1", "#frag", "a;b=c", "a b", "\r\nX-Injected: 1", "\x00", "\u202e", "ü", "../../user", "..%2f", "%00",
	"https://evil.example/", "//evil.example", "@evil.example", "*", "{owner}", "{{x}}", "graphql",
}

// genInput draws a JSON value for a JSON Schema (the subset the kit generates). Constraints steer the draw but are
// not always met: invalid inputs are part of the property (they must not produce requests either).
func genInput(rt *rapid.T, schema map[string]any, label string, depth int) any {
	if enum, ok := schema["enum"].([]any); ok && len(enum) > 0 && rapid.IntRange(0, 9).Draw(rt, label+"/enum?") > 0 {
		return rapid.SampledFrom(enum).Draw(rt, label+"/enum")
	}
	types := schemaTypes(schema)
	if len(types) == 0 {
		types = []string{"string", "integer", "boolean", "null"}
	}
	typ := rapid.SampledFrom(types).Draw(rt, label+"/type")
	if depth > 4 && (typ == "object" || typ == "array") {
		typ = "null"
	}
	switch typ {
	case "string":
		s := rapid.OneOf(
			rapid.SampledFrom(trickyStrings),
			rapid.StringMatching(`[a-z0-9._-]{1,16}`),
			rapid.String(),
		).Draw(rt, label)
		if n, ok := num(schema["maxLength"]); ok && rapid.IntRange(0, 9).Draw(rt, label+"/fit?") > 0 {
			r := []rune(s)
			s = string(r[:min(len(r), int(n))])
		}
		return s
	case "integer":
		lo, hi := -5.0, 1000.0
		if v, ok := num(schema["minimum"]); ok {
			lo = v
		}
		if v, ok := num(schema["maximum"]); ok {
			hi = v
		}
		hi = min(hi, lo+1e6)
		return rapid.Int64Range(int64(lo), int64(hi)).Draw(rt, label)
	case "number":
		return rapid.Float64Range(-1e6, 1e6).Draw(rt, label)
	case "boolean":
		return rapid.Bool().Draw(rt, label)
	case "array":
		items, _ := schema["items"].(map[string]any)
		n := rapid.IntRange(0, 3).Draw(rt, label+"/len")
		out := make([]any, n)
		for i := range out {
			out[i] = genInput(rt, items, label+"["+strconv.Itoa(i)+"]", depth+1)
		}
		return out
	case "object":
		out := map[string]any{}
		props, _ := schema["properties"].(map[string]any)
		required := map[string]bool{}
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				if s, ok := r.(string); ok {
					required[s] = true
				}
			}
		}
		names := make([]string, 0, len(props))
		for k := range props {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, k := range names {
			if !required[k] && !rapid.Bool().Draw(rt, label+"."+k+"?") {
				continue
			}
			ps, _ := props[k].(map[string]any)
			out[k] = genInput(rt, ps, label+"."+k, depth+1)
		}
		if ap, ok := schema["additionalProperties"].(map[string]any); ok && rapid.Bool().Draw(rt, label+"/extra?") {
			out[rapid.SampledFrom(trickyStrings).Draw(rt, label+"/key")] = genInput(rt, ap, label+"[k]", depth+1)
		}
		return out
	default:
		return nil
	}
}

func schemaTypes(s map[string]any) []string {
	switch t := s["type"].(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, x := range t {
			if str, ok := x.(string); ok {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
}

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, !math.IsNaN(x)
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return 0, false
}
