package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// Operations carried out by a tool (31 Operations through a tool): a route may name a tool of one of the connector's MCP
// servers instead of a method and a path. The operation stays kelso's own, with its class, its input and its answer; no
// owner pins the tool. In place of the pin, the broker compares the definition the server lists now with what the
// operation needs of it (Op.ToolFits), before each call.

// ToolRoute is a route's tool and what the operation needs of it.
type ToolRoute struct {
	// Name is the tool's address (ToolAddress).
	Name string `json:"name"`
	// Returns are the fields of the tool's structured answer the operation reads, with their JSON types: "threads[*].id".
	// The server's output schema has to have each one.
	Returns map[string]string `json:"returns,omitempty"`
	// Hints are annotations of the tool that have to stay as they were when the operation was classified. They never
	// give a class: a changed one stops the operation.
	Hints map[string]bool `json:"hints,omitempty"`
}

var toolHints = []string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}

var toolTypes = []string{"string", "integer", "number", "boolean", "object", "array"}

var toolFieldRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\[\*\])*(\.[A-Za-z_][A-Za-z0-9_]*(\[\*\])*)*$`)

// OpTool returns op's route for the tool at address.
func OpTool(op Op, address string) (Route, bool) {
	i := slices.IndexFunc(op.Routes, func(rt Route) bool { return rt.Tool != nil && rt.Tool.Name == address })
	if i < 0 {
		return Route{}, false
	}
	return op.Routes[i], true
}

// UsesTools reports whether op has a route that is a tool.
func UsesTools(op Op) bool {
	return slices.ContainsFunc(op.Routes, func(rt Route) bool { return rt.Tool != nil })
}

// checkToolRoute checks a tool route by itself. NewRouter runs it too, so a manifest that skipped lint can't widen one.
func checkToolRoute(m Manifest, op Op, rt Route) error {
	t := rt.Tool
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: op %q: "+format, append([]any{ErrInvalidRoutes, OpRef(op)}, a...)...)
	}
	if !reflect.DeepEqual(rt, Route{Tool: t, RateGroup: rt.RateGroup}) {
		return bad("a tool route has only a tool and a rate group")
	}
	if IsDownload(op) || IsUpload(op) {
		return bad("a tool carries no file")
	}
	server, _ := SplitTool(t.Name)
	if _, ok := m.MCPServer(server); !ok || !ValidToolAddress(t.Name) {
		return bad("%q is no tool of the connector's MCP servers", t.Name)
	}
	for f, typ := range t.Returns {
		if !toolFieldRE.MatchString(f) || !slices.Contains(toolTypes, typ) {
			return bad("returns maps a field (\"items[*].id\") to its JSON type")
		}
	}
	for h, v := range t.Hints {
		if !slices.Contains(toolHints, h) {
			return bad("unknown hint %q", h)
		}
		if op.Kind == KindRead && (h == "readOnlyHint" && !v || h == "destructiveHint" && v) {
			return bad("a read's tool isn't one that changes something")
		}
	}
	return nil
}

// ToolMisfit says why a tool no longer fits the operation. Its text is made of the manifest's words only, never the
// server's.
type ToolMisfit struct{ Reason string }

func (e *ToolMisfit) Error() string { return e.Reason }

func misfit(format string, a ...any) error { return &ToolMisfit{Reason: fmt.Sprintf(format, a...)} }

// ToolFits checks the tool of op's route rt among the definitions its server lists: exactly one has the name, it takes args,
// its answer has the fields the operation reads, and its hints are as stated. Anything else about the tool may change.
func (o Op) ToolFits(rt Route, tools []json.RawMessage, args json.RawMessage) error {
	_, name := SplitTool(rt.Tool.Name)
	var def json.RawMessage
	for _, t := range tools {
		d, n, err := ToolDefinition(t)
		if err != nil || n != name {
			continue
		}
		if def != nil {
			return misfit("the server lists it twice")
		}
		def = d
	}
	if def == nil {
		return misfit("the server doesn't list it")
	}
	var tool struct {
		In          any            `json:"inputSchema"`
		Out         any            `json:"outputSchema"`
		Annotations map[string]any `json:"annotations"`
	}
	var sent any
	if decodeNumbers(def, &tool) != nil || decodeNumbers(args, &sent) != nil {
		return misfit("its definition can't be read")
	}
	if ro, stated := tool.Annotations["readOnlyHint"].(bool); o.Kind == KindRead && stated && !ro {
		return misfit("it is marked as one that changes something")
	}
	for _, h := range toolHints {
		if want, ok := rt.Tool.Hints[h]; ok {
			if got, stated := tool.Annotations[h].(bool); !stated || got != want {
				return misfit("it is no longer marked %s: %t", h, want)
			}
		}
	}
	in := schemaWalk{root: tool.In, steps: maxSchemaSteps}
	if _, ok := tool.In.(map[string]any); !ok || !in.takes(tool.In, sent) {
		return misfit("it no longer takes what kelso sends, or needs more")
	}
	for _, f := range sortedKeys(rt.Tool.Returns) {
		out := schemaWalk{root: tool.Out, steps: maxSchemaSteps}
		if !out.has(tool.Out, strings.Split(strings.ReplaceAll(f, "[*]", ".[*]"), "."), rt.Tool.Returns[f]) {
			return misfit("its answer no longer has %s (%s)", f, rt.Tool.Returns[f])
		}
	}
	return nil
}

func decodeNumbers(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}

// maxSchemaSteps bounds the walk over a server's schema, whose references may go in circles. A walk that ends there
// found nothing.
const maxSchemaSteps = 10000

// schemaWalk reads the part of JSON Schema that says which fields there are: type, properties, required, items, enum,
// additionalProperties, local references and combinations. Other keywords (a pattern, a length) are left to the server.
type schemaWalk struct {
	root  any
	steps int
}

// resolve follows s's reference, if it has one. ok is false for a schema that can't be read.
func (w *schemaWalk) resolve(s any) (m map[string]any, ok bool) {
	for {
		if w.steps--; w.steps < 0 {
			return nil, false
		}
		if m, ok = s.(map[string]any); !ok {
			return nil, false
		}
		ref, isRef := m["$ref"]
		if !isRef {
			return m, true
		}
		r, _ := ref.(string)
		if r != "#" && !strings.HasPrefix(r, "#/") {
			return nil, false
		}
		s = w.root
		for _, k := range strings.Split(r, "/")[1:] {
			o, _ := s.(map[string]any)
			s = o[strings.NewReplacer("~1", "/", "~0", "~").Replace(k)]
		}
	}
}

// branches returns the schemas a combination lists.
func branches(m map[string]any, keys ...string) (out []any) {
	for _, k := range keys {
		l, _ := m[k].([]any)
		out = append(out, l...)
	}
	return out
}

// hasType reports whether m states type t, alone or in a list.
func hasType(m map[string]any, t string) bool {
	is := func(v any) bool { return v == t || t == "number" && v == "integer" }
	l, _ := m["type"].([]any)
	return is(m["type"]) || slices.ContainsFunc(l, is)
}

// has reports whether an answer of schema s can hold the field at path with type t. "[*]" stands for the elements of a list.
func (w *schemaWalk) has(s any, path []string, t string) bool {
	m, ok := w.resolve(s)
	if !ok {
		return false
	}
	switch {
	case len(path) == 0:
		if hasType(m, t) {
			return true
		}
	case path[0] == "[*]":
		if w.has(m["items"], path[1:], t) {
			return true
		}
	default:
		if p, _ := m["properties"].(map[string]any); p[path[0]] != nil && w.has(p[path[0]], path[1:], t) {
			return true
		}
	}
	return slices.ContainsFunc(branches(m, "anyOf", "oneOf", "allOf"), func(b any) bool { return w.has(b, path, t) })
}

// takes reports whether schema s describes the value v: every member is a field the schema names, and none it requires
// is missing. A member the schema doesn't name is refused even where JSON Schema lets it pass, since the server would ignore it.
func (w *schemaWalk) takes(s, v any) bool {
	if s == true {
		return true
	}
	m, ok := w.resolve(s)
	if !ok || !w.takesOwn(m, v) {
		return false
	}
	for _, b := range branches(m, "allOf") {
		if !w.takes(b, v) {
			return false
		}
	}
	some := branches(m, "anyOf", "oneOf")
	return len(some) == 0 || slices.ContainsFunc(some, func(b any) bool { return w.takes(b, v) })
}

// takesOwn is takes without the schema's combinations.
func (w *schemaWalk) takesOwn(m map[string]any, v any) bool {
	if enum, ok := m["enum"].([]any); ok && !slices.ContainsFunc(enum, func(e any) bool { return reflect.DeepEqual(e, v) }) {
		return false
	}
	t := ""
	switch x := v.(type) {
	case nil:
		t = "null"
	case string:
		t = "string"
	case bool:
		t = "boolean"
	case json.Number:
		t = "number"
		if _, err := x.Int64(); err != nil && hasType(m, "integer") && !slices.Contains(typeList(m), "number") {
			return false
		}
	case map[string]any:
		t = "object"
		if !w.takesMembers(m, x) {
			return false
		}
	case []any:
		t = "array"
		if items, ok := m["items"]; ok && slices.ContainsFunc(x, func(e any) bool { return !w.takes(items, e) }) {
			return false
		}
	}
	return m["type"] == nil || hasType(m, t)
}

func typeList(m map[string]any) []string {
	var out []string
	l, _ := m["type"].([]any)
	for _, v := range append(l, m["type"]) {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (w *schemaWalk) takesMembers(m, v map[string]any) bool {
	for _, r := range branches(m, "required") {
		if k, _ := r.(string); !hasKey(v, k) {
			return false
		}
	}
	props, named := m["properties"].(map[string]any)
	rest, open := m["additionalProperties"].(map[string]any)
	if !named && !open {
		return m["additionalProperties"] != false || len(v) == 0
	}
	for k, x := range v {
		switch p, ok := props[k]; {
		case ok && !w.takes(p, x), !ok && (!open || !w.takes(rest, x)):
			return false
		}
	}
	return true
}

func hasKey(m map[string]any, k string) bool { _, ok := m[k]; return ok }

// MisfitReason returns the reason of a ToolMisfit in err's chain, "" without one.
func MisfitReason(err error) string {
	if e, ok := errors.AsType[*ToolMisfit](err); ok {
		return e.Reason
	}
	return ""
}
