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
	if !reflect.DeepEqual(rt, Route{Tool: t, RateGroup: rt.RateGroup, RateCost: rt.RateCost}) {
		return bad("a tool route has only a tool, a rate group and a rate cost")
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
		if out.finds(tool.Out, strings.Split(strings.ReplaceAll(f, "[*]", ".[*]"), "."), rt.Tool.Returns[f]) != declared {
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

// open returns schema s as an object and, if it has a reference, the schema that this names: both hold, so what stands beside
// a reference counts too. ok is false for a schema that can't be read.
func (w *schemaWalk) open(s any) (m map[string]any, ref []any, ok bool) {
	if w.steps--; w.steps < 0 {
		return nil, nil, false
	}
	if m, ok = s.(map[string]any); !ok {
		return nil, nil, false
	}
	at, isRef := m["$ref"]
	if !isRef {
		return m, nil, true
	}
	r, _ := at.(string)
	if r != "#" && !strings.HasPrefix(r, "#/") {
		return nil, nil, false
	}
	t := w.root
	for _, k := range strings.Split(r, "/")[1:] {
		o, _ := t.(map[string]any)
		t = o[strings.NewReplacer("~1", "/", "~0", "~").Replace(k)]
	}
	return m, []any{t}, true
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

// found is what a schema says about a field: nothing, that it can be there with the type asked for, or that it can't. Of
// schemas that hold together the greatest applies.
type found int

const (
	absent found = iota
	declared
	excluded
)

// finds returns what schema s says about the field at path with type t. "[*]" stands for the elements of a list. A schema that
// can't be read excludes the field.
func (w *schemaWalk) finds(s any, path []string, t string) found {
	if s == true {
		return absent
	}
	m, ref, ok := w.open(s)
	if !ok {
		return excluded
	}
	f := w.itself(m, path, t)
	for _, part := range append(ref, branches(m, "allOf")...) {
		if f == excluded {
			return f
		}
		f = max(f, w.finds(part, path, t))
	}
	for _, kw := range []string{"anyOf", "oneOf"} {
		parts := branches(m, kw)
		if len(parts) == 0 {
			continue
		}
		best := excluded // one part is enough, so the best of them applies
		for _, part := range parts {
			if x := w.finds(part, path, t); x == declared {
				best = declared
				break
			} else if x == absent {
				best = absent
			}
		}
		f = max(f, best)
	}
	return f
}

// itself is finds for m without its reference and combinations.
func (w *schemaWalk) itself(m map[string]any, path []string, t string) found {
	if len(path) == 0 {
		switch {
		case hasType(m, t):
			return declared
		case m["type"] == nil, t == "integer" && hasType(m, "number"):
			return absent
		}
		return excluded
	}
	key, holder := path[0], "object"
	if key == "[*]" {
		key, holder = "items", "array"
	}
	if m["type"] != nil && !hasType(m, holder) {
		return excluded
	}
	if holder == "array" {
		if hasKey(m, key) {
			return w.finds(m[key], path[1:], t)
		}
		return absent
	}
	if props, _ := m["properties"].(map[string]any); hasKey(props, key) {
		return w.finds(props[key], path[1:], t)
	}
	if rest, ok := m["additionalProperties"]; ok && w.finds(rest, path[1:], t) == excluded {
		return excluded
	}
	return absent
}

// takes reports whether schema s describes the value v: s allows it, and every member of an object in v is declared somewhere in
// what s says about that object. An undeclared member is refused even where JSON Schema lets it pass, since the server would
// ignore it.
func (w *schemaWalk) takes(s, v any) bool { return w.fits([]any{s}, nil, v, true) }

// fits reports whether v fits all of todo and the schemas of seen, which allow v already. declared asks for each member to be
// declared by one of them; without it only what they forbid counts. In a oneOf that is one part alone: two parts that each
// declare a half of v are two calls, not one.
func (w *schemaWalk) fits(todo []any, seen []map[string]any, v any, declared bool) bool {
	todo, seen = slices.Clip(todo), slices.Clip(seen) // the caller tries other parts with them
	for len(todo) > 0 {
		s := todo[0]
		todo = todo[1:]
		if s == true {
			continue
		}
		m, ref, ok := w.open(s)
		if !ok || !allows(m, v) {
			return false
		}
		seen = append(seen, m)
		todo = append(append(todo, ref...), branches(m, "allOf")...)
		if parts := branches(m, "anyOf"); len(parts) > 0 {
			parts = slices.DeleteFunc(parts, func(p any) bool { return !w.fits([]any{p}, nil, v, false) })
			if len(parts) == 0 {
				return false
			}
			todo = append(todo, parts...)
		}
		if parts := branches(m, "oneOf"); len(parts) > 0 {
			return slices.ContainsFunc(parts, func(p any) bool {
				return w.fits(append([]any{p}, todo...), seen, v, declared)
			})
		}
	}
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			of, free := memberSchemas(seen, k)
			if len(of) == 0 && declared || !w.fits(of, nil, x, declared && !free) {
				return false
			}
		}
	case []any:
		var of []any
		for _, m := range seen {
			if items, ok := m["items"]; ok {
				of = append(of, items)
			}
		}
		return !slices.ContainsFunc(v, func(x any) bool { return !w.fits(of, nil, x, declared) })
	}
	return true
}

// memberSchemas returns what the schemas ms of an object say about its member k: each one's property of that name or, where it
// has none, its schema for further members. free says that one of the latter takes values of any kind, so nothing in them can
// be declared.
func memberSchemas(ms []map[string]any, k string) (of []any, free bool) {
	for _, m := range ms {
		props, _ := m["properties"].(map[string]any)
		if p, ok := props[k]; ok {
			of = append(of, p)
			continue
		}
		if rest, _ := m["additionalProperties"].(map[string]any); len(rest) > 0 {
			of = append(of, rest)
			free = free || !slices.ContainsFunc([]string{"type", "properties", "items", "$ref", "allOf", "anyOf", "oneOf"},
				func(kw string) bool { return hasKey(rest, kw) })
		}
	}
	return of, free
}

// allows reports whether m itself allows v, without its combinations and without what it says about v's members.
func allows(m map[string]any, v any) bool {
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
		for _, r := range branches(m, "required") {
			if k, _ := r.(string); !hasKey(x, k) {
				return false
			}
		}
		props, _ := m["properties"].(map[string]any)
		for k := range x {
			if m["additionalProperties"] == false && !hasKey(props, k) {
				return false
			}
		}
	case []any:
		t = "array"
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

func hasKey(m map[string]any, k string) bool { _, ok := m[k]; return ok }

// MisfitReason returns the reason of a ToolMisfit in err's chain, "" without one.
func MisfitReason(err error) string {
	if e, ok := errors.AsType[*ToolMisfit](err); ok {
		return e.Reason
	}
	return ""
}
