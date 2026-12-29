package mcpserver_test

import (
	"encoding/json"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/screen"
)

// validator resolves a tool's outputSchema the way a strict client does before it checks structuredContent.
func validator(t *testing.T, tl *mcp.Tool) *jsonschema.Resolved {
	t.Helper()
	b, err := json.Marshal(tl.OutputSchema)
	if err != nil {
		t.Fatal(err)
	}
	var s jsonschema.Schema
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatalf("%s: output schema doesn't decode: %v\n%s", tl.Name, err, b)
	}
	rs, err := s.Resolve(nil)
	if err != nil {
		t.Fatalf("%s: output schema doesn't resolve: %v\n%s", tl.Name, err, b)
	}
	return rs
}

// described is op's result schema as kelso_op_describe gives it (direct tools are compact: no outputSchema), as a
// tool for validator.
func described(t *testing.T, cs *mcp.ClientSession, op string) *mcp.Tool {
	t.Helper()
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolOpDescribe, Arguments: map[string]any{"op": op}})
	if err != nil || res.IsError {
		t.Fatalf("describe %s: %v %+v", op, err, res)
	}
	return &mcp.Tool{Name: op, OutputSchema: structured(t, res)["output_schema"]}
}

func instance(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestScreenedResultsMatchTheOutputSchema: when screening acts (a marker where a boolean was, a withheld string, a
// dropped field), the structuredContent still validates against the tool's advertised outputSchema, as strict
// clients check it.
func TestScreenedResultsMatchTheOutputSchema(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okRepo
	w.filter.Func = func(_ screen.Connection, _ screen.Op, _ screen.FieldMap, out []byte) (screen.FilteredOutput, screen.Screening) {
		var m map[string]any
		if err := json.Unmarshal(out, &m); err != nil {
			t.Error(err)
		}
		m["private"] = "[kelso:masked flag ****]"
		m["full_name"] = "[kelso:withheld injection w_9f2k]"
		m["owner"] = "[kelso:removed auth-mail: sign-in code]"
		delete(m, "name")
		b, _ := json.Marshal(m)
		return screen.FilteredOutput{JSON: b}, screen.Screening{Pipeline: "fake", Fields: []screen.FieldScreening{},
			Unscreened: []string{}}
	}
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var get *mcp.Tool
	for _, tl := range tools.Tools {
		if tl.Name == "github_repo_get" {
			get = tl
		}
	}
	if get == nil {
		t.Fatal("github_repo_get missing")
	}
	if get.OutputSchema != nil {
		t.Fatal("a direct tool sends no outputSchema")
	}
	rs := validator(t, described(t, cs, "github.repo.get"))
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "github_repo_get",
		Arguments: map[string]any{"owner": "acme", "name": "api"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	sc := instance(t, res.StructuredContent)
	if data := sc.(map[string]any)["data"].(map[string]any); data["private"] != "[kelso:masked flag ****]" {
		t.Fatalf("filter didn't act: %v", data)
	}
	if err := rs.Validate(sc); err != nil {
		t.Fatalf("screened result doesn't match the output schema: %v", err)
	}
}

// markers fills an instance of schema with marker strings: every property it declares (recursively) holds one,
// and each array one item of its kind.
func markers(schema any) any {
	m, ok := schema.(map[string]any)
	if !ok {
		return "[kelso:masked x ****]"
	}
	if props, ok := m["properties"].(map[string]any); ok {
		out := map[string]any{}
		for k, p := range props {
			out[k] = markers(p)
		}
		return out
	}
	if items, ok := m["items"].(map[string]any); ok {
		return []any{markers(items), "[kelso:removed item]"}
	}
	return "[PERSON_1]"
}

// TestEveryOutputSchemaAcceptsMarkers: for every op tool of the catalog, an output where any value is a marker,
// an object or array is replaced by one, or fields are missing, validates against the result schema
// kelso_op_describe gives.
func TestEveryOutputSchemaAcceptsMarkers(t *testing.T) {
	w := newWorld(t)
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, tl := range tools.Tools {
		if tl.Meta["kelso/op"] == nil {
			continue
		}
		n++
		tl = described(t, cs, tl.Meta["kelso/op"].(string))
		rs := validator(t, tl)
		out := instance(t, tl.OutputSchema).(map[string]any)
		data := out["properties"].(map[string]any)["data"]
		for name, d := range map[string]any{"markers everywhere": markers(data), "the whole output": "[kelso:withheld x w_1]",
			"nothing": map[string]any{}} {
			if err := rs.Validate(map[string]any{"status": "ok", "data": d}); err != nil {
				t.Errorf("%s, %s: %v", tl.Name, name, err)
			}
		}
	}
	if n == 0 {
		t.Fatal("no op tools")
	}
}
