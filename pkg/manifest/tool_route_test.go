package manifest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const searchTool = `{"name":"search","annotations":{"readOnlyHint":true,"destructiveHint":false},
	"inputSchema":{"type":"object","required":["query"],"properties":{"query":{"type":"string"},"limit":{"type":"integer"},
		"view":{"type":"string","enum":["FULL","SHORT"]},"range":{"$ref":"#/$defs/Range"},
		"who":{"type":"array","items":{"anyOf":[{"type":"string"},{"type":"object","properties":{"id":{"type":"string"}}}]}}},
		"$defs":{"Range":{"type":"object","required":["from"],"properties":{"from":{"type":"string"}}}}},
	"outputSchema":{"type":"object","properties":{"files":{"type":"array","items":{"$ref":"#/$defs/File"}},"next":{"type":["string","null"]}},
		"$defs":{"File":{"type":"object","properties":{"id":{"type":"string"},"parent":{"$ref":"#/$defs/File"},"size":{"type":"integer"}}}}}}`

func searchOp() (Op, Route) {
	rt := Route{Tool: &ToolRoute{Name: "files/search", Returns: map[string]string{"files[*].id": "string", "files[*].parent.id": "string",
		"files": "array", "files[*].size": "number", "next": "string"}, Hints: map[string]bool{"destructiveHint": false}}}
	return Op{ID: "x.file.search", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{rt}}, rt
}

// TestToolFits: a tool may change in what the operation doesn't use, and nothing it does use may go missing.
func TestToolFits(t *testing.T) {
	const args = `{"query":"a","limit":5,"view":"FULL","range":{"from":"x"},"who":["a",{"id":"b"}]}`
	for name, c := range map[string]struct {
		old, now string // a replacement in the definition
		args     string
		want     string // the misfit, "" when the tool fits
	}{
		"unchanged":                {},
		"another description":      {old: `"name":"search"`, now: `"name":"search","description":"new words"`},
		"a new optional argument":  {old: `"limit":{`, now: `"extra":{"type":"string"},"limit":{`},
		"a new answer field":       {old: `"size":{`, now: `"extra":{"type":"string"},"size":{`},
		"other hint":               {old: `"readOnlyHint":true`, now: `"readOnlyHint":true,"openWorldHint":true`},
		"a new required argument":  {old: `"required":["query"]`, now: `"required":["query","extra"]`, want: "needs more"},
		"required further in":      {old: `"required":["from"]`, now: `"required":["from","to"]`, want: "needs more"},
		"argument renamed":         {old: `"limit":{`, now: `"pageSize":{`, want: "no longer takes"},
		"argument of another type": {old: `"limit":{"type":"integer"}`, now: `"limit":{"type":"string"}`, want: "no longer takes"},
		"element of another type":  {old: `{"type":"string"},{"type":"object"`, now: `{"type":"integer"},{"type":"object"`, want: "no longer takes"},
		"value no longer allowed":  {old: `["FULL","SHORT"]`, now: `["SHORT"]`, want: "no longer takes"},
		"not a whole number":       {args: `{"query":"a","limit":1.5}`, want: "no longer takes"},
		"an argument it hasn't":    {args: `{"query":"a","quary":"b"}`, want: "no longer takes"},
		"answer field renamed":     {old: `"files":{"type":"array"`, now: `"items":{"type":"array"`, want: "no longer has files"},
		"answer field's type":      {old: `"id":{"type":"string"},"parent"`, now: `"id":{"type":"integer"},"parent"`, want: "files[*].id (string)"},
		"no output schema":         {old: `"outputSchema"`, now: `"title"`, want: "no longer has files"},
		"marked as a write":        {old: `"readOnlyHint":true`, now: `"readOnlyHint":false`, want: "changes something"},
		"hint changed":             {old: `"destructiveHint":false`, now: `"destructiveHint":true`, want: "destructiveHint: false"},
		"hint gone":                {old: `,"destructiveHint":false`, now: ``, want: "destructiveHint: false"},
		"reference in a circle":    {old: `"Range":{"type":"object"`, now: `"Range":{"$ref":"#/$defs/Range","type":"object"`, want: "no longer takes"},
		"reference elsewhere":      {old: `"#/$defs/Range"`, now: `"https://example.com/range"`, want: "no longer takes"},
		"renamed":                  {old: `"name":"search"`, now: `"name":"find"`, want: "doesn't list it"},
	} {
		t.Run(name, func(t *testing.T) {
			def := searchTool
			if c.old != "" {
				if def = strings.Replace(def, c.old, c.now, 1); def == searchTool {
					t.Fatal("the case changes nothing")
				}
			}
			if c.args == "" {
				c.args = args
			}
			op, rt := searchOp()
			err := op.ToolFits(rt, []json.RawMessage{json.RawMessage(`{"name":"other"}`), json.RawMessage(def)}, json.RawMessage(c.args))
			if got := MisfitReason(err); (c.want == "") != (err == nil) || !strings.Contains(got, c.want) {
				t.Errorf("misfit %q (%v), want %q", got, err, c.want)
			}
		})
	}
	op, rt := searchOp()
	twice := []json.RawMessage{json.RawMessage(searchTool), json.RawMessage(searchTool)}
	if err := op.ToolFits(rt, twice, json.RawMessage(args)); err == nil {
		t.Error("a name listed twice fits")
	}
}

// TestToolFitsEndsOnBranching: a server's schema that refers to itself in several branches costs a bounded walk.
func TestToolFitsEndsOnBranching(t *testing.T) {
	op, rt := searchOp()
	s := `{"anyOf":[{"$ref":"#"},{"$ref":"#"},{"$ref":"#"}]}`
	def := json.RawMessage(`{"name":"search","annotations":{"destructiveHint":false},"inputSchema":` + s + `,"outputSchema":` + s + `}`)
	if err := op.ToolFits(rt, []json.RawMessage{def}, json.RawMessage(`{}`)); err == nil {
		t.Error("fits")
	}
}

// TestToolRouteRefused: a manifest can't give an operation a tool in a way the broker's check wouldn't cover, with or
// without lint.
func TestToolRouteRefused(t *testing.T) {
	base := func() (Manifest, *Op) {
		op, _ := searchOp()
		m := Manifest{ID: "x", Version: "1.0.0", MCP: MCPServers{{ID: "files", URL: "https://x.example/mcp"}}, Ops: []Op{op}}
		return m, &m.Ops[0]
	}
	m, _ := base()
	if _, err := NewRouter(m); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Op){
		"another server":   func(o *Op) { o.Routes[0].Tool.Name = "mail/search" },
		"no server":        func(o *Op) { o.Routes[0].Tool.Name = "search" },
		"the listing":      func(o *Op) { o.Routes[0].Tool.Name = ToolsList },
		"a glob":           func(o *Op) { o.Routes[0].Tool.Name = "files/*" },
		"a method":         func(o *Op) { o.Routes[0].Method, o.Routes[0].Path = "GET", "/x" },
		"a slot":           func(o *Op) { o.Routes[0].Slot = "app" },
		"a field's syntax": func(o *Op) { o.Routes[0].Tool.Returns = map[string]string{"a..b": "string"} },
		"a field's type":   func(o *Op) { o.Routes[0].Tool.Returns = map[string]string{"a": "text"} },
		"a hint's name":    func(o *Op) { o.Routes[0].Tool.Hints = map[string]bool{"safe": true} },
		"a read that isn't": func(o *Op) {
			o.Routes[0].Tool.Hints = map[string]bool{"readOnlyHint": false}
		},
		"a download": func(o *Op) { o.Transfer = &Transfer{Download: "body"} },
	} {
		t.Run(name, func(t *testing.T) {
			m, op := base()
			edit(op)
			if _, err := NewRouter(m); err == nil {
				t.Error("the router takes it")
			}
			if !slices.ContainsFunc(Lint(m), func(f Finding) bool { return f.Code == "tool_route" }) {
				t.Error("lint says nothing")
			}
		})
	}
	// A declared read runs under another op's decision, and nothing sends one through a tool yet.
	if op, _ := searchOp(); ReadOnly(op) {
		t.Error("a tool's op can be a declared read")
	}
}

// TestToolRouteCompat: within a major version an operation keeps its tool and the tool's hints.
func TestToolRouteCompat(t *testing.T) {
	_, a := searchOp()
	for name, edit := range map[string]func(*ToolRoute){
		"tool": func(r *ToolRoute) { r.Name = "files/find" },
		"hint": func(r *ToolRoute) { r.Hints = nil },
	} {
		_, b := searchOp()
		if edit(b.Tool); sameRoute(a, b) {
			t.Errorf("another %s is the same route", name)
		}
	}
	_, b := searchOp()
	if b.Tool.Returns = nil; !sameRoute(a, b) {
		t.Error("what the op reads is part of the route")
	}
	if sameRoute(a, Route{}) {
		t.Error("a route without the tool is the same")
	}
}
