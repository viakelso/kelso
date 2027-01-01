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

// TestToolTakes: every member kelso sends has to be declared somewhere in what the schema says about it, at each depth, and
// each part of a composition keeps its own limits. A server that dropped its declarations ignores what kelso sends.
func TestToolTakes(t *testing.T) {
	const props = `"properties":{"query":{"type":"string"},"limit":{"type":"integer"}}`
	const args = `{"query":"a","limit":1}`
	for name, c := range map[string]struct {
		schema, args string
		want         bool
	}{
		"flat":                        {`{"type":"object",` + props + `}`, args, true},
		"nothing declared":            {`{"type":"object"}`, args, false},
		"nothing declared, none sent": {`{"type":"object"}`, `{}`, true},
		"open, nothing declared":      {`{"type":"object","additionalProperties":true}`, args, false},
		"an empty map schema":         {`{"type":"object","additionalProperties":{}}`, args, false},
		"no schema at all":            {`{}`, args, false},
		"a map":                       {`{"type":"object","additionalProperties":{"type":["string","integer"]}}`, args, true},
		"a map of other values":       {`{"type":"object","additionalProperties":{"type":"string"}}`, args, false},
		"a map of anything":           {`{"type":"object","additionalProperties":{"description":"Any."}}`, `{"a":{"b":[{"c":1}]}}`, true},
		"a map of open objects":       {`{"type":"object","additionalProperties":{"type":"object"}}`, `{"a":{"b":1}}`, false},
		"nested, declared":            {`{"properties":{"in":{"type":"object",` + props + `}}}`, `{"in":` + args + `}`, true},
		"nested, nothing declared":    {`{"properties":{"in":{"type":"object"}}}`, `{"in":` + args + `}`, false},
		"nested, any value":           {`{"properties":{"in":true}}`, `{"in":` + args + `}`, false},
		"in a list, nothing declared": {`{"properties":{"in":{"type":"array","items":{"type":"object"}}}}`, `{"in":[` + args + `]}`, false},
		"a list of anything":          {`{"properties":{"in":{"type":"array"}}}`, `{"in":[` + args + `]}`, false},
		"allOf, split":                {`{"type":"object","allOf":[{"properties":{"query":{"type":"string"}}},{"properties":{"limit":{"type":"integer"}}}]}`, args, true},
		"allOf, split under one":      {`{"allOf":[{"properties":{"in":{"properties":{"query":{"type":"string"}}}}},{"properties":{"in":{"properties":{"limit":{"type":"integer"}}}}}]}`, `{"in":` + args + `}`, true},
		"allOf, one is closed":        {`{"allOf":[{` + props + `},{"properties":{"query":{"type":"string"}},"additionalProperties":false}]}`, args, false},
		"allOf, they disagree":        {`{"allOf":[{` + props + `},{"properties":{"limit":{"type":"string"}}}]}`, args, false},
		"allOf, one needs more":       {`{"allOf":[{` + props + `},{"required":["page"]}]}`, args, false},
		"allOf, one declares nothing": {`{"allOf":[{` + props + `},{"type":"object"}]}`, args, true},
		"allOf, none declares it":     {`{"allOf":[{"properties":{"query":{"type":"string"}}},{"type":"object"}]}`, args, false},
		"anyOf beside the properties": {`{` + props + `,"anyOf":[{"required":["query"]},{"required":["page"]}]}`, args, true},
		"anyOf, none fits":            {`{` + props + `,"anyOf":[{"required":["pages"]},{"required":["page"]}]}`, args, false},
		"anyOf, declared by a misfit": {`{"properties":{"query":{"type":"string"}},"anyOf":[{"properties":{"limit":{"type":"integer"}},"required":["page"]},{"type":"object"}]}`, args, false},
		"oneOf, a member of each":     {`{"oneOf":[{"properties":{"query":{"type":"string"}}},{"properties":{"limit":{"type":"integer"}}}]}`, args, false},
		"beside a reference":          {`{"$ref":"#/$defs/base",` + props + `,"$defs":{"base":{"type":"object"}}}`, args, true},
		"beside one, nested":          {`{"properties":{"in":{"$ref":"#/$defs/base",` + props + `}},"$defs":{"base":{"type":"object"}}}`, `{"in":` + args + `}`, true},
		"half beside, half in it":     {`{"$ref":"#/$defs/base","properties":{"query":{"type":"string"}},"$defs":{"base":{"properties":{"limit":{"type":"integer"}}}}}`, args, true},
		"needs more beside it":        {`{"$ref":"#/$defs/base","required":["page"],"$defs":{"base":{` + props + `}}}`, args, false},
		"closed beside it":            {`{"$ref":"#/$defs/base","additionalProperties":false,"$defs":{"base":{` + props + `}}}`, args, false},
		"the reference is closed":     {`{"$ref":"#/$defs/base",` + props + `,"$defs":{"base":{"additionalProperties":false}}}`, args, false},
		"a reference to itself":       {`{"$ref":"#",` + props + `}`, args, false},
		"a reference to nothing":      {`{"$ref":"#/$defs/base",` + props + `}`, args, false},
		"oneOf, the second has both":  {`{"oneOf":[{"properties":{"query":{"type":"string"}}},{` + props + `}]}`, args, true},
	} {
		def := `{"name":"search","inputSchema":` + c.schema + `}`
		rt := Route{Tool: &ToolRoute{Name: "search"}}
		if err := (Op{Kind: KindRead}).ToolFits(rt, []json.RawMessage{json.RawMessage(def)}, json.RawMessage(c.args)); (err == nil) != c.want {
			t.Errorf("%s: %v, want it to fit: %t", name, err, c.want)
		}
	}
}

// TestToolReturns: what a schema says beside a reference or a combination holds with it, so an answer that one of them excludes
// is no answer the operation can read. One that only says nothing of the field is no obstacle.
func TestToolReturns(t *testing.T) {
	const id = `"properties":{"id":{"type":"string"}}`
	for name, c := range map[string]struct {
		schema, field string
		want          bool
	}{
		"plain":                       {`{"type":"object",` + id + `}`, "id", true},
		"nothing said":                {`{"type":"object"}`, "id", false},
		"beside a reference":          {`{"$ref":"#/$defs/b",` + id + `,"$defs":{"b":{"type":"object"}}}`, "id", true},
		"in the reference":            {`{"$ref":"#/$defs/b","type":"object","$defs":{"b":{` + id + `}}}`, "id", true},
		"in both":                     {`{"$ref":"#/$defs/b",` + id + `,"$defs":{"b":{` + id + `}}}`, "id", true},
		"they disagree":               {`{"$ref":"#/$defs/b","type":"object",` + id + `,"$defs":{"b":{"properties":{"id":{"type":"integer"}}}}}`, "id", false},
		"they disagree, nested":       {`{"$ref":"#/$defs/b","properties":{"file":{` + id + `}},"$defs":{"b":{"properties":{"file":{"properties":{"id":{"type":"integer"}}}}}}}`, "file.id", false},
		"they disagree on the object": {`{"$ref":"#/$defs/b","properties":{"file":{` + id + `}},"$defs":{"b":{"properties":{"file":{"type":"string"}}}}}`, "file.id", false},
		"they disagree in a list":     {`{"$ref":"#/$defs/b","properties":{"files":{"items":{` + id + `}}},"$defs":{"b":{"properties":{"files":{"type":"array","items":{"type":"string"}}}}}}`, "files[*].id", false},
		"the reference is closed":     {`{"$ref":"#/$defs/b",` + id + `,"$defs":{"b":{"additionalProperties":false}}}`, "id", false},
		"a reference to nothing":      {`{"$ref":"#/$defs/b",` + id + `}`, "id", false},
		"a reference to elsewhere":    {`{"$ref":"https://x.example/s",` + id + `}`, "id", false},
		"a nested one to nothing":     {`{"properties":{"file":{"$ref":"#/$defs/b",` + id + `}}}`, "file.id", false},
		"a reference to itself":       {`{"$ref":"#",` + id + `}`, "id", false},
		"recursive":                   {`{"$ref":"#/$defs/n","$defs":{"n":{"type":"object","properties":{"id":{"type":"string"},"parent":{"$ref":"#/$defs/n"},"parts":{"type":"array","items":{"$ref":"#/$defs/n"}}}}}}`, "parts[*].parent.id", true},
		"allOf, split":                {`{"allOf":[{"type":"object"},{` + id + `}]}`, "id", true},
		"allOf, they disagree":        {`{"allOf":[{` + id + `},{"properties":{"id":{"type":"integer"}}}]}`, "id", false},
		"anyOf, or null":              {`{"properties":{"id":{"anyOf":[{"type":"null"},{"type":"string"}]}}}`, "id", true},
		"anyOf, none has it":          {`{` + id + `,"anyOf":[{"properties":{"id":{"type":"integer"}}},{"type":"null"}]}`, "id", false},
		"anyOf, one says nothing":     {`{` + id + `,"anyOf":[{"properties":{"id":{"type":"integer"}}},{"type":"object"}]}`, "id", true},
	} {
		def := `{"name":"search","inputSchema":{},"outputSchema":` + c.schema + `}`
		rt := Route{Tool: &ToolRoute{Name: "search", Returns: map[string]string{c.field: "string"}}}
		if err := (Op{Kind: KindRead}).ToolFits(rt, []json.RawMessage{json.RawMessage(def)}, json.RawMessage(`{}`)); (err == nil) != c.want {
			t.Errorf("%s: %v, want it to fit: %t", name, err, c.want)
		}
	}
	// A number may be a whole one, and only a whole one is asked for: they agree, and one of them must say so.
	for schema, want := range map[string]bool{`{"allOf":[{"type":"number"},{"type":"integer"}]}`: true, `{"type":"number"}`: false} {
		def := `{"name":"search","inputSchema":{},"outputSchema":{"properties":{"n":` + schema + `}}}`
		rt := Route{Tool: &ToolRoute{Name: "search", Returns: map[string]string{"n": "integer"}}}
		if err := (Op{Kind: KindRead}).ToolFits(rt, []json.RawMessage{json.RawMessage(def)}, json.RawMessage(`{}`)); (err == nil) != want {
			t.Errorf("%s: %v, want it to fit: %t", schema, err, want)
		}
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
	m, op := base()
	if _, err := NewRouter(m); err != nil {
		t.Fatal(err)
	}
	// Tools may draw on another budget than the operation's requests to the API.
	op.RateGroup, op.RateCost, op.Routes[0].RateGroup, op.Routes[0].RateCost = "api", 30, "tools", 2
	if _, err := NewRouter(m); err != nil || m.CallRateGroup(*op, op.Routes[0]) != "tools" || CallRateCost(*op, op.Routes[0]) != 2 {
		t.Errorf("a budget of its own: %v", err)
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
