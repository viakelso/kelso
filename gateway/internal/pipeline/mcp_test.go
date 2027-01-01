package pipeline_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/taint"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
	"viakelso.com/kelso/screen/markers"
)

// toolPins is the owner's pinned vendor tools (pipeline.PinSource).
type toolPins struct {
	mu   sync.Mutex
	pins map[string][]byte
	any  bool
	hold bool
}

func (p *toolPins) HoldsSensitive(context.Context, core.WorkspaceID, core.ConnectionRef, bool) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hold, nil
}

func (p *toolPins) Pins(context.Context, core.WorkspaceID, core.ConnectionRef, bool) (map[string][]byte, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string][]byte{}
	for k, v := range p.pins {
		out[k] = v
	}
	return out, p.any, nil
}

func (p *toolPins) pin(tool string, h []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pins == nil {
		p.pins = map[string][]byte{}
	}
	p.pins[tool] = h
}

// vendorTools are the tools the world's vendor MCP server lists.
var vendorTools = []string{
	`{"name":"get_me","description":"Who am I","inputSchema":{"type":"object"}}`,
	`{"name":"create_issue","description":"Open an issue","inputSchema":{"type":"object"}}`,
	`{"name":"frobnicate","description":"Does something","inputSchema":{"type":"object"}}`,
}

func toolHash(t *testing.T, def string) []byte {
	t.Helper()
	h, err := manifest.ToolDefinitionHash(json.RawMessage(def))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// mcpServer makes the world's broker answer mcp actions: a listing with vendorTools, a call with answer; every
// other action as the fake does. It returns the mcp actions the broker got.
func (w *world) mcpServer(answer string) *[]*brokerv1.McpCall {
	var mu sync.Mutex
	var got []*brokerv1.McpCall
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		m := req.Exec.GetMcp()
		res := &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK}
		if m == nil {
			res.Http = &brokerv1.HttpResponse{Status: 200, BodySize: 2}
			return core.ExecResult{Result: res, Body: []byte("{}")}, nil
		}
		mu.Lock()
		got = append(got, m)
		mu.Unlock()
		out := answer
		if m.GetTool() == manifest.ToolsList {
			out = `{"tools":[` + strings.Join(vendorTools, ",") + `]}`
		}
		res.Mcp = &brokerv1.McpResult{Result: []byte(out)}
		return core.ExecResult{Result: res}, nil
	}
	return &got
}

func (w *world) callTool(tool, args string, scopes ...string) (pipeline.CallResponse, error) {
	return w.p.CallMCP(context.Background(), pipeline.MCPCallRequest{Principal: w.principal(scopes...),
		Connection: "work-github", Tool: tool, Arguments: json.RawMessage(args)})
}

// An agent with ops:write alone can call a tool the owner hasn't pinned: the listing the call makes to bind the
// tool's current definition needs no ops:read. The call is an unknown write, held with that definition, and its
// grant binds the hash the server lists now.
func TestMCPUnpinnedCallWithWriteScopeOnly(t *testing.T) {
	w := newWorld(t)
	used := 0
	w.p = w.with(func(c *pipeline.Config) {
		c.RawConnections, c.RawClassifier, c.Patterns, c.MCPServers, c.Pins = w.cat, w.rt, w.patterns, w.rt, w.pins
		c.Used = func(context.Context, core.Principal) { used++ }
		c.Stands = func(_ context.Context, d core.Descriptor) (core.Principal, error) { // as the tokens service asks for a scope
			if scope := map[string]string{"read": core.ScopeOpsRead, "write": core.ScopeOpsWrite}[d.Op.Kind]; !d.Principal.HasScope(scope) {
				return core.Principal{}, kelso.New(problem.InsufficientScope, scope)
			}
			return d.Principal, nil
		}
	})
	sent := w.mcpServer(`{"result":{"content":[]}}`)
	resp, err := w.callTool("frobnicate", `{"x":1}`, core.ScopeOpsWrite)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != pipeline.StatusApprovalRequired || resp.Approval == nil {
		t.Fatalf("status %s, want a held call", resp.Status)
	}
	if len(*sent) != 1 || (*sent)[0].GetTool() != manifest.ToolsList {
		t.Fatalf("broker got %v, want one listing", *sent)
	}
	if used != 0 {
		t.Fatal("a call that waits for an approval counts as use")
	}
	held, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if pv := held.Preview.Text; !strings.Contains(pv, "frobnicate") || !strings.Contains(pv, "(unknown)") ||
		!strings.Contains(pv, "Does something") {
		t.Fatalf("preview %q, want the tool, its class and the definition listed now", pv)
	}
	// A listing asked for by itself still needs ops:read.
	_, err = w.p.ListMCPTools(context.Background(), pipeline.MCPListRequest{Principal: w.principal(core.ScopeOpsWrite),
		Connection: "work-github"})
	if kelso.CodeOf(err) != problem.InsufficientScope {
		t.Fatalf("listing with ops:write only: %v", err)
	}
	// An administrator lists without it.
	if _, err = w.p.ListMCPTools(context.Background(), pipeline.MCPListRequest{Principal: w.principal(core.ScopeAdminConnections),
		Connection: "work-github"}); err != nil {
		t.Fatalf("an administrator's listing: %v", err)
	}
}

// A pinned tool a pattern classifies as a read runs with ops:read, without a listing; an unknown write is refused
// to ops:read alone before anything is sent.
func TestMCPPinnedReadAndScopes(t *testing.T) {
	w := newWorld(t)
	sent := w.mcpServer(`{"result":{"content":[{"type":"text","text":"octocat"}]}}`)
	w.pins.pin("get_me", toolHash(t, vendorTools[0]))
	resp, err := w.callTool("get_me", ``, core.ScopeOpsRead)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != pipeline.StatusOK || !strings.Contains(string(resp.Output), "octocat") {
		t.Fatalf("status %s output %s", resp.Status, resp.Output)
	}
	if len(*sent) != 1 || (*sent)[0].GetTool() != "get_me" || string((*sent)[0].GetArguments()) != `{}` {
		t.Fatalf("broker got %v", *sent)
	}
	g := w.grantOf(0)
	if g.Act.Tool != "get_me" || g.Act.Egress != manifest.KindRead {
		t.Fatalf("grant action %+v", g.Act)
	}
	if _, err := w.callTool("frobnicate", `{}`, core.ScopeOpsRead); kelso.CodeOf(err) != problem.InsufficientScope {
		t.Fatalf("an unknown write with ops:read: %v", err)
	}
	if len(*sent) != 1 {
		t.Fatalf("a refused call reached the broker: %v", *sent)
	}
}

// Bad requests are refused before anything is sent: a tool kelso can't name, arguments that aren't an object, a
// principal with neither ops scope.
func TestMCPCallRefusesBadRequests(t *testing.T) {
	w := newWorld(t)
	sent := w.mcpServer(`{"result":{}}`)
	for _, c := range []struct {
		tool, args string
		scopes     []string
		want       problem.Code
	}{
		{"tools/list", `{}`, nil, problem.InvalidInput},
		{"", `{}`, nil, problem.InvalidInput},
		{"get_me", `[1]`, nil, problem.InvalidInput},
		{"get_me", `"x"`, nil, problem.InvalidInput},
		{"get_me", `{}`, []string{core.ScopeHTTPRaw}, problem.InsufficientScope},
	} {
		if _, err := w.callTool(c.tool, c.args, c.scopes...); kelso.CodeOf(err) != c.want {
			t.Errorf("%q %s: %v, want %s", c.tool, c.args, err, c.want)
		}
	}
	if len(*sent) != 0 {
		t.Fatalf("broker got %v", *sent)
	}
}

// A dry run decides and sends nothing, not even a listing.
func TestMCPDryRunSendsNothing(t *testing.T) {
	w := newWorld(t)
	sent := w.mcpServer(`{"result":{}}`)
	resp, err := w.p.CallMCP(context.Background(), pipeline.MCPCallRequest{Principal: w.principal(),
		Connection: "work-github", Tool: "frobnicate", DryRun: true})
	if err != nil || resp.Status != pipeline.StatusDryRun {
		t.Fatalf("dry run: %v %+v", err, resp)
	}
	if resp.Decision.Outcome != core.OutcomeAsk || len(*sent) != 0 {
		t.Fatalf("decision %s, broker got %v", resp.Decision.Outcome, *sent)
	}
}

// A listing shows each tool's hash, its pin state and the class its calls get once pinned.
func TestMCPListingPinStates(t *testing.T) {
	w := newWorld(t)
	w.mcpServer("")
	w.pins.pin("get_me", toolHash(t, vendorTools[0]))
	w.pins.pin("create_issue", make([]byte, 32)) // pinned on an earlier definition
	list, err := w.p.ListMCPTools(context.Background(), pipeline.MCPListRequest{Principal: w.principal(core.ScopeOpsRead),
		Connection: "work-github"})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Tools) != 3 {
		t.Fatalf("tools %+v", list.Tools)
	}
	by := map[string]pipeline.MCPTool{}
	for _, tl := range list.Tools {
		by[tl.Name] = tl
	}
	if g := by["get_me"]; g.Pin != pipeline.PinPinned || !g.Known || g.Class.Kind != manifest.KindRead {
		t.Errorf("get_me %+v", g)
	}
	if c := by["create_issue"]; c.Pin != pipeline.PinChanged || c.Known {
		t.Errorf("create_issue %+v", c)
	}
	if f := by["frobnicate"]; f.Pin != pipeline.PinUnpinned || f.Known || f.DefinitionHash != manifest.ToolHashString(toolHash(t, vendorTools[2])) {
		t.Errorf("frobnicate %+v", f)
	}
	if !strings.Contains(string(by["frobnicate"].Definition), "Does something") {
		t.Errorf("definition %s", by["frobnicate"].Definition)
	}
}

// Where tools run on any definition, the patterns classify a tool whether it is pinned, was pinned on an earlier definition
// or isn't, and the call is bound to the definition the server lists now. Pinned definitions only: a tool that isn't, whether a pattern
// describes is told apart from one nothing describes, as unknown: allow doesn't let it run.
func TestMCPToolsOnAnyDefinition(t *testing.T) {
	for _, anyDefinition := range []bool{false, true} {
		w := newWorld(t)
		sent := w.mcpServer(`{"result":{"content":[]}}`)
		w.pins.any = anyDefinition
		w.pins.pin("create_issue", make([]byte, 32)) // pinned on an earlier definition
		var got core.Descriptor
		w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
			if d.MCP != nil && d.MCP.Tool != manifest.ToolsList && (got.MCP == nil || got.MCP.Tool != d.MCP.Tool) {
				got = d // the call itself, which is decided before what its answer shows
			}
			return allowAll(d, dc)
		}
		if _, err := w.callTool("get_me", `{}`); err != nil {
			t.Fatal(err)
		}
		if got.Op.Known() != anyDefinition || got.MCP.Unpinned == anyDefinition {
			t.Errorf("any %v: get_me is decided as %+v, %+v", anyDefinition, got.Op, got.MCP)
		}
		if _, err := w.callTool("frobnicate", `{}`); err != nil || got.Op.Known() || got.MCP.Unpinned == anyDefinition {
			t.Errorf("any %v: a tool nothing describes: %v %+v %+v", anyDefinition, err, got.Op, got.MCP)
		}
		_, _ = w.callTool("create_issue", `{}`)
		bound := make([]byte, 32)
		if anyDefinition {
			bound = toolHash(t, vendorTools[1])
		}
		if last := (*sent)[len(*sent)-1]; last.GetTool() != "create_issue" || !bytes.Equal(last.GetToolDefinitionHash(), bound) {
			t.Errorf("any %v: the broker got %s on %x, want %x", anyDefinition, last.GetTool(), last.GetToolDefinitionHash(), bound)
		}
		list, err := w.p.ListMCPTools(context.Background(), pipeline.MCPListRequest{Principal: w.principal(core.ScopeOpsRead),
			Connection: "work-github"})
		if err != nil {
			t.Fatal(err)
		}
		for _, tl := range list.Tools {
			if want := anyDefinition && tl.Name != "frobnicate"; tl.Known != want {
				t.Errorf("any %v: %s is listed as known %v", anyDefinition, tl.Name, tl.Known)
			}
		}
	}
}

// cachedPolicy is a policy source whose cache still has the settings from before a change.
type cachedPolicy struct {
	*policy.StaticSource
	latest *policy.StaticSource
}

func (c cachedPolicy) LatestPolicy(ctx context.Context, wsp core.WorkspaceID) (*policy.Policy, error) {
	return c.latest.LatestPolicy(ctx, wsp)
}

// Settings changed while a call lists the tools hold for its order: a tool that isn't known any more, or is pinned on another
// definition, isn't called, though the gateway's cache still has the old settings.
func TestMCPSettingsChangedWhileListing(t *testing.T) {
	compile := func(con core.ConnectionID, tools string) *policy.Policy {
		doc, err := policy.ParseDocument([]byte("version: 1\nconnections: { " + string(con) + ": {} }\npermissions: { read: allow, " +
			"write: allow, outward: allow, high_risk: allow, unknown: allow, " + strings.ReplaceAll(tools, "CON", string(con)) + " }\n"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := policy.Compile(doc)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	pinned := func(hash []byte) string { // CON stands for the connection's id, another one in each world
		return "services: { CON: { tools: { get_me: \"" + manifest.ToolHashString(hash) + "\" } } }"
	}
	listed, other := toolHash(t, vendorTools[0]), bytes.Repeat([]byte{7}, 32)
	write := []string{core.ScopeOpsRead, core.ScopeOpsWrite}
	for name, c := range map[string]struct {
		then   string
		scopes []string
		code   problem.Code // "": the tool is called
		detail string
	}{
		"nothing changed":               {then: "tool_definitions: any", scopes: write},
		"pinned definitions only":       {then: "tool_definitions: pinned", scopes: write, code: problem.PolicyDenied, detail: "needs an approval now"},
		"no longer a read":              {then: "tool_definitions: pinned", scopes: write[:1], code: problem.InsufficientScope},
		"pinned on what the call found": {then: pinned(listed), scopes: write},
		"pinned on another definition":  {then: pinned(other), scopes: write, code: problem.DefinitionChanged},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			src := cachedPolicy{policy.NewStaticSource(), policy.NewStaticSource()}
			src.Set(w.wsp, compile(w.conn.Ref.ID, "tool_definitions: any"))
			src.latest.Set(w.wsp, compile(w.conn.Ref.ID, "tool_definitions: any"))
			eng := policy.NewEngine(src)
			w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
				return eng.Decide(context.Background(), d, dc)
			}
			w.p = w.with(func(c *pipeline.Config) {
				c.RawConnections, c.RawClassifier, c.Patterns, c.MCPServers, c.Pins = w.cat, w.rt, eng, w.rt, eng
				c.Stands = func(_ context.Context, d core.Descriptor) (core.Principal, error) { // as the tokens service asks for a scope
					if scope := map[string]string{"read": core.ScopeOpsRead, "write": core.ScopeOpsWrite}[d.Op.Kind]; !d.Principal.HasScope(scope) {
						return core.Principal{}, kelso.New(problem.InsufficientScope, scope)
					}
					return d.Principal, nil
				}
			})
			sent := w.mcpServer(`{"result":{"content":[]}}`)
			answer := w.router.Func
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				if req.Exec.GetMcp().GetTool() == manifest.ToolsList {
					src.latest.Set(w.wsp, compile(w.conn.Ref.ID, c.then))
				}
				return answer(req)
			}
			_, err := w.callTool("get_me", `{}`, c.scopes...)
			var tools []string
			for _, m := range *sent {
				tools = append(tools, m.GetTool())
			}
			if c.code == "" {
				if err != nil || len(tools) != 2 || !bytes.Equal((*sent)[1].GetToolDefinitionHash(), listed) {
					t.Fatalf("%v, the broker got %v", err, tools)
				}
				return
			}
			if kelso.CodeOf(err) != c.code || !strings.Contains(err.Error(), c.detail) {
				t.Errorf("%v, want %s", err, c.code)
			}
			if len(tools) != 1 || tools[0] != manifest.ToolsList {
				t.Errorf("the broker got %v, want the listing only", tools)
			}
		})
	}
}

// A tool that changes between the listing and the call isn't called. Bound to a pin it needs a review; bound to what was just
// listed it needs only another call.
func TestMCPToolChangedBeforeTheCall(t *testing.T) {
	for _, anyDefinition := range []bool{false, true} {
		w := newWorld(t)
		w.mcpServer(`{"result":{"content":[]}}`)
		w.pins.any = anyDefinition
		w.pins.pin("get_me", toolHash(t, vendorTools[0]))
		w.policy.Func = allowAll
		answer := w.router.Func
		w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			if req.Exec.GetMcp().GetTool() == "get_me" {
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
					Refusal: grant.RefusalDefinitionChanged}}, nil
			}
			return answer(req)
		}
		_, err := w.callTool("get_me", `{}`)
		if kelso.CodeOf(err) != problem.DefinitionChanged || strings.Contains(err.Error(), "call it again") != anyDefinition ||
			strings.Contains(err.Error(), "must review") == anyDefinition {
			t.Errorf("any %v: %v", anyDefinition, err)
		}
	}
}

// An approved unpinned call runs as the one call the approver saw: the grant binds the definition hash the approval
// holds, and the arguments are the ones held.
func TestMCPApprovedCallRunsAsHeld(t *testing.T) {
	w := newWorld(t)
	sent := w.mcpServer(`{"result":{"content":[{"type":"text","text":"done"}]}}`)
	resp, err := w.callTool("frobnicate", `{"n":9007199254740991}`)
	if err != nil || resp.Approval == nil {
		t.Fatalf("held: %v %+v", err, resp)
	}
	other := w.principal()
	other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(context.Background(), other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	out, err := w.p.ExecuteApproved(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != pipeline.StatusOK || !strings.Contains(string(out.Output), "done") {
		t.Fatalf("approved run: %+v", out)
	}
	last := (*sent)[len(*sent)-1]
	if last.GetTool() != "frobnicate" || string(last.GetArguments()) != `{"n":9007199254740991}` ||
		manifest.ToolHashString(last.GetToolDefinitionHash()) != manifest.ToolHashString(toolHash(t, vendorTools[2])) {
		t.Fatalf("broker got %v", last)
	}
}

// An integer a float64 can't hold exactly is refused with what to do instead, never rounded.
func TestMCPInexactIntegerIsRefused(t *testing.T) {
	w := newWorld(t)
	sent := w.mcpServer(`{"result":{}}`)
	_, err := w.callTool("frobnicate", `{"id":9007199254740993}`)
	if kelso.CodeOf(err) != problem.InvalidInput || !strings.Contains(err.Error(), "send it as a string") {
		t.Fatalf("got %v", err)
	}
	if len(*sent) != 0 {
		t.Fatalf("broker got %v", *sent)
	}
}

// A tool the server answers with isError: true (or a JSON-RPC error) ran but failed: the call's status is tool_error,
// in the response and in the audit entry, with the answer kept as its data.
func TestMCPToolErrorIsNotASuccess(t *testing.T) {
	for _, answer := range []string{
		`{"result":{"content":[{"type":"text","text":"You don't have permission to connect via API token."}],"isError":true}}`,
		`{"error":{"code":-32602,"message":"Unknown tool"}}`,
	} {
		w := newWorld(t)
		w.mcpServer(answer)
		w.pins.pin("get_me", toolHash(t, vendorTools[0]))
		resp, err := w.callTool("get_me", ``, core.ScopeOpsRead)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != pipeline.StatusToolError || len(resp.Output) == 0 {
			t.Fatalf("%s: status %s output %s", answer, resp.Status, resp.Output)
		}
		found := false
		for _, e := range w.audit.Entries() {
			if e.Event != "call.completed" {
				continue
			}
			res, _ := e.Fields["result"].(map[string]any)
			found = res["status"] == pipeline.StatusToolError
		}
		if !found {
			t.Fatalf("%s: the audit entry doesn't say tool_error: %+v", answer, w.audit.Entries())
		}
	}
	w := newWorld(t)
	w.mcpServer(`{"result":{"content":[],"isError":false}}`)
	w.pins.pin("get_me", toolHash(t, vendorTools[0]))
	if resp, err := w.callTool("get_me", ``, core.ScopeOpsRead); err != nil || resp.Status != pipeline.StatusOK {
		t.Fatalf("isError false: %v %s", err, resp.Status)
	}
}

// A question a tool's server asks instead of finishing is no success, and its text is delimited as untrusted however
// harmless it reads. Who may not read the answers learns only that there is one.
func TestMCPQuestionIsRefusedAndMarked(t *testing.T) {
	const answer = `{"input_required":{"questions":[{"method":"elicitation/create","mode":"form","message":"Go on?"},` +
		`{"method":"elicitation/create","mode":"url","message":"x"}]}}`
	w := newWorld(t)
	sent := w.mcpServer(answer)
	w.p = w.with(func(c *pipeline.Config) {
		c.RawConnections, c.RawClassifier, c.Patterns, c.MCPServers, c.Pins = w.cat, w.rt, w.patterns, w.rt, w.pins
		c.Filter, c.Delimiter = &taint.Filter{Inner: filter.New()}, taint.Delimiter{}
	})
	w.pins.pin("get_me", toolHash(t, vendorTools[0]))
	resp, err := w.callTool("get_me", ``, core.ScopeOpsRead)
	if err != nil {
		t.Fatal(err)
	}
	if out := string(resp.Output); resp.Status != pipeline.StatusToolError || !pipeline.MCPToolAsked(resp.Output) ||
		strings.Count(out, `"message":"⟦untrusted:`) != 2 || !strings.Contains(out, "Go on?") {
		t.Fatalf("%s %s", resp.Status, out)
	}
	if len(*sent) != 1 {
		t.Fatalf("%d actions, the question must not be answered", len(*sent))
	}

	w = newWorld(t)
	w.policy.Func = writesOnly
	w.mcpServer(answer)
	resp, err = w.callTool("frobnicate", `{"x":1}`, core.ScopeOpsWrite)
	if err != nil || resp.Status != pipeline.StatusToolError || string(resp.Output) != `{"input_required":{"questions":"`+markers.ReadNotAllowed+`"}}` {
		t.Fatalf("%v %s %s", err, resp.Status, resp.Output)
	}
}

// twoServers gives the world's connector a second MCP server that lists the same tools as the first.
func twoServers(m *manifest.Manifest) {
	first := m.MCP[0]
	first.ID = "code"
	m.MCP = manifest.MCPServers{first, {ID: "files", URL: "https://files.example.com/mcp"}}
	for i := range m.Patterns {
		if mm := m.Patterns[i].Match.MCP; mm != nil {
			c := *mm
			c.Tools = nil
			for _, g := range mm.Tools {
				c.Tools = append(c.Tools, "code/"+g)
			}
			m.Patterns[i].Match.MCP = &c
		}
	}
}

// A connector with several servers: the listing names each tool with its server, and a pin counts for that server's tool
// only. A server that can't be listed is named with the reason and hides nothing else; if none can, the listing fails.
func TestMCPSeveralServers(t *testing.T) {
	w := newWorldWith(t, nil, twoServers)
	sent := w.mcpServer(`{"result":{"content":[{"type":"text","text":"octocat"}]}}`)
	w.pins.pin("code/get_me", toolHash(t, vendorTools[0]))
	w.policy.Func = allowAll
	list := func() (pipeline.MCPToolList, error) {
		return w.p.ListMCPTools(context.Background(), pipeline.MCPListRequest{Principal: w.principal(core.ScopeOpsRead), Connection: "work-github"})
	}
	l, err := list()
	if err != nil || !l.Complete || len(l.Servers) != 2 || len(l.Tools) != 2*len(vendorTools) {
		t.Fatalf("%v: %+v", err, l)
	}
	known := map[string]bool{}
	for _, tl := range l.Tools {
		known[tl.Name] = tl.Known
	}
	if other, listed := known["files/get_me"]; !known["code/get_me"] || other || !listed {
		t.Errorf("known: %v", known)
	}

	*sent = nil
	if resp, err := w.callTool("code/get_me", `{}`, core.ScopeOpsRead); err != nil || resp.Status != pipeline.StatusOK {
		t.Fatalf("code/get_me: %v %+v", err, resp)
	}
	if c := (*sent)[0]; len(*sent) != 1 || c.GetServer() != "github/code" || c.GetTool() != "get_me" {
		t.Fatalf("broker got %v", *sent)
	}
	// The same tool on the other server is unknown: ops:read isn't enough for it.
	if _, err := w.callTool("files/get_me", `{}`, core.ScopeOpsRead); kelso.CodeOf(err) != problem.InsufficientScope {
		t.Errorf("files/get_me: %v", err)
	}
	for tool, want := range map[string]problem.Code{"get_me": problem.InvalidInput, "mail/get_me": problem.NotFound} {
		if _, err := w.callTool(tool, `{}`); kelso.CodeOf(err) != want {
			t.Errorf("%s: %v, want %s", tool, err, want)
		}
	}
	if len(*sent) != 1 {
		t.Fatalf("a refused call reached the broker: %v", *sent)
	}
	// An unpinned tool is bound to what its own server lists now, and that server alone is asked.
	*sent = nil
	if _, err := w.callTool("files/frobnicate", `{}`); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 2 || (*sent)[0].GetTool() != manifest.ToolsList || (*sent)[0].GetServer() != "github/files" || (*sent)[1].GetServer() != "github/files" {
		t.Fatalf("broker got %v", *sent)
	}

	answer := w.router.Func
	down := map[string]bool{"github/code": true}
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		if down[req.Exec.GetMcp().GetServer()] {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_FAILED,
				Refusal: grant.RefusalUpstreamError}}, nil
		}
		return answer(req)
	}
	l, err = list()
	if err != nil || l.Complete || len(l.Tools) != len(vendorTools) || len(l.Servers) != 2 || l.Servers[0].Error != string(problem.Transient) || l.Servers[1].Error != "" ||
		l.Connection == "" {
		t.Fatalf("one server down: %v %+v", err, l)
	}
	down["github/files"] = true
	if _, err = list(); kelso.CodeOf(err) != problem.Transient {
		t.Fatalf("both down: %v", err)
	}
}

// manyServers is twoServers with n servers, s0 and up.
func manyServers(n int) func(*manifest.Manifest) {
	return func(m *manifest.Manifest) {
		twoServers(m)
		m.Patterns, m.MCP = nil, nil
		for i := range n {
			m.MCP = append(m.MCP, manifest.MCP{ID: fmt.Sprintf("s%d", i), URL: fmt.Sprintf("https://s%d.example.com/mcp", i)})
		}
	}
}

// slowTaints takes its time over a screened answer, and like a database gives up when the context ends.
type slowTaints struct {
	core.TaintTracker
	takes time.Duration
}

func (s slowTaints) Observe(ctx context.Context, _ core.Principal, _ core.SessionID, _ *screen.Screening) (core.Taint, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-time.After(s.takes):
		return core.TaintNone, nil
	}
}

// The servers of a connector share one time and one size, and a server left out by either is named: a slow first server
// doesn't keep the others from being asked, no more than four are asked at once, and the list says that it isn't complete.
func TestMCPListingIsBounded(t *testing.T) {
	const servers = 9
	list := func(w *world) (pipeline.MCPToolList, error) {
		return w.p.ListMCPTools(context.Background(), pipeline.MCPListRequest{Principal: w.principal(core.ScopeOpsRead), Connection: "work-github"})
	}
	bounded := func(w *world, timeout time.Duration, size int64) {
		w.p = w.with(func(c *pipeline.Config) {
			c.RawConnections, c.RawClassifier, c.Patterns, c.MCPServers, c.Pins = w.cat, w.rt, w.patterns, w.rt, w.pins
			c.ListTimeout, c.MaxResponse = timeout, size
		})
		w.policy.Func = allowAll
	}
	t.Run("time", func(t *testing.T) {
		w := newWorldWith(t, nil, manyServers(servers))
		w.mcpServer(`{}`)
		bounded(w, time.Second, 0)
		answer := w.router.Func
		var now, most atomic.Int32
		w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			n := now.Add(1)
			defer now.Add(-1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			if req.Exec.GetMcp().GetServer() == "github/s0" {
				time.Sleep(1200 * time.Millisecond)
				return core.ExecResult{}, context.DeadlineExceeded
			}
			time.Sleep(20 * time.Millisecond)
			return answer(req)
		}
		l, err := list(w)
		if err != nil || l.Complete || len(l.Servers) != servers || len(l.Tools) != (servers-1)*len(vendorTools) {
			t.Fatalf("%v: complete %t, %d servers, %d tools", err, l.Complete, len(l.Servers), len(l.Tools))
		}
		if s := l.Servers[0]; s.ID != "s0" || s.Reason != pipeline.ListingTimeout || s.Error != string(problem.Transient) {
			t.Errorf("the slow server: %+v", s)
		}
		if most.Load() > 4 {
			t.Errorf("%d servers were asked at once", most.Load())
		}
	})
	// The time is the servers' to answer in. A list that arrived isn't lost because kelso's own work on it takes longer, as
	// the screening of a large one does on a busy machine.
	t.Run("slow screening", func(t *testing.T) {
		w := newWorldWith(t, nil, manyServers(2))
		w.mcpServer(`{}`)
		w.policy.Func = allowAll
		w.p = w.with(func(c *pipeline.Config) {
			c.RawConnections, c.RawClassifier, c.Patterns, c.MCPServers, c.Pins = w.cat, w.rt, w.patterns, w.rt, w.pins
			c.ListTimeout, c.Taints = 500*time.Millisecond, slowTaints{TaintTracker: c.Taints, takes: 700 * time.Millisecond}
		})
		l, err := list(w)
		if err != nil || !l.Complete || len(l.Tools) != 2*len(vendorTools) {
			t.Fatalf("%v: complete %t, %d tools, %+v", err, l.Complete, len(l.Tools), l.Servers)
		}
	})
	t.Run("size", func(t *testing.T) {
		w := newWorldWith(t, nil, manyServers(servers))
		w.mcpServer(`{}`)
		one := int64(len(`{"tools":[` + strings.Join(vendorTools, ",") + `]}`))
		bounded(w, 0, 3*one)
		l, err := list(w)
		if err != nil || l.Complete || len(l.Servers) != servers || len(l.Tools) != 3*len(vendorTools) {
			t.Fatalf("%v: complete %t, %d servers, %d tools", err, l.Complete, len(l.Servers), len(l.Tools))
		}
		left := 0
		for _, s := range l.Servers {
			if s.Reason == pipeline.ListingTooLarge && s.Error == string(problem.LimitExceeded) {
				left++
			}
		}
		if left != servers-3 {
			t.Errorf("%d servers are named as left out, want %d: %+v", left, servers-3, l.Servers)
		}
	})
	// Lists that arrive and are left out, or can't be read, use the size up too: otherwise a list one byte short of the
	// size would let every other server send one of its own.
	for name, tc := range map[string]struct {
		answer string // "" for the usual list
		kept   int
	}{"left out": {kept: 2}, "not a list": {answer: `{"tools":"` + strings.Repeat("x", 300) + `"}`}} {
		t.Run(name, func(t *testing.T) {
			w := newWorldWith(t, nil, manyServers(manifest.MaxMCPServers))
			w.mcpServer(`{}`)
			one := int64(len(`{"tools":[` + strings.Join(vendorTools, ",") + `]}`))
			answer := w.router.Func
			if tc.answer != "" {
				one = int64(len(tc.answer))
			}
			bounded(w, 0, 2*one+1)
			var asked atomic.Int32
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				asked.Add(1)
				res, err := answer(req)
				if tc.answer != "" {
					res.Result.Mcp.Result = []byte(tc.answer)
				}
				return res, err
			}
			l, err := list(w)
			if (err == nil) != (tc.kept > 0) || l.Complete || len(l.Tools) != tc.kept*len(vendorTools) {
				t.Errorf("%v: complete %t, %d tools, want those of %d servers", err, l.Complete, len(l.Tools), tc.kept)
			}
			if n := asked.Load(); n > 2+4 { // two lists fit, and four more may be under way by then
				t.Errorf("%d servers were asked", n)
			}
		})
	}
}

// An approved call runs on the server the approver saw.
func TestMCPApprovedCallKeepsItsServer(t *testing.T) {
	w := newWorldWith(t, nil, twoServers)
	sent := w.mcpServer(`{"result":{"content":[]}}`)
	resp, err := w.callTool("files/frobnicate", `{}`)
	if err != nil || resp.Approval == nil {
		t.Fatalf("held: %v %+v", err, resp)
	}
	held, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil || !strings.Contains(held.Preview.Text, "frobnicate on github/files") {
		t.Fatalf("preview %q %v", held.Preview.Text, err)
	}
	other := w.principal()
	other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(context.Background(), other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.p.ExecuteApproved(context.Background(), w.wsp, resp.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if last := (*sent)[len(*sent)-1]; last.GetServer() != "github/files" || last.GetTool() != "frobnicate" {
		t.Fatalf("broker got %v", last)
	}
}

// A server whose tools the filter can't screen as well is closed while the connection holds sensitive text back, and open
// otherwise. Turned on again, the filter closes it at once: for a call that an approval was given for, and for one between its
// decision and its order. A server that says nothing of the kind is never closed.
func TestMCPToolsClosedWhileTheFilterHolds(t *testing.T) {
	w := newWorldWith(t, nil, func(m *manifest.Manifest) { twoServers(m); m.MCP[1].Tools = manifest.MCPToolsFiltered })
	sent := w.mcpServer(`{"result":{"content":[]}}`)
	w.pins.pin("code/get_me", toolHash(t, vendorTools[0]))
	hold := func(v bool) { w.pins.mu.Lock(); w.pins.hold = v; w.pins.mu.Unlock() }
	called := func() (n int) {
		for _, c := range *sent {
			if c.GetTool() != manifest.ToolsList {
				n++
			}
		}
		return n
	}
	closed := func(what string, err error) {
		t.Helper()
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.PolicyDenied || !strings.Contains(ke.Detail, "holds back sign-in codes") {
			t.Errorf("%s: %v, want a refusal that says why", what, err)
		}
	}
	hold(true)
	_, err := w.callTool("files/frobnicate", `{}`)
	closed("a call", err)
	l, err := w.p.ListMCPTools(context.Background(), pipeline.MCPListRequest{Principal: w.principal(core.ScopeOpsRead), Connection: "work-github"})
	if err != nil || l.Servers[0].Closed || !l.Servers[1].Closed {
		t.Errorf("listed %+v, %v", l.Servers, err)
	}
	if _, err := w.callTool("code/get_me", `{}`); err != nil || called() != 1 {
		t.Errorf("the other server: %v, %d called", err, called())
	}

	hold(false)
	resp, err := w.callTool("files/frobnicate", `{}`)
	if err != nil || resp.Approval == nil {
		t.Fatalf("open: %v %+v", err, resp)
	}
	other := w.principal()
	other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(context.Background(), other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	hold(true)
	_, err = w.p.ExecuteApproved(context.Background(), w.wsp, resp.Approval.ID)
	closed("an approved call", err)

	hold(false)
	w.policy.Func = allowAll
	answer := w.router.Func
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) { // the listing right before the call
		hold(true)
		return answer(req)
	}
	w.p = w.with(func(c *pipeline.Config) {
		c.RawConnections, c.RawClassifier, c.Patterns, c.MCPServers, c.Pins = w.cat, w.rt, w.patterns, w.rt, w.pins
		c.Stands = func(_ context.Context, d core.Descriptor) (core.Principal, error) { return d.Principal, nil }
	})
	_, err = w.callTool("files/frobnicate", `{}`)
	closed("a call that listed first", err)
	if called() != 1 {
		t.Errorf("%d called, want the other server's alone", called())
	}
}
