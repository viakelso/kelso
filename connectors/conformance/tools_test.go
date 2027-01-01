package conformance

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

type pageIn struct {
	ID string `json:"id" doc:"The page." kelso:"summary"`
}

type pageOut struct {
	ID string `json:"id"`
}

// tools is a service's MCP server that lists def and gives every call the answer.
type tools struct{ def, answer string }

func (f tools) ListTools(string) []json.RawMessage { return []json.RawMessage{json.RawMessage(f.def)} }
func (f tools) CallTool(string, string, json.RawMessage) json.RawMessage {
	return json.RawMessage(f.answer)
}

// The kit runs an op by its tool as the gateway and the broker do: the tool must fit the op as it is listed, the op's reads
// take the same way, a credential in the answer is taken out, and an op that doesn't ask for its way is found.
func TestToolOps(t *testing.T) {
	const def = `{"name":"get","annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"page":{"type":"string"}}}}`
	var asks bool
	get := kit.Op[pageIn, pageOut]{ID: "demo.page.get", Version: 1, Title: "Get", Summary: "Get {id}", Run: func(ctx kit.Ctx, in pageIn) (out pageOut, err error) {
		if !asks || kit.ByTool(ctx) {
			return out, kit.CallTool(ctx, "docs/get", map[string]any{"page": in.ID}, &out)
		}
		return out, ctx.Do(ctx.Request("GET", "/pages/{id}", kit.Path(in.ID)), &out)
	}}
	set := kit.Op[pageIn, pageOut]{ID: "demo.page.set", Version: 1, Title: "Set", Summary: "Set {id}", Run: func(ctx kit.Ctx, in pageIn) (out pageOut, err error) {
		return out, kit.ReadOp(ctx, "demo.page.get", in, &out)
	}}
	m := manifest.Manifest{ID: "demo", Fence: map[string][]string{"default": {"https://mcp.demo.example/docs"}},
		MCP: manifest.MCPServers{{ID: "docs", URL: "https://mcp.demo.example/docs"}},
		Ops: []manifest.Op{
			{ID: "demo.page.get", Version: 1, Kind: manifest.KindRead, Risk: 1, Routes: []manifest.Route{{Method: "GET", Path: "/pages/{id}"},
				{Tool: &manifest.ToolRoute{Name: "docs/get", Hints: map[string]bool{"readOnlyHint": true}}}}},
			{ID: "demo.page.set", Version: 1, Kind: manifest.KindWrite, Risk: 2, Reads: []string{"demo.page.get"},
				Routes: []manifest.Route{{Method: "PUT", Path: "/pages/{id}"}, {Tool: &manifest.ToolRoute{Name: "docs/set"}}}},
		}}
	secret := canary.New("tool")
	run := func(op kit.AnyOp, i int, byTool bool, f tools) (*Ctx, pageOut, error) {
		ctx := NewCtx(t.Context(), m, m.Ops[i], kit.Connection{}, &Backend{Tools: f, Credential: secret}, testkit.Epoch)
		ctx.Tools, ctx.Ops = byTool, []kit.AnyOp{get, set}
		out, err := op.Invoke(ctx, json.RawMessage(`{"id":"p1"}`))
		o, _ := out.(pageOut)
		return ctx, o, err
	}
	ok := tools{def, `{"result":{"structuredContent":{"id":"` + secret + `"}}}`}
	asks = true
	ctx, out, err := run(set, 1, true, ok)
	if err != nil || out.ID != kit.Redacted || !slices.Equal(ctx.Reads, []string{"demo.page.get TOOL docs/get"}) || len(ctx.Sent) != 1 || ctx.Sent[0].Method != MethodTool {
		t.Errorf("a read by its tool: %+v, %v, reads %q, sent %+v", out, err, ctx.Reads, ctx.Sent)
	}
	ctx, _, err = run(get, 0, true, tools{strings.Replace(def, `"page"`, `"id"`, 1), ok.answer})
	if errorRecord(err).Class != string(problem.DefinitionChanged) || len(ctx.Violations) != 1 || len(ctx.Sent) != 0 {
		t.Errorf("a tool that doesn't fit: %v, %q", err, ctx.Violations)
	}
	asks = false
	if ctx, _, err = run(get, 0, false, ok); err == nil || len(ctx.Violations) != 1 || len(ctx.Sent) != 0 {
		t.Errorf("a tool called in a call by the API: %v, %q", err, ctx.Violations)
	}
}
