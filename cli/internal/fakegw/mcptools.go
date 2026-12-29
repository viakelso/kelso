package fakegw

import (
	"context"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// MCPToolCall is one vendor tool call the fake received (2r).
type MCPToolCall struct {
	Connection string
	Body       gen.MCPToolCall
	DryRun     bool
}

// ListMCPTools answers g.MCPToolLists[connection], else not_found (a connector without an MCP server).
func (g *Gateway) ListMCPTools(_ context.Context, req gen.ListMCPToolsRequestObject) (gen.ListMCPToolsResponseObject, error) {
	g.mu.Lock()
	l, ok := g.MCPToolLists[string(req.Connection)]
	listed := g.MCPToolListed
	g.mu.Unlock()
	if listed != nil {
		defer listed()
	}
	if !ok {
		return gen.ListMCPToolsdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, "the connector has no MCP server"), StatusCode: 404}, nil
	}
	return gen.ListMCPTools200JSONResponse(l), nil
}

// CallMCPTool records the call in g.MCPCalls and answers g.MCPResult, else 200 with {"result": {"content": []}}.
func (g *Gateway) CallMCPTool(_ context.Context, req gen.CallMCPToolRequestObject) (gen.CallMCPToolResponseObject, error) {
	if req.Body == nil {
		return gen.CallMCPTooldefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, ""), StatusCode: 400}, nil
	}
	g.mu.Lock()
	g.MCPCalls = append(g.MCPCalls, MCPToolCall{Connection: string(req.Connection), Body: *req.Body,
		DryRun: req.Params.KelsoDryRun != nil && *req.Params.KelsoDryRun})
	answer := g.MCPResult
	g.mu.Unlock()
	if answer != nil {
		return answer(req), nil
	}
	var data any = map[string]any{"result": map[string]any{"content": []any{}}}
	return gen.CallMCPTool200JSONResponse(gen.CallResult{Status: gen.CallResultStatusOk, Data: &data}), nil
}
