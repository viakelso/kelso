package httpapi

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/pipeline"
)

// ListMCPTools is GET /v1/connections/{connection}/mcp/tools (2r): the vendor MCP server's tools with kelso's
// definition hashes, pin states and classes.
func (s *Server) ListMCPTools(ctx context.Context, req gen.ListMCPToolsRequestObject) (gen.ListMCPToolsResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	list, err := s.cfg.Pipeline.ListMCPTools(ctx, pipeline.MCPListRequest{Principal: p, Connection: string(req.Connection)})
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(list)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	var out gen.MCPToolList
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return gen.ListMCPTools200JSONResponse(out), nil
}

// CallMCPTool is POST /v1/connections/{connection}/mcp (2r): one call of a vendor MCP tool.
func (s *Server) CallMCPTool(ctx context.Context, req gen.CallMCPToolRequestObject) (gen.CallMCPToolResponseObject, error) {
	if req.Body == nil || req.Body.Tool == "" {
		return nil, kelso.New(problem.InvalidInput, "tool")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var args json.RawMessage
	if req.Body.Arguments != nil {
		if args, err = json.Marshal(*req.Body.Arguments); err != nil {
			return nil, kelso.New(problem.InvalidInput, "arguments")
		}
	}
	con := string(req.Connection)
	info(ctx).handed = true
	resp, err := s.cfg.Pipeline.CallMCP(ctx, pipeline.MCPCallRequest{Principal: p, Connection: con, Tool: req.Body.Tool,
		Arguments: args, DryRun: req.Params.KelsoDryRun != nil && *req.Params.KelsoDryRun})
	if err != nil {
		return nil, err
	}
	res, err := s.callResponse(ctx, resp)
	if err != nil {
		return nil, err
	}
	switch r := withAccount(res, s.explicitAccount(ctx, p, con)).(type) {
	case gen.CallOp200JSONResponse:
		return gen.CallMCPTool200JSONResponse(r), nil
	case gen.CallOp202JSONResponse:
		return gen.CallMCPTool202JSONResponse(r), nil
	}
	return nil, kelso.New(problem.Internal, "")
}
