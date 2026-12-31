package mcpserver

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
)

// Vendor MCP tools (2r; design 31 Custom MCP servers): the tools of the remote MCP server a connector names, called
// through kelso with the connection's credential the broker holds. Two fixed tools carry them, namespaced by the
// connection: kelso_mcp_tools lists a connection's vendor tools (their screened definitions, pin state and class),
// and kelso_mcp_call calls one. The gateway decides each call like an op call: a pinned tool by its class, any
// other as an unknown write.
const (
	ToolMCPTools = "kelso_mcp_tools"
	ToolMCPCall  = "kelso_mcp_call"
)

// VendorCaller runs vendor tool calls and listings: *pipeline.Pipeline implements it. A Caller without it offers
// no vendor tools.
type VendorCaller interface {
	CallMCP(ctx context.Context, req pipeline.MCPCallRequest) (pipeline.CallResponse, error)
	ListMCPTools(ctx context.Context, req pipeline.MCPListRequest) (pipeline.MCPToolList, error)
}

func mcpToolsTool() *mcp.Tool {
	return &mcp.Tool{Name: ToolMCPTools, Title: "List a service's own MCP tools",
		Description: "List the tools of the MCP server of a connected service (GitHub, Linear, Notion, Jira), on the " +
			"account named by connection (its label or id). By default each tool in brief: its name, title, " +
			"whether the owner pinned it, its class and what the server says of it. Name tools in tools to get " +
			"their whole definitions (description and input schema); match keeps the tools whose name contains it; " +
			"limit and after page through the list (next is the after of the following page). A tool the owner " +
			"hasn't pinned is decided as a change kelso doesn't know. Call one with " + ToolMCPCall + ".",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,` +
			`"properties":{"connection":{"type":"string"},` +
			`"tools":{"type":"array","items":{"type":"string"},"description":"names of tools to show whole"},` +
			`"match":{"type":"string","description":"keep tools whose name contains this (any case)"},` +
			`"limit":{"type":"integer","minimum":1,"description":"at most this many tools in this answer"},` +
			`"after":{"type":"string","description":"the next of the previous page"}},` +
			`"required":["connection"]}`)}
}

// vendorQuery is what kelso_mcp_tools asks for beyond the connection.
type vendorQuery struct {
	Tools []string `json:"tools"`
	Match string   `json:"match"`
	Limit int      `json:"limit"`
	After string   `json:"after"`
}

// vendorListing is kelso_mcp_tools' answer from a listing: the tools q names (whole), else those whose name
// matches, in brief; paged by limit and after, in the server's order. No tool is dropped without next saying where
// the rest is.
func vendorListing(list pipeline.MCPToolList, q vendorQuery) (map[string]any, error) {
	if q.Limit < 0 {
		return nil, kelso.New(problem.InvalidInput, "limit: a positive number")
	}
	whole := len(q.Tools) > 0
	match := strings.ToLower(q.Match)
	var picked []pipeline.MCPTool
	for _, t := range list.Tools {
		switch {
		case whole && !slices.Contains(q.Tools, t.Name):
		case match != "" && !strings.Contains(strings.ToLower(t.Name), match):
		default:
			picked = append(picked, t)
		}
	}
	if q.After != "" {
		i := slices.IndexFunc(picked, func(t pipeline.MCPTool) bool { return t.Name == q.After })
		if i < 0 {
			return nil, kelso.New(problem.InvalidInput, "after: no such tool in this listing")
		}
		picked = picked[i+1:]
	}
	next := ""
	if q.Limit > 0 && len(picked) > q.Limit {
		picked = picked[:q.Limit]
		next = picked[len(picked)-1].Name
	}
	tools := make([]any, 0, len(picked))
	for _, t := range picked {
		if whole {
			tools = append(tools, t)
			continue
		}
		tools = append(tools, briefTool(t))
	}
	out := map[string]any{"connection": list.Connection, "servers": list.Servers, "complete": list.Complete, "tools": tools, "total": len(list.Tools)}
	if next != "" {
		out["next"] = next
	}
	if !whole {
		out["note"] = "Tools in brief: name them in tools for their whole definitions and input schemas."
	}
	return out, nil
}

// briefTool is a tool without its description and schema: its name, kelso's pin state and class, and the title
// and hints the server gives (screened, as in the whole definition).
func briefTool(t pipeline.MCPTool) map[string]any {
	b := map[string]any{"name": t.Name, "pin": t.Pin, "class": t.Class, "known": t.Known}
	var def struct {
		Title       json.RawMessage `json:"title"`
		Annotations json.RawMessage `json:"annotations"`
	}
	_ = json.Unmarshal(t.Definition, &def)
	if len(def.Title) > 0 {
		b["title"] = def.Title
	}
	if len(def.Annotations) > 0 {
		b["server_says"] = def.Annotations
	}
	return b
}

func mcpCallTool() *mcp.Tool {
	return &mcp.Tool{Name: ToolMCPCall, Title: "Call a service's own MCP tool",
		Description: "Call one tool of a connected service's MCP server (" + ToolMCPTools + " lists them), on the " +
			"account named by connection. The arguments follow the tool's input schema. The answer is the server's " +
			"result, screened like any output.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,` +
			`"properties":{"connection":{"type":"string"},"tool":{"type":"string"},"arguments":{"type":"object"}},` +
			`"required":["connection","tool"]}`)}
}

func (sess *session) listVendorTools(ctx context.Context, req *mcp.CallToolRequest, vc VendorCaller) *mcp.CallToolResult {
	var a struct {
		Connection string `json:"connection"`
		vendorQuery
	}
	if err := decodeArgs(req.Params.Arguments, &a); err != nil {
		return sess.errorResult(ctx, err)
	}
	if strings.TrimSpace(a.Connection) == "" {
		return sess.errorResult(ctx, kelso.New(problem.InvalidInput, "connection: name the account"))
	}
	list, err := vc.ListMCPTools(ctx, pipeline.MCPListRequest{Principal: sess.p, Connection: a.Connection})
	if err != nil {
		return sess.errorResult(ctx, err)
	}
	v, err := vendorListing(list, a.vendorQuery)
	if err != nil {
		return sess.errorResult(ctx, err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return sess.errorResult(ctx, kelso.Wrap(problem.Internal, err, ""))
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return sess.errorResult(ctx, kelso.Wrap(problem.Internal, err, ""))
	}
	return structured(out, "")
}

func (sess *session) callVendorTool(ctx context.Context, req *mcp.CallToolRequest, vc VendorCaller) *mcp.CallToolResult {
	var a struct {
		Connection string          `json:"connection"`
		Tool       string          `json:"tool"`
		Arguments  json.RawMessage `json:"arguments"`
	}
	if err := decodeArgs(req.Params.Arguments, &a); err != nil {
		return sess.errorResult(ctx, err)
	}
	if strings.TrimSpace(a.Connection) == "" {
		return sess.errorResult(ctx, kelso.New(problem.InvalidInput, "connection: name the account"))
	}
	handOver(ctx)
	resp, err := vc.CallMCP(ctx, pipeline.MCPCallRequest{Principal: sess.p, Connection: a.Connection, Tool: a.Tool,
		Arguments: a.Arguments, DryRun: dryRun(req)})
	if err != nil {
		return sess.errorResult(ctx, err)
	}
	return sess.callResult(ctx, resp, false, nil)
}

// hasVendorMCP reports whether one of the session's services has a vendor MCP server.
func (set *toolSet) hasVendorMCP(has func(string) bool) bool {
	for _, g := range set.groups {
		if has(g.service) {
			return true
		}
	}
	return false
}
