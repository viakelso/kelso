package mcpserver_test

import (
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/mcpserver"
)

func okJSON(req core.ExecRequest) (core.ExecResult, error) {
	return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
		Http: &brokerv1.HttpResponse{Status: 200, Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "application/json"}}}},
		Body: []byte(`{"login":"octo"}`)}, nil
}

// The raw tools are listed only for a token with the tier's scope, and run through the pipeline.
func TestRawTools(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okJSON
	ctx := t.Context()
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range tools.Tools {
		if tl.Name == mcpserver.ToolHTTP || tl.Name == mcpserver.ToolGraphQL {
			t.Fatalf("%s listed without its scope", tl.Name)
		}
	}
	cs = w.client(w.principal(core.ScopeOpsWrite, core.ScopeHTTPRaw, core.ScopeGraphQLRaw), mcpserver.Revision, nil)
	tools, err = cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	toolNamed(t, tools, mcpserver.ToolHTTP)
	toolNamed(t, tools, mcpserver.ToolGraphQL)
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolHTTP,
		Arguments: map[string]any{"connection": "work-github", "method": "GET", "path": "/user"}})
	if err != nil {
		t.Fatal(err)
	}
	out := structured(t, res)
	data, _ := out["data"].(map[string]any)
	body, _ := data["body"].(map[string]any)
	if res.IsError || out["status"] != "ok" || body["login"] != "octo" {
		t.Fatalf("result %v", out)
	}
	// connector@label, as the CLI takes it; another connector's prefix names nothing.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolHTTP,
		Arguments: map[string]any{"connection": "github@work-github", "method": "GET", "path": "/user"}})
	if err != nil || res.IsError || structured(t, res)["status"] != "ok" {
		t.Fatalf("github@work-github: %v %v", res, err)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolHTTP,
		Arguments: map[string]any{"connection": "slack@work-github", "method": "GET", "path": "/user"}})
	if err != nil || !res.IsError {
		t.Fatalf("slack@work-github: %v %v", res, err)
	}
	// A body that isn't text goes as body_base64, held like any write; with body too it is refused.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolHTTP,
		Arguments: map[string]any{"connection": "github@work-github", "method": "POST", "path": "/repos/acme/api/issues",
			"body_base64": "iVBORw0KGgr/", "content_type": "image/png"}})
	if err != nil || res.IsError || structured(t, res)["status"] != "approval_required" {
		t.Fatalf("binary body: %v %v", res, err)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolHTTP,
		Arguments: map[string]any{"connection": "work-github", "method": "POST", "path": "/x", "body_base64": "AA", "body": "x"}})
	if err != nil || !res.IsError {
		t.Fatalf("body and body_base64: %v %v", res, err)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolGraphQL,
		Arguments: map[string]any{"connection": "work-github", "query": "subscription { x }"}})
	if err != nil || !res.IsError {
		t.Fatalf("subscription: %v %v", res, err)
	}
}
