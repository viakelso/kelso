package mcpserver

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// The resources methods for kelso-file: URIs (25 The remote MCP surface; files.go has the package comment).

// resources answers the resources methods for kelso-file: URIs; every other method goes on to the SDK.
func (sess *session) resources(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		switch method {
		// The lists are answered here, past the SDK's SetCacheable: they carry the private scope tools/list has.
		case "resources/list":
			return &mcp.ListResourcesResult{Resources: []*mcp.Resource{}, Cacheable: mcp.Cacheable{CacheScope: "private"}}, nil
		case "resources/templates/list":
			return &mcp.ListResourceTemplatesResult{ResourceTemplates: []*mcp.ResourceTemplate{},
				Cacheable: mcp.Cacheable{CacheScope: "private"}}, nil
		case "resources/subscribe", "resources/unsubscribe":
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "resource subscriptions are not supported"}
		case "resources/read":
			params, ok := req.GetParams().(*mcp.ReadResourceParams)
			if !ok || params == nil {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid params"}
			}
			return sess.readFile(ctx, params.URI)
		}
		return next(ctx, method, req)
	}
}

// handleOf is the handle id of a kelso-file: URI, or "" when uri isn't one.
func handleOf(uri string) core.FileHandleID {
	id, ok := strings.CutPrefix(uri, FileScheme)
	if !ok || ids.Check(ids.PrefixFileHandle, id) != nil {
		return ""
	}
	return core.FileHandleID(id)
}

// metaUntrusted says why a file's content is untrusted, as Kelso-Untrusted does on REST.
const metaUntrusted = "kelso/untrusted"

// readFile answers resources/read of a handle. A refusal is a JSON-RPC error whose data is the problem, so a
// client sees the same code as on REST (file_handle_gone, file_policy_changed, file_too_large_for_mcp).
func (sess *session) readFile(ctx context.Context, uri string) (mcp.Result, error) {
	id := handleOf(uri)
	if id == "" {
		return nil, mcp.ResourceNotFoundError(uri)
	}
	if !sess.p.HasScope(core.ScopeOpsRead) {
		return nil, sess.rpcError(ctx, core.MissingScope(sess.p, core.ScopeOpsRead))
	}
	b, err := sess.s.cfg.Files.Blob(ctx, sess.p, id, MaxFileBlob)
	if err != nil {
		if kelso.CodeOf(err) == problem.NotFound {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		return nil, sess.rpcError(ctx, err)
	}
	if sess.s.cfg.Used != nil {
		sess.s.cfg.Used(ctx, sess.p)
	}
	c := &mcp.ResourceContents{URI: uri, MIMEType: b.Type, Blob: b.Data}
	if b.Sent.Untrusted != "" {
		c.Meta = mcp.Meta{metaUntrusted: b.Sent.Untrusted}
	}
	return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{c}}, nil
}

// rpcError renders a refusal as a JSON-RPC error carrying the problem.
func (sess *session) rpcError(ctx context.Context, err error) error {
	p := problemOf(err)
	if p.Code == string(problem.Internal) {
		sess.s.cfg.Log.ErrorContext(ctx, "mcp resources/read internal error", "err", err)
	}
	data, merr := json.Marshal(p)
	if merr != nil {
		data = nil
	}
	code := int64(jsonrpc.CodeInvalidParams)
	if p.Status >= 500 {
		code = jsonrpc.CodeInternalError
	}
	return &jsonrpc.Error{Code: code, Message: line(p), Data: data}
}
