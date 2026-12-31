package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reach"
)

// Raw request tools: one REST or GraphQL request to a connected service, for a token with http:raw or graphql:raw. The
// gateway classifies it and decides it like an op call; the result has the op tools' shape, with data {status,
// content_type, body}.
const (
	ToolHTTP    = "kelso_http"
	ToolGraphQL = "kelso_graphql"
)

func httpTool() *mcp.Tool {
	return &mcp.Tool{Name: ToolHTTP, Title: "Send a REST request",
		Description: "Send one REST request to a connected service's API, on the account named by connection (its " +
			"label or id, or connector@label). A request an op of the service covers is decided as that op; any other is decided by the " +
			"owner's rules for requests kelso doesn't know. Prefer an op's own tool when there is one.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,` +
			`"properties":{"connection":{"type":"string"},` +
			`"method":{"type":"string","enum":["GET","HEAD","POST","PUT","PATCH","DELETE"]},` +
			`"path":{"type":"string","description":"below the service's API base, starting with /"},` +
			`"query":{"type":"object","additionalProperties":{"type":"array","items":{"type":"string"}}},` +
			`"headers":{"type":"object","additionalProperties":{"type":"string"}},` +
			`"body":{"description":"a JSON body, or a string sent with content_type"},` +
			`"body_base64":{"type":"string","description":"a body that isn't UTF-8 text, as its exact bytes in standard base64, sent with content_type (default application/octet-stream); not with body"},` +
			`"content_type":{"type":"string"}},"required":["connection","method","path"]}`)}
}

func graphqlTool() *mcp.Tool {
	return &mcp.Tool{Name: ToolGraphQL, Title: "Send a GraphQL operation",
		Description: "Send one GraphQL query or mutation to a connected service's GraphQL API, on the account named " +
			"by connection (its label or id, or connector@label).",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,` +
			`"properties":{"connection":{"type":"string"},"query":{"type":"string"},"operation_name":{"type":"string"},` +
			`"variables":{"type":"object"}},"required":["connection","query"]}`)}
}

func (sess *session) callHTTP(ctx context.Context, req *mcp.CallToolRequest) *mcp.CallToolResult {
	var a struct {
		Connection  string              `json:"connection"`
		Method      string              `json:"method"`
		Path        string              `json:"path"`
		Query       map[string][]string `json:"query"`
		Headers     map[string]string   `json:"headers"`
		Body        json.RawMessage     `json:"body"`
		BodyBase64  *string             `json:"body_base64"`
		ContentType string              `json:"content_type"`
	}
	if err := decodeArgs(req.Params.Arguments, &a); err != nil {
		return sess.errorResult(ctx, err)
	}
	in := reach.Input{Method: a.Method, Path: a.Path, Query: a.Query}
	if len(a.Headers) > 0 {
		h := http.Header{}
		for k, v := range a.Headers {
			h.Add(k, v)
		}
		in.Header = h
	}
	hasBody := len(a.Body) > 0 && string(a.Body) != "null"
	if a.BodyBase64 != nil {
		if hasBody {
			return sess.errorResult(ctx, kelso.New(problem.InvalidInput, "body and body_base64: send one"))
		}
		raw, err := reach.DecodeBodyBase64(*a.BodyBase64)
		if err != nil {
			return sess.errorResult(ctx, err)
		}
		in.Body, in.ContentType = raw, "application/octet-stream"
		if a.ContentType != "" {
			in.ContentType = a.ContentType
		}
	} else if hasBody {
		var s string
		if json.Unmarshal(a.Body, &s) == nil {
			in.Body, in.ContentType = []byte(s), "text/plain; charset=utf-8"
			if a.ContentType != "" {
				in.ContentType = a.ContentType
			}
		} else {
			if a.ContentType != "" {
				return sess.errorResult(ctx, kelso.New(problem.InvalidInput, "content_type goes with a string body"))
			}
			in.Body, in.ContentType = a.Body, "application/json"
		}
	}
	return sess.raw(ctx, req, a.Connection, core.TierHTTP, in)
}

func (sess *session) callGraphQL(ctx context.Context, req *mcp.CallToolRequest) *mcp.CallToolResult {
	var a struct {
		Connection    string         `json:"connection"`
		Query         string         `json:"query"`
		OperationName string         `json:"operation_name"`
		Variables     map[string]any `json:"variables"`
	}
	if err := decodeArgs(req.Params.Arguments, &a); err != nil {
		return sess.errorResult(ctx, err)
	}
	return sess.raw(ctx, req, a.Connection, core.TierGraphQL,
		reach.Input{GraphQL: a.Query, OperationName: a.OperationName, Variables: a.Variables})
}

func (sess *session) raw(ctx context.Context, req *mcp.CallToolRequest, con string, tier core.Tier, in reach.Input) *mcp.CallToolResult {
	if strings.TrimSpace(con) == "" {
		return sess.errorResult(ctx, kelso.New(problem.InvalidInput, "connection: name the account"))
	}
	handOver(ctx)
	resp, err := sess.s.cfg.Pipeline.CallRaw(ctx, pipeline.RawCallRequest{Principal: sess.p, Connection: con,
		Tier: tier, Input: in, DryRun: dryRun(req)})
	if err != nil {
		return sess.errorResult(ctx, err)
	}
	return sess.callResult(ctx, resp, false, nil)
}
