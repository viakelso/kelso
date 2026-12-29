package fakegw

import (
	"context"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// RawCall is one raw request the fake received.
type RawCall struct {
	Connection string
	DryRun     bool
	HTTP       *gen.RawHTTPRequest
	GraphQL    *gen.RawGraphQLRequest
}

// CallHTTP records the request in g.Raw and answers g.RawResult, else 200 with the request as data.
func (g *Gateway) CallHTTP(_ context.Context, req gen.CallHTTPRequestObject) (gen.CallHTTPResponseObject, error) {
	if req.Body == nil {
		return gen.CallHTTPdefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, ""), StatusCode: 400}, nil
	}
	b := gen.RawHTTPRequest(*req.Body)
	r := g.rawCall(RawCall{Connection: string(req.Connection), HTTP: &b, DryRun: req.Params.KelsoDryRun != nil && *req.Params.KelsoDryRun})
	return gen.CallHTTP200JSONResponse(r), nil
}

// CallGraphQL records the request in g.Raw and answers like CallHTTP.
func (g *Gateway) CallGraphQL(_ context.Context, req gen.CallGraphQLRequestObject) (gen.CallGraphQLResponseObject, error) {
	if req.Body == nil {
		return gen.CallGraphQLdefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, ""), StatusCode: 400}, nil
	}
	b := gen.RawGraphQLRequest(*req.Body)
	r := g.rawCall(RawCall{Connection: string(req.Connection), GraphQL: &b, DryRun: req.Params.KelsoDryRun != nil && *req.Params.KelsoDryRun})
	return gen.CallGraphQL200JSONResponse(r), nil
}

func (g *Gateway) rawCall(c RawCall) gen.CallResult {
	g.mu.Lock()
	g.Raw = append(g.Raw, c)
	g.mu.Unlock()
	var data any = map[string]any{"status": 200, "body": map[string]any{"ok": true}}
	return gen.CallResult{Status: gen.CallResultStatusOk, Data: &data}
}
