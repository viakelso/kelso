package httpapi

import (
	"context"
	"encoding/json"
	"net/http"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reach"
)

// CallHTTP is POST /v1/connections/{connection}/http: one raw REST request to the connection's service.
func (s *Server) CallHTTP(ctx context.Context, req gen.CallHTTPRequestObject) (gen.CallHTTPResponseObject, error) {
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	in, err := httpInput(gen.RawHTTPRequest(*req.Body))
	if err != nil {
		return nil, err
	}
	res, err := s.callRaw(ctx, string(req.Connection), core.TierHTTP, in, req.Params.KelsoDryRun)
	if err != nil {
		return nil, err
	}
	switch r := res.(type) {
	case gen.CallOp200JSONResponse:
		return gen.CallHTTP200JSONResponse(r), nil
	case gen.CallOp202JSONResponse:
		return gen.CallHTTP202JSONResponse(r), nil
	}
	return nil, kelso.New(problem.Internal, "")
}

// CallGraphQL is POST /v1/connections/{connection}/graphql: one GraphQL operation.
func (s *Server) CallGraphQL(ctx context.Context, req gen.CallGraphQLRequestObject) (gen.CallGraphQLResponseObject, error) {
	if req.Body == nil || req.Body.Query == "" {
		return nil, kelso.New(problem.InvalidInput, "query")
	}
	in := reach.Input{GraphQL: req.Body.Query}
	if req.Body.OperationName != nil {
		in.OperationName = *req.Body.OperationName
	}
	if req.Body.Variables != nil {
		in.Variables = *req.Body.Variables
	}
	res, err := s.callRaw(ctx, string(req.Connection), core.TierGraphQL, in, req.Params.KelsoDryRun)
	if err != nil {
		return nil, err
	}
	switch r := res.(type) {
	case gen.CallOp200JSONResponse:
		return gen.CallGraphQL200JSONResponse(r), nil
	case gen.CallOp202JSONResponse:
		return gen.CallGraphQL202JSONResponse(r), nil
	}
	return nil, kelso.New(problem.Internal, "")
}

func (s *Server) callRaw(ctx context.Context, con string, tier core.Tier, in reach.Input, dry *bool) (gen.CallOpResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	info(ctx).handed = true
	resp, err := s.cfg.Pipeline.CallRaw(ctx, pipeline.RawCallRequest{Principal: p, Connection: con, Tier: tier,
		Input: in, DryRun: dry != nil && *dry})
	if err != nil {
		return nil, err
	}
	res, err := s.callResponse(ctx, resp)
	if err != nil {
		return nil, err
	}
	return withAccount(res, s.explicitAccount(ctx, p, con)), nil
}

// httpInput turns the API's request into the stored form: a JSON body goes as application/json, a string body
// with its content type (text/plain by default), and body_base64's bytes as they are, with their content type
// (application/octet-stream by default).
func httpInput(b gen.RawHTTPRequest) (reach.Input, error) {
	in := reach.Input{Method: string(b.Method), Path: b.Path}
	if b.Query != nil {
		in.Query = *b.Query
	}
	if b.Headers != nil {
		h := http.Header{}
		for k, v := range *b.Headers {
			h.Add(k, v)
		}
		in.Header = h
	}
	if b.BodyBase64 != nil {
		if b.Body != nil {
			return reach.Input{}, kelso.New(problem.InvalidInput, "body and body_base64: send one")
		}
		raw, err := reach.DecodeBodyBase64(*b.BodyBase64)
		if err != nil {
			return reach.Input{}, err
		}
		in.Body, in.ContentType = raw, "application/octet-stream"
		if b.ContentType != nil {
			in.ContentType = *b.ContentType
		}
		return in, nil
	}
	switch v := b.Body.(type) {
	case nil:
		if b.ContentType != nil {
			return reach.Input{}, kelso.New(problem.InvalidInput, "content_type without a body")
		}
	case string:
		in.Body, in.ContentType = []byte(v), "text/plain; charset=utf-8"
		if b.ContentType != nil {
			in.ContentType = *b.ContentType
		}
	default:
		if b.ContentType != nil {
			return reach.Input{}, kelso.New(problem.InvalidInput, "content_type goes with a string body")
		}
		body, err := json.Marshal(v)
		if err != nil {
			return reach.Input{}, kelso.New(problem.InvalidInput, "body")
		}
		in.Body, in.ContentType = body, "application/json"
	}
	return in, nil
}
