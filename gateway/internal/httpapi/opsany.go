package httpapi

import (
	"bytes"
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/view"
)

// CallOpAny is POST /v1/ops/{op}: an op call where the gateway chooses the account (24 Choosing the account for a
// call, rules 1 to 6; ADR-0035). The responses are those of CallOp, and every result carries `account` with
// `chosen_by`. Without Config.Accounts the route answers internal.
//
// The account is chosen before anything else: an explicit or default account that the token can't use fails here and
// never falls back to another one. The chosen connection is then called exactly as the per-connection route calls it,
// by id, so policy, approvals and audit see a call on that connection. Under an Idempotency-Key the request hash binds
// the chosen connection: a retry that would resolve to another account is another request (conflict), never a
// replay of the first.
func (s *Server) CallOpAny(ctx context.Context, req gen.CallOpAnyRequestObject) (gen.CallOpAnyResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if s.cfg.Accounts == nil {
		return nil, kelso.New(problem.Internal, "")
	}
	if err := strictCallBody(info(ctx).body); err != nil {
		return nil, err
	}
	input := json.RawMessage(`{}`)
	var named string
	dry := false
	if b := req.Body; b != nil {
		if b.Input != nil {
			if input, err = rawObject(b.Input); err != nil {
				return nil, err
			}
		}
		if b.Connection != nil {
			if named = *b.Connection; named == "" {
				return nil, kelso.New(problem.InvalidInput, "connection is empty")
			}
		}
		dry = b.DryRun != nil && *b.DryRun
	}
	opID, version, err := catalog.ParseOpRef(req.Op)
	if err != nil {
		return nil, err
	}
	areq := routing.AccountRequest{Op: opID, Version: version, Connection: named}
	if v, ok := view.FromContext(ctx); ok {
		areq.View = &v
	}
	acct, err := s.cfg.Accounts.Choose(ctx, p, areq)
	if err != nil {
		return nil, err
	}
	// The per-connection call on the chosen connection, by id.
	r1 := gen.CallOpRequestObject{Connection: gen.ConnectionPath(acct.Connection.ID), Op: req.Op}
	call := func(end *pipeline.Ending) (gen.CallOpResponseObject, error) {
		info(ctx).handed = true
		resp, err := s.cfg.Pipeline.Call(ctx, pipeline.CallRequest{Principal: p, Connection: string(r1.Connection),
			Op: req.Op, Input: input, DryRun: dry, Ending: end})
		if err != nil {
			return nil, err
		}
		return s.callResponse(ctx, resp)
	}
	var res gen.CallOpResponseObject
	if req.Params.IdempotencyKey == nil || dry || s.cfg.Idempotency == nil {
		res, err = call(nil)
	} else {
		canon := s.cfg.Pipeline.CanonicalCallInput(ctx, pipeline.CallRequest{Principal: p, Connection: string(r1.Connection),
			Op: req.Op, Input: input})
		res, err = s.idempotent(ctx, p, *req.Params.IdempotencyKey, r1, canon, call)
	}
	if err != nil {
		return nil, err
	}
	switch r := withAccount(res, callAccount(acct)).(type) {
	case gen.CallOp200JSONResponse:
		return gen.CallOpAny200JSONResponse(r), nil
	case gen.CallOp202JSONResponse:
		return gen.CallOpAny202JSONResponse(r), nil
	}
	return nil, kelso.New(problem.Internal, "")
}

// explicitAccount is the account of a per-connection call (POST /v1/connections/{c}/ops/{op}): the connection its path
// names, chosen_by explicit. The pipeline already resolved it, so a failure here only leaves `account` out.
func (s *Server) explicitAccount(ctx context.Context, p core.Principal, con string) *gen.CallAccount {
	ref, err := s.cfg.Catalog.Connection(ctx, p, con)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "call account", "err", err)
		return nil
	}
	acct := routing.Account{Connection: ref, Ref: routing.Ref(ref), ChosenBy: routing.ChosenExplicit}
	if s.cfg.Accounts != nil {
		if acct, err = s.cfg.Accounts.Describe(ctx, p, ref, routing.ChosenExplicit); err != nil {
			s.cfg.Log.WarnContext(ctx, "call account", "err", err)
			return nil
		}
	}
	return callAccount(acct)
}

// withAccount sets `account` on a call's result or approval.
func withAccount(res gen.CallOpResponseObject, a *gen.CallAccount) gen.CallOpResponseObject {
	if a == nil {
		return res
	}
	switch r := res.(type) {
	case gen.CallOp200JSONResponse:
		r.Account = a
		return r
	case gen.CallOp202JSONResponse:
		r.Account = a
		return r
	}
	return res
}

func callAccount(a routing.Account) *gen.CallAccount {
	return &gen.CallAccount{Ref: a.Ref, Id: string(a.Connection.ID), Label: nonEmpty(a.Connection.Label),
		Identity: nonEmpty(a.Identity), Kind: (*gen.CallAccountKind)(nonEmpty(a.Kind)), ChosenBy: gen.CallAccountChosenBy(a.ChosenBy)}
}

// strictCallBody refuses an OpCallRequest with a member it doesn't define: a misspelt "connection" would otherwise
// be dropped and the gateway would choose the account itself.
func strictCallBody(raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var b struct {
		Connection *string         `json:"connection"`
		Input      json.RawMessage `json:"input"`
		DryRun     *bool           `json:"dry_run"`
	}
	if err := dec.Decode(&b); err != nil {
		return kelso.New(problem.InvalidInput, "body: an OpCallRequest has only connection, input and dry_run")
	}
	return nil
}
