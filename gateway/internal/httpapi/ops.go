package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/view"
)

// callDecision renders a decision for a call result.
func callDecision(d core.Decision, dh [32]byte) (gen.CallDecision, error) {
	out := gen.CallDecision{Outcome: gen.CallDecisionOutcome(d.Outcome), Rules: d.Rules}
	if out.Rules == nil {
		out.Rules = []string{}
	}
	out.DecidedAs = optList(d.DecidedAs)
	if dh != ([32]byte{}) {
		h := b64s(dh[:])
		out.DescriptorHash = &h
	}
	if d.Outcome == core.OutcomeAsk || d.Outcome == core.OutcomeAskJudge {
		a, err := into[gen.JSONObject](d.Approvers)
		if err != nil {
			return gen.CallDecision{}, err
		}
		out.Approvers = &a
	}
	return out, nil
}

// callResult renders an executed (or dry-run) call.
func callResult(r pipeline.CallResponse) (gen.CallResult, error) {
	dec, err := callDecision(r.Decision, r.DH)
	if err != nil {
		return gen.CallResult{}, err
	}
	out := gen.CallResult{ActingUser: actingUser(r.ActingUser), Call: string(r.Call), Status: gen.CallResultStatus(r.Status), Decision: dec}
	if len(r.Output) > 0 {
		out.Data = json.RawMessage(r.Output)
	}
	if r.Screening != nil {
		sc, err := into[gen.Screening](r.Screening)
		if err != nil {
			return gen.CallResult{}, err
		}
		out.Screening = &sc
	}
	return out, nil
}

// waitURL is where the requester long-polls an approval.
func (s *Server) waitURL(id core.ApprovalID) string {
	return s.cfg.PublicOrigin + "/v1/approvals/" + url.PathEscape(string(id)) + "/wait"
}

// CallOp runs an op through the pipeline (02): 200 with the result, or 202 when the call waits for approval.
func (s *Server) CallOp(ctx context.Context, req gen.CallOpRequestObject) (gen.CallOpResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	input := json.RawMessage(`{}`)
	if req.Body != nil {
		if input, err = rawObject(*req.Body); err != nil {
			return nil, err
		}
	}
	dry := req.Params.KelsoDryRun != nil && *req.Params.KelsoDryRun
	call := func(end *pipeline.Ending) (gen.CallOpResponseObject, error) {
		info(ctx).handed = true
		resp, err := s.cfg.Pipeline.Call(ctx, pipeline.CallRequest{Principal: p, Connection: string(req.Connection),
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
		// The key's request hash is over the canonical input (aliases folded: slack.reaction.add's ts and
		// timestamp are one request), as the pipeline describes and holds it.
		canon := s.cfg.Pipeline.CanonicalCallInput(ctx, pipeline.CallRequest{Principal: p, Connection: string(req.Connection),
			Op: req.Op, Input: input})
		res, err = s.idempotent(ctx, p, *req.Params.IdempotencyKey, req, canon, call)
	}
	if err != nil {
		return nil, err
	}
	return withAccount(res, s.explicitAccount(ctx, p, string(req.Connection))), nil // Every result names its account
}

// approvalRequired says that call waits for a, and where.
func (s *Server) approvalRequired(ctx context.Context, a core.Approval, call string) (gen.ApprovalRequired, error) {
	p, err := principal(ctx)
	if err != nil {
		return gen.ApprovalRequired{}, err
	}
	out := gen.ApprovalRequired{Status: gen.ApprovalRequiredStatusApprovalRequired, Call: nonEmpty(call)}
	out.Approval.Id, out.Approval.Summary, out.Approval.ExpiresAt = string(a.ID), a.Summary, a.ExpiresAt
	out.Approval.WaitUrl, out.Approval.PageUrl = s.waitURL(a.ID), nonEmpty(core.ApprovalPage(s.cfg.PublicOrigin, p, a.ID))
	info(ctx).header.Set("Location", out.Approval.WaitUrl)
	return out, nil
}

// callResponse renders a pipeline response: 202 for a held call, 200 otherwise.
func (s *Server) callResponse(ctx context.Context, resp pipeline.CallResponse) (gen.CallOpResponseObject, error) {
	if resp.Status == pipeline.StatusApprovalRequired {
		if resp.Approval == nil {
			return nil, kelso.New(problem.Internal, "")
		}
		out, err := s.approvalRequired(ctx, *resp.Approval, string(resp.Call))
		return gen.CallOp202JSONResponse(out), err
	}
	cr, err := callResult(resp)
	if err != nil {
		return nil, unrendered(resp.Call, err)
	}
	return gen.CallOp200JSONResponse(cr), nil
}

// unrendered is the error of a call that ran and whose result can't be rendered. It counts as sent, so outcomeOf keeps
// the Idempotency-Key and a retry doesn't run the call again.
func unrendered(call core.CallID, err error) error {
	return &kelso.Error{Code: problem.Internal, Call: string(call), Sent: true, Err: err}
}

// GetCatalog lists every op the caller can call on at least one visible connection, with the outcome the active
// policy gives a call without arguments on each connection (a preview: targets can change it).
func (s *Server) GetCatalog(ctx context.Context, _ gen.GetCatalogRequestObject) (gen.GetCatalogResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	defs, err := s.cfg.Catalog.Ops(ctx, p)
	if err != nil {
		return nil, err
	}
	if v, ok := view.FromContext(ctx); ok {
		defs = catalog.InView(defs, v) // A view only narrows the token's catalog
	}
	type key struct {
		id string
		v  int
	}
	byOp := map[key]*gen.CatalogOp{}
	var order []key
	for _, d := range defs {
		k := key{d.Op.ID, d.Op.Version}
		op, ok := byOp[k]
		if !ok {
			in, err := jsonObject(d.InputSchema)
			if err != nil {
				return nil, err
			}
			outSchema, err := jsonObject(d.OutputSchema)
			if err != nil {
				return nil, err
			}
			op = &gen.CatalogOp{Id: d.Op.ID, Version: d.Op.Version, Title: d.Title, Summary: nonEmpty(d.Summary),
				Hash: d.Hash, Kind: gen.CatalogOpKind(d.Op.Kind), Risk: d.Op.Risk, Effects: d.Op.Effects,
				InputSchema: in, OutputSchema: outSchema}
			if op.Effects == nil {
				op.Effects = []string{}
			}
			switch d.Op.Transfer {
			case core.TransferDownload, core.TransferUpload:
				t := gen.CatalogOpTransfer(d.Op.Transfer)
				op.Transfer = &t
			}
			byOp[k] = op
			order = append(order, k)
		}
		opRef := d.Op
		dec := s.cfg.Policy.Decide(ctx, core.Descriptor{Workspace: p.Workspace, Connection: d.Connection, Tier: core.TierOp,
			Action: core.ActionCall, Op: &opRef, Args: map[string]any{}, Targets: map[string][]string{}, Principal: p,
			Session: core.SessionRef{ID: p.Session, Taint: core.TaintNone}, Now: s.now()},
			core.DecisionContext{DryRun: true, Listing: true})
		outcome := gen.CatalogOpConnectionsOutcomeDeny
		switch dec.Outcome {
		case core.OutcomeAllow:
			outcome = gen.CatalogOpConnectionsOutcomeAllow
		case core.OutcomeAsk, core.OutcomeAskJudge:
			outcome = gen.CatalogOpConnectionsOutcomeAsk
		}
		op.Connections = append(op.Connections, struct {
			BrokerUpgradeNeeded *bool                           `json:"broker_upgrade_needed,omitempty"`
			Connection          string                          `json:"connection"`
			Label               *string                         `json:"label,omitempty"`
			Outcome             gen.CatalogOpConnectionsOutcome `json:"outcome"`
			ProviderRule        *string                         `json:"provider_rule,omitempty"`
		}{Connection: string(d.Connection.ID), Label: nonEmpty(d.Connection.Label), Outcome: outcome, ProviderRule: nonEmpty(d.Barred)})
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].id != order[j].id {
			return order[i].id < order[j].id
		}
		return order[i].v < order[j].v
	})
	out := gen.Catalog{Ops: make([]gen.CatalogOp, 0, len(order))}
	for _, k := range order {
		out.Ops = append(out.Ops, *byOp[k])
	}
	// The ETag is a digest of this caller's catalog (24 Discovery: the CLI keeps it by ETag); If-None-Match with
	// it is a 304 without the body.
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	ri := info(ctx)
	ri.header.Set("ETag", etag)
	// The catalog depends on the Kelso-View header (and the caller): a cache must never answer one view with another.
	ri.header.Add("Vary", "Kelso-View")
	if etagMatches(ri.r.Header.Get("If-None-Match"), etag) {
		return catalogNotModified{}, nil
	}
	return gen.GetCatalog200JSONResponse(out), nil
}

// catalogNotModified is the 304 of GET /v1/catalog (the ETag header is set already).
type catalogNotModified struct{}

func (catalogNotModified) VisitGetCatalogResponse(w http.ResponseWriter) error {
	w.WriteHeader(http.StatusNotModified)
	return nil
}

// etagMatches reports whether an If-None-Match header names etag (weak comparison, RFC 9110 13.1.2).
func etagMatches(header, etag string) bool {
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimPrefix(strings.TrimSpace(t), "W/")
		if t == etag || t == "*" {
			return true
		}
	}
	return false
}

func actingUser(u *core.ActingUser) *gen.ActingUser {
	if u == nil {
		return nil
	}
	return &gen.ActingUser{Id: string(u.ID), ExternalId: u.ExternalID, StatedBy: string(u.StatedBy)}
}
