package httpapi

// The owner's entry of a personal connection (14 Shared and personal connections): GET|PUT
// /v1/connections/{connection}/policy, its owner only, step-up when it widens; and POST …/policy/follow, which lets a
// connection that keeps its settings follow the workspace again.

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/policy"
)

// PersonalPolicies is the owner's entry of a personal connection: policy.Store.
type PersonalPolicies interface {
	PersonalPolicy(ctx context.Context, p core.Principal, con core.ConnectionID) (policy.PersonalPolicyView, error)
	SetPersonalPolicy(ctx context.Context, p core.Principal, con core.ConnectionID, src []byte, ifMatch string,
		stepUp func(context.Context) (context.Context, error)) (policy.PersonalPolicyView, policy.Change, error)
	FollowWorkspace(ctx context.Context, p core.Principal, con core.ConnectionID,
		stepUp func(context.Context) (context.Context, error)) (policy.PersonalPolicyView, error)
}

func (s *Server) personalPolicies() (PersonalPolicies, error) {
	if s.cfg.PersonalPolicies == nil {
		return nil, notWired("personal connection policies")
	}
	return s.cfg.PersonalPolicies, nil
}

// genPersonalPolicy is the entry in the API's shape: its rules as the document writes them.
func (s *Server) genPersonalPolicy(ctx context.Context, v policy.PersonalPolicyView) (gen.PersonalPolicy, error) {
	rules := make([]gen.JSONObject, 0, len(v.Entry.Rules))
	for _, r := range v.Entry.Rules {
		b, err := json.Marshal(r)
		if err != nil {
			return gen.PersonalPolicy{}, kelso.Wrap(problem.Internal, err, "")
		}
		var o gen.JSONObject
		if err := json.Unmarshal(b, &o); err != nil {
			return gen.PersonalPolicy{}, kelso.Wrap(problem.Internal, err, "")
		}
		rules = append(rules, o)
	}
	out := gen.PersonalPolicy{Rules: &rules, Etag: &v.ETag}
	if v.Entry.Shortcut != "" {
		sc := gen.Shortcut(v.Entry.Shortcut)
		out.Shortcut = &sc
	}
	if m := gen.MarkedActions(v.Entry.Marked); m != "" {
		out.Marked = &m
	}
	if u := gen.UnknownRequests(v.Entry.Unknown); u != "" {
		out.Unknown = &u
	}
	if d := gen.ToolDefinitions(v.Entry.ToolDefinitions); d != "" {
		out.ToolDefinitions = &d
	}
	if r := v.Reach; r != (core.PermissionReach{}) {
		out.Reach = &gen.PermissionReach{Marked: gen.MarkedActions(r.Marked), Unknown: gen.UnknownRequests(r.Unknown), ToolDefinitions: gen.ToolDefinitions(r.ToolDefinitions),
			Sensitive: gen.SensitiveText(r.Sensitive)}
	}
	if t := gen.SensitiveText(v.Entry.Sensitive); t != "" {
		out.Sensitive = &t
	}
	if v.SensitiveHeldByRule {
		out.SensitiveHeldByRule = &v.SensitiveHeldByRule
	}
	if v.Kept != nil {
		out.Kept = &gen.KeptSettings{Since: v.Kept.Since, Kept: nonNil(s.showNames(ctx, v.Kept.Kept)), Loosened: nonNil(s.showNames(ctx, v.Kept.Loosened))}
	}
	return out, nil
}

// GetPersonalPolicy returns the owner's entry of a personal connection to its owner.
func (s *Server) GetPersonalPolicy(ctx context.Context, req gen.GetPersonalPolicyRequestObject) (gen.GetPersonalPolicyResponseObject, error) {
	pp, err := s.personalPolicies()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	v, err := pp.PersonalPolicy(ctx, p, core.ConnectionID(req.Connection))
	if err != nil {
		return nil, err
	}
	out, err := s.genPersonalPolicy(ctx, v)
	if err != nil {
		return nil, err
	}
	return gen.GetPersonalPolicy200JSONResponse(out), nil
}

// PutPersonalPolicy replaces the owner's entry of a personal connection; an entry that widens needs the owner's
// step-up (verified only then, as for connection members).
func (s *Server) PutPersonalPolicy(ctx context.Context, req gen.PutPersonalPolicyRequestObject) (gen.PutPersonalPolicyResponseObject, error) {
	pp, err := s.personalPolicies()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	body := struct {
		Shortcut        *gen.Shortcut        `json:"shortcut,omitempty"`
		Marked          *gen.MarkedActions   `json:"marked,omitempty"`
		Unknown         *gen.UnknownRequests `json:"unknown,omitempty"`
		ToolDefinitions *gen.ToolDefinitions `json:"tool_definitions,omitempty"`
		Sensitive       *gen.SensitiveText   `json:"sensitive,omitempty"`
		Rules           *[]gen.JSONObject    `json:"rules,omitempty"`
	}{req.Body.Shortcut, req.Body.Marked, req.Body.Unknown, req.Body.ToolDefinitions, req.Body.Sensitive, req.Body.Rules}
	src, err := json.Marshal(body)
	if err != nil {
		return nil, kelso.Wrap(problem.InvalidInput, err, "body")
	}
	ifMatch := ""
	if req.Params.IfMatch != nil {
		ifMatch = string(*req.Params.IfMatch)
	}
	// The step-up, verified when the entry turns out to widen, hands what it showed to the store in the context it
	// returns (steppedUp); the store applies the entry only as shown.
	v, _, err := pp.SetPersonalPolicy(ctx, p, core.ConnectionID(req.Connection), src, ifMatch, func(ctx context.Context) (context.Context, error) {
		return s.steppedUp(ctx, p, req.Params.KelsoStepUp)
	})
	if err != nil {
		return nil, err
	}
	out, err := s.genPersonalPolicy(ctx, v)
	if err != nil {
		return nil, err
	}
	return gen.PutPersonalPolicy200JSONResponse(out), nil
}

// FollowWorkspacePolicy lets a personal connection that keeps its settings follow the workspace again, with the owner's
// step-up (asked for only when it keeps some).
func (s *Server) FollowWorkspacePolicy(ctx context.Context, req gen.FollowWorkspacePolicyRequestObject) (gen.FollowWorkspacePolicyResponseObject, error) {
	pp, err := s.personalPolicies()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	v, err := pp.FollowWorkspace(ctx, p, core.ConnectionID(req.Connection), func(ctx context.Context) (context.Context, error) {
		return s.steppedUp(ctx, p, req.Params.KelsoStepUp)
	})
	if err != nil {
		return nil, err
	}
	out, err := s.genPersonalPolicy(ctx, v)
	if err != nil {
		return nil, err
	}
	return gen.FollowWorkspacePolicy200JSONResponse(out), nil
}
