package httpapi

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// The workspace's own limits on accesses (05 The clock). A shorter time holds at once, a longer one or none needs step-up,
// and a second person where the two-person rule is on.

// accessLimitsETag names the limits themselves: the same ones again are no conflict.
func accessLimitsETag(l tokens.WorkspaceLimits) string {
	return fmt.Sprintf("%q", fmt.Sprintf("%d-%d", l.IdleMax, l.AgeMax))
}

func accessLimitsView(st tokens.LimitsState) gen.AccessLimitsView {
	v := gen.AccessLimitsView{Workspace: gen.AccessLimits{IdleMaxS: &st.Own.IdleMax, AgeMaxS: &st.Own.AgeMax}}
	v.Operator.IdleDefaultS, v.Operator.IdleMaxS, v.Operator.AgeMaxS = st.Holds.IdleDefault, st.Holds.IdleMax, st.Holds.AgeMax
	return v
}

// accessLimitsOf refuses a body that leaves a limit out: taken as none, it would lift a protection that nobody mentioned.
func accessLimitsOf(b *gen.AccessLimits) (tokens.WorkspaceLimits, error) {
	b, err := required(b)
	if err != nil {
		return tokens.WorkspaceLimits{}, err
	}
	if b.IdleMaxS == nil || b.AgeMaxS == nil {
		return tokens.WorkspaceLimits{}, kelso.New(problem.InvalidInput, "idle_max_s and age_max_s are required; 0 is no limit")
	}
	return tokens.WorkspaceLimits{IdleMax: *b.IdleMaxS, AgeMax: *b.AgeMaxS}, nil
}

func (s *Server) accessLimits(ctx context.Context) (core.Principal, error) {
	if s.cfg.AccessLimits == nil {
		return core.Principal{}, unavailable("limits on accesses")
	}
	return principal(ctx)
}

// GetAccessLimits returns the limits in effect.
func (s *Server) GetAccessLimits(ctx context.Context, _ gen.GetAccessLimitsRequestObject) (gen.GetAccessLimitsResponseObject, error) {
	p, err := s.accessLimits(ctx)
	if err != nil {
		return nil, err
	}
	st, err := s.cfg.AccessLimits.OwnLimits(ctx, p.Workspace)
	if err != nil {
		return nil, err
	}
	return gen.GetAccessLimits200JSONResponse{Body: accessLimitsView(st),
		Headers: gen.GetAccessLimits200ResponseHeaders{ETag: nonEmpty(accessLimitsETag(st.Own))}}, nil
}

// PutAccessLimits replaces them.
func (s *Server) PutAccessLimits(ctx context.Context, req gen.PutAccessLimitsRequestObject) (gen.PutAccessLimitsResponseObject, error) {
	p, err := s.accessLimits(ctx)
	if err != nil {
		return nil, err
	}
	want, err := accessLimitsOf(req.Body)
	if err != nil {
		return nil, err
	}
	if str(req.Params.IfMatch) == "" {
		return nil, kelso.New(problem.InvalidInput, "If-Match is required: the ETag of GET")
	}
	ctx, stepped, err := s.stepUpGiven(ctx, p, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	cur, err := s.cfg.AccessLimits.OwnLimits(ctx, p.Workspace)
	if err != nil {
		return nil, err
	}
	if *req.Params.IfMatch != accessLimitsETag(cur.Own) {
		return nil, kelso.New(problem.Conflict, "these limits changed; reload them")
	}
	done, err := s.cfg.AccessLimits.SetOwnLimits(ctx, p, cur.Own, want, stepped)
	if a, held := heldApproval(err); held {
		return gen.PutAccessLimits202JSONResponse(genApproval(a, nil)), nil
	}
	if err != nil {
		return nil, err
	}
	return gen.PutAccessLimits200JSONResponse{Body: accessLimitsView(done.LimitsState),
		Headers: gen.PutAccessLimits200ResponseHeaders{ETag: nonEmpty(accessLimitsETag(done.Own))}}, nil
}

// PreviewAccessLimits says whom limits would reach; nothing is stored.
func (s *Server) PreviewAccessLimits(ctx context.Context, req gen.PreviewAccessLimitsRequestObject) (gen.PreviewAccessLimitsResponseObject, error) {
	p, err := s.accessLimits(ctx)
	if err != nil {
		return nil, err
	}
	want, err := accessLimitsOf(req.Body)
	if err != nil {
		return nil, err
	}
	ch, err := s.cfg.AccessLimits.PreviewOwnLimits(ctx, p, want)
	if err != nil {
		return nil, err
	}
	out := gen.PreviewAccessLimits200JSONResponse{Loosens: ch.Loosens, Own: []gen.EndingAccess{}, Others: []gen.ReachedMember{},
		WorkspaceAgents: ch.Reached.WorkspaceAgents}
	for _, e := range ch.Reached.Own {
		out.Own = append(out.Own, gen.EndingAccess{Holder: e.Holder, Name: displayLine(e.Name), Access: accessEnd(e.End)})
	}
	for user, n := range ch.Reached.Others {
		out.Others = append(out.Others, gen.ReachedMember{User: string(user), Count: n})
	}
	slices.SortFunc(out.Others, func(a, b gen.ReachedMember) int { return cmp.Compare(a.User, b.User) })
	return out, nil
}
