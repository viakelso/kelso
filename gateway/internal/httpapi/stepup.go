package httpapi

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

var pathParam = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// stepUpRequest rebuilds the request a step-up is bound to (05 Step-up) from the request as received: the method,
// the OpenAPI route template the router matched, the path and query parameters as strings, the full body as sent,
// and the If-Match value.
func stepUpRequest(ctx context.Context) (core.StepUpRequest, error) {
	ri := info(ctx)
	r := ri.r
	method, route, ok := strings.Cut(r.Pattern, " ")
	if !ok || route == "" {
		return core.StepUpRequest{}, kelso.New(problem.Internal, "")
	}
	params := map[string]string{}
	for _, m := range pathParam.FindAllStringSubmatch(route, -1) {
		params[m[1]] = r.PathValue(m[1])
	}
	for k, vs := range r.URL.Query() {
		if len(vs) != 1 {
			return core.StepUpRequest{}, kelso.New(problem.InvalidInput, "query parameter "+k)
		}
		if _, dup := params[k]; dup {
			return core.StepUpRequest{}, kelso.New(problem.InvalidInput, "query parameter "+k)
		}
		params[k] = vs[0]
	}
	p, err := principal(ctx)
	if err != nil {
		return core.StepUpRequest{}, err
	}
	req := core.StepUpRequest{Workspace: string(p.Workspace), Method: method, Route: route, Params: params}
	if len(ri.body) > 0 {
		if !json.Valid(ri.body) {
			return core.StepUpRequest{}, kelso.New(problem.InvalidInput, "body")
		}
		req.Body = json.RawMessage(ri.body)
	}
	if v := r.Header.Get("If-Match"); v != "" {
		req.ExpectedVersion = &v
	}
	return req, nil
}

// stepUp returns the request's step-up (the Kelso-Step-Up assertion and the request it must be bound to), or
// step_up_required when the header is absent.
func stepUp(ctx context.Context, header *string) (core.StepUp, error) {
	if header == nil || *header == "" {
		return core.StepUp{}, kelso.New(problem.StepUpRequired, "")
	}
	a, err := authn.ParseStepUpHeader(*header)
	if err != nil {
		return core.StepUp{}, err
	}
	req, err := stepUpRequest(ctx)
	if err != nil {
		return core.StepUp{}, err
	}
	return core.StepUp{Request: req, Assertion: a}, nil
}

// verifyStepUp verifies and spends the request's step-up through the Authenticator (for routes whose port doesn't
// take the step-up itself). A request the gateway runs for a confirmed change set or in setup mode (elevated) has
// its step-up already: the owner's touch over the set or over the mode.
func (s *Server) verifyStepUp(ctx context.Context, p core.Principal, header *string) (err error) {
	if stepUpCovered(ctx) {
		return nil
	}
	defer func() {
		if err != nil {
			s.auditRefusal(info(ctx).r, &p, err)
		}
	}()
	su, err := stepUp(ctx, header)
	if err != nil {
		return err
	}
	h, err := authn.StepUpRequestHash(su.Request)
	if err != nil {
		return kelso.Wrap(problem.InvalidInput, err, "step-up request")
	}
	return s.cfg.Authenticator.VerifyStepUp(ctx, p, h, su.Assertion)
}

// steppedUp verifies the request's step-up (verifyStepUp) and returns ctx marked with it (core.WithStepUp) when it
// was this request's own, verified here: an elevated request (an item of a confirmed change set, setup mode) isn't
// marked, so a change that asks for a fresh step-up of its own (any change to an owner's role, in the team service)
// is refused there.
func (s *Server) steppedUp(ctx context.Context, p core.Principal, header *string) (context.Context, error) {
	// What the step-up showed is handed to the change, which compares it with what it derives under its lock.
	ctx, _ = core.WithStepUpShown(ctx)
	if err := s.verifyStepUp(ctx, p, header); err != nil {
		return ctx, err
	}
	if stepUpCovered(ctx) {
		return ctx, nil
	}
	return core.WithStepUp(ctx), nil
}

// stepUpGiven is for routes where a step-up is optional (a loosening needs one, a tightening doesn't): whether the
// request carries a verified one (spent here) or runs elevated (stepUpCovered), and ctx marked with it
// (core.WithStepUp) when it was this request's own, verified here, as steppedUp marks it.
func (s *Server) stepUpGiven(ctx context.Context, p core.Principal, header *string) (context.Context, bool, error) {
	if stepUpCovered(ctx) {
		return ctx, true, nil
	}
	if header == nil || *header == "" {
		return ctx, false, nil
	}
	ctx, _ = core.WithStepUpShown(ctx) // as in steppedUp
	if err := s.verifyStepUp(ctx, p, header); err != nil {
		return ctx, false, err
	}
	return core.WithStepUp(ctx), true, nil
}

// elevatedKey keys an elevated request in its context: one the gateway itself runs as a person, with that person's
// step-up already given, for an item of a change set they confirmed or for the named agent in setup mode (30
// Agent-driven setup). Only the gateway's own code puts it in a context (the key is this package's); no header or
// body a client sends can.
type elevatedKey struct{}

type elevated struct {
	p core.Principal // who the request runs as
}

func withElevated(ctx context.Context, p core.Principal) context.Context {
	return context.WithValue(ctx, elevatedKey{}, elevated{p: p})
}

func elevatedFrom(ctx context.Context) (elevated, bool) {
	e, ok := ctx.Value(elevatedKey{}).(elevated)
	return e, ok
}

// stepUpCovered reports an elevated request.
func stepUpCovered(ctx context.Context) bool {
	_, ok := elevatedFrom(ctx)
	return ok
}
