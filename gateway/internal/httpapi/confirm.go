package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/upstream"
)

// Confirmation challenges in the workspace's method (ADR-0027): POST /v1/confirm creates one, GET polls it (the web
// popup and the CLI hand-off), POST …/passkey completes a passkey one. The upstream callback completes an upstream one
// (Config.UpstreamConfirm), and Refused logs a round trip the relying party refused.

// Confirmations is the workspace's Confirmer as the routes use it (gateway/internal/confirm).
type Confirmations interface {
	Create(ctx context.Context, p core.Principal, purpose core.ConfirmPurpose, reference string, bound []byte, expires time.Time) (core.ConfirmChallenge, error)
	CreateStepUp(ctx context.Context, p core.Principal, req core.StepUpRequest, requestHash [32]byte) (core.ConfirmChallenge, error)
	Status(ctx context.Context, p core.Principal, id string) (ch core.ConfirmChallenge, status, summary string, err error)
	ConfirmPasskey(ctx context.Context, p core.Principal, id string, credential json.RawMessage, c core.ClientInfo) (string, error)
	Refused(ctx context.Context, res upstream.Result, err error) error
	// LinkBound is the bound value of a link confirmation for the caller (upstream.LinkBound for the provider).
	LinkBound(ctx context.Context, p core.Principal, idp string) ([]byte, error)
}

func (s *Server) confirmations() (Confirmations, error) {
	if s.cfg.Confirmations == nil {
		return nil, notWired("confirmations")
	}
	return s.cfg.Confirmations, nil
}

// sameOriginPost refuses a browser POST that starts a confirmation from another site (ADR-0027 §2.1: a challenge is
// started only by a same-origin POST from the page that shows what is confirmed): it must carry Kelso-Request: 1,
// which no cross-site form can send without a CORS preflight, and an Origin, when present, must be this gateway's.
// A request with an Authorization header (the CLI's token) carries no ambient credential and needs neither.
func (s *Server) sameOriginPost(r *http.Request, always bool) error {
	if !always && len(r.Header.Values("Authorization")) > 0 {
		return nil
	}
	if v := r.Header.Values(authn.RequestHeader); len(v) != 1 || v[0] != "1" {
		return kelso.New(problem.Unauthenticated, "the "+authn.RequestHeader+" header is required")
	}
	own := strings.TrimSuffix(s.cfg.PublicOrigin, "/")
	if o := r.Header.Values("Origin"); len(o) > 1 || (len(o) == 1 && own != "" && o[0] != own) {
		return kelso.New(problem.Unauthenticated, "this request must come from the gateway's own origin")
	}
	return nil
}

func genConfirmChallenge(ch core.ConfirmChallenge) (gen.ConfirmChallenge, error) {
	out := gen.ConfirmChallenge{ChallengeId: string(ch.ID), Method: gen.ConfirmMethod(ch.Method), ExpiresAt: ch.ExpiresAt}
	if ch.Floor {
		floor := true
		out.Floor = &floor // the upstream confirmation, then a passkey over the same value
	}
	if ch.Options != nil {
		o := *ch.Options
		if o.ChallengeID == "" {
			o.ChallengeID = string(ch.ID)
		}
		r, err := webAuthnRequest(o)
		if err != nil {
			return out, err
		}
		if len(o.Details) > 0 {
			d := o.Details
			r.Details = &d
		}
		m := gen.ConfirmMethod(ch.Method)
		r.Method = &m
		out.Options = &r
	}
	if ch.Begin != nil {
		cid := string(ch.Begin.Challenge)
		out.Begin = &gen.UpstreamBeginRequest{Purpose: gen.UpstreamBeginRequestPurpose(ch.Begin.Purpose), ChallengeId: &cid}
	}
	return out, nil
}

// CreateConfirmation creates a confirmation challenge in the workspace's method. A step-up names its request (the
// reference is the request hash, base64url); a link names the provider (the bound value is the caller's link to it).
// Approvals get their challenge with their statement (POST /v1/approvals/statement).
func (s *Server) CreateConfirmation(ctx context.Context, req gen.CreateConfirmationRequestObject) (gen.CreateConfirmationResponseObject, error) {
	c, err := s.confirmations()
	if err != nil {
		return nil, err
	}
	if err := s.sameOriginPost(info(ctx).r, false); err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if ctx, err = requestedMethod(ctx, b.Method); err != nil {
		return nil, err
	}
	var ch core.ConfirmChallenge
	switch core.ConfirmPurpose(b.Purpose) {
	case core.ConfirmStepUp:
		if b.Request == nil {
			return nil, kelso.New(problem.InvalidInput, "a step-up names its request")
		}
		sr, err := coreStepUpRequest(*b.Request)
		if err != nil {
			return nil, err
		}
		h, err := authn.StepUpRequestHash(sr)
		if err != nil {
			return nil, kelso.Wrap(problem.InvalidInput, err, "request")
		}
		if b.Reference != base64.RawURLEncoding.EncodeToString(h[:]) {
			return nil, kelso.New(problem.InvalidInput, "reference must be the request hash")
		}
		ch, err = c.CreateStepUp(ctx, p, sr, h)
		if err != nil {
			return nil, err
		}
	case core.ConfirmLink:
		bound, err := c.LinkBound(ctx, p, b.Reference)
		if err != nil {
			return nil, err
		}
		if ch, err = c.Create(ctx, p, core.ConfirmLink, b.Reference, bound, time.Time{}); err != nil {
			return nil, err
		}
	default:
		return nil, kelso.New(problem.InvalidInput, "an approval's challenge comes with its statement; a connection confirmation with its hand-off")
	}
	out, err := genConfirmChallenge(ch)
	if err != nil {
		return nil, err
	}
	return gen.CreateConfirmation200JSONResponse(out), nil
}

// requestedMethod carries the method a caller asked to confirm in (ADR-0027 §1: under per_person a passkey is always
// taken), for the confirmer to check and use.
func requestedMethod(ctx context.Context, m *gen.ConfirmMethod) (context.Context, error) {
	if m == nil {
		return ctx, nil
	}
	switch cm := core.ConfirmMethod(*m); cm {
	case core.ConfirmPasskey, core.ConfirmUpstream:
		return core.WithConfirmMethod(ctx, cm), nil
	default:
		return ctx, kelso.New(problem.InvalidInput, "method must be passkey or upstream")
	}
}

// GetConfirmation polls a challenge: only its creator, or the same user's web session, sees it.
func (s *Server) GetConfirmation(ctx context.Context, req gen.GetConfirmationRequestObject) (gen.GetConfirmationResponseObject, error) {
	c, err := s.confirmations()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	ch, st, summary, err := c.Status(ctx, p, req.ChallengeId)
	if err != nil {
		return nil, err
	}
	out := gen.GetConfirmation200JSONResponse{ChallengeId: string(ch.ID), Status: gen.ConfirmStatusStatus(st),
		Method: gen.ConfirmMethod(ch.Method), ExpiresAt: ch.ExpiresAt}
	if summary != "" {
		out.Summary = &summary
	}
	return out, nil
}

// ConfirmWithPasskey completes a passkey challenge with an assertion over its bound value.
func (s *Server) ConfirmWithPasskey(ctx context.Context, req gen.ConfirmWithPasskeyRequestObject) (gen.ConfirmWithPasskeyResponseObject, error) {
	c, err := s.confirmations()
	if err != nil {
		return nil, err
	}
	if err := s.sameOriginPost(info(ctx).r, false); err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if b.ChallengeId != req.ChallengeId {
		return nil, kelso.New(problem.InvalidInput, "challenge_id")
	}
	cred, err := json.Marshal(b.Credential)
	if err != nil {
		return nil, kelso.New(problem.InvalidInput, "credential")
	}
	if _, err := c.ConfirmPasskey(ctx, p, req.ChallengeId, cred, clientInfo(ctx)); err != nil {
		return nil, err
	}
	ch, st, summary, err := c.Status(ctx, p, req.ChallengeId)
	if err != nil {
		return nil, err
	}
	out := gen.ConfirmWithPasskey200JSONResponse{ChallengeId: string(ch.ID), Status: gen.ConfirmStatusStatus(st),
		Method: gen.ConfirmMethod(ch.Method), ExpiresAt: ch.ExpiresAt}
	if summary != "" {
		out.Summary = &summary
	}
	return out, nil
}
