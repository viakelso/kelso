package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// ProblemType is the type URI prefix of every problem.
const ProblemType = "https://viakelso.com/errors/"

// problemOf renders an error as an RFC 9457 problem (13 Errors). Only the code, its registered title and the safe
// fields of a *kelso.Error are rendered; an internal error carries no detail at all.
func problemOf(err error) gen.Problem {
	ke := core.AnswerOf(err)
	code := ke.Code
	inf, ok := problem.Lookup(code)
	if !ok {
		code, inf = problem.Internal, mustLookup(problem.Internal)
	}
	p := gen.Problem{Type: ProblemType + string(code), Title: inf.Title, Status: inf.Status, Code: gen.ErrorCode(code)}
	if code != problem.Internal {
		p.Detail = nonEmpty(ke.Detail)
		p.Refusal = nonEmpty(ke.Refusal)
		p.Reason = nonEmpty(ke.Reason)
	}
	if d := ke.DecidedBy(); d != nil {
		p.DecidedBy = &gen.DecidedBy{Layer: string(d.Layer), Rule: nonEmpty(d.Rule), ChangedBy: d.ChangedBy}
		if d.Caller {
			p.DecidedBy.Caller = &d.Caller
		}
	}
	p.CanPass = ke.CanPass()
	p.History = nonEmpty(ke.History)
	p.Call, p.Approval = nonEmpty(ke.Call), nonEmpty(ke.Approval)
	p.ReachedService = (*gen.ProblemReachedService)(nonEmpty(string(ke.ReachedService())))
	p.Unanswered = trueOrNil(ke.Unanswered)
	p.RetryAfter = seconds(ke.RetryAfter)
	if ke.FitCapS > 0 && code == problem.LimitExceeded {
		n := ke.FitCapS
		p.FitCapS = &n
	}
	// A limit a workspace setting holds names the setting and its value, so the caller can ask an admin to raise it.
	if ke.Setting != "" && (code == problem.LimitExceeded || code == problem.TooManyPending) {
		p.Setting = nonEmpty(ke.Setting)
		if ke.Limit > 0 {
			n := ke.Limit
			p.Limit = &n
		}
	}
	// The account refusals list the accounts that would run the op (24 Choosing the account for a call).
	var choices []kelso.Choice
	switch code {
	case problem.AccountAmbiguous, problem.AccountUnknown, problem.OutsideFocus:
		choices = ke.Choices
	}
	if len(choices) > 0 {
		cs := make([]gen.Choice, len(choices))
		for i, c := range choices {
			cs[i] = gen.Choice{Ref: c.Ref, Id: nonEmpty(c.ID), Label: nonEmpty(c.Label), Identity: nonEmpty(c.Identity),
				Kind: (*gen.ChoiceKind)(nonEmpty(c.Kind))}
		}
		p.Choices = &cs
	}
	return p
}

func mustLookup(c problem.Code) problem.Info {
	i, _ := problem.Lookup(c)
	return i
}

// seconds rounds up; nil for none.
func seconds(d time.Duration) *int {
	if d <= 0 {
		return nil
	}
	n := int((d + time.Second - 1) / time.Second)
	return &n
}

func trueOrNil(b bool) *bool {
	if !b {
		return nil
	}
	return &b
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// writeError writes err as a problem. Internal causes go to the log, never to the client.
func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	p := problemOf(err)
	if p.ReachedService == nil {
		p.ReachedService = (*gen.ProblemReachedService)(nonEmpty(string(callReached(r, problem.Code(p.Code)))))
	}
	if p.Code == gen.ErrorCode(problem.Internal) {
		s.cfg.Log.ErrorContext(r.Context(), "internal error", "method", r.Method, "path", s.logPath(r.URL.Path), "err", err)
	}
	h := w.Header()
	h.Set("Content-Type", "application/problem+json")
	h.Set("Cache-Control", "no-store")
	if p.RetryAfter != nil {
		h.Set("Retry-After", strconv.Itoa(*p.RetryAfter))
	}
	switch p.Code {
	case gen.ErrorCode(problem.Unauthenticated), gen.ErrorCode(problem.AuthorizationInactive), gen.ErrorCode(problem.AuthorizationExpired):
		if s.tokenEnded(r) {
			h.Set("WWW-Authenticate", `DPoP error="invalid_token", algs="ES256 EdDSA"`)
		} else {
			h.Set("WWW-Authenticate", `DPoP algs="ES256 EdDSA"`)
		}
	case gen.ErrorCode(problem.StepUpRequired):
		h.Set("WWW-Authenticate", `DPoP algs="ES256 EdDSA"`)
	case gen.ErrorCode(problem.InvalidDPoP):
		if ri, ok := r.Context().Value(ctxKey{}).(*reqInfo); ok && ri.needNonce {
			d := "use_dpop_nonce"
			p.Detail = &d
		}
		if p.Detail != nil && *p.Detail == "use_dpop_nonce" {
			if nonce, nerr := s.cfg.AS.DPoPNonce(r.Context(), core.NonceWorkspace(err, s.cfg.Workspace)); nerr == nil && nonce != "" {
				h.Set("DPoP-Nonce", nonce)
			}
			h.Set("WWW-Authenticate", `DPoP error="use_dpop_nonce", algs="ES256 EdDSA"`)
		} else {
			h.Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof", algs="ES256 EdDSA"`)
		}
	}
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}

// callReached is what a problem that doesn't say it itself may claim about the service, "" for a request that isn't a
// call. A call that was refused before the pipeline got it sent nothing. With an Idempotency-Key that isn't said: an
// earlier request with the key may have been sent, and the caller reads the answer as being about both. Nor is it said
// with a refused proof (code): something on the way may have sent the request twice, and then the copy with the used
// proof is refused while the other one runs.
func callReached(r *http.Request, code problem.Code) kelso.Reached {
	if !callRoute(r) {
		return ""
	}
	if info(r.Context()).handed {
		return kelso.ReachedUnknown
	}
	if code == problem.InvalidDPoP || len(r.Header.Values("Idempotency-Key")) > 0 {
		return ""
	}
	return kelso.ReachedNo
}

// callRoute reports whether r asks for a call to a service: callOp, callOpAny, callHTTP, callGraphQL or callMCPTool. It
// goes by the path, because a request can be refused before it is routed.
func callRoute(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	switch s := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/"); {
	case s[0] != "v1":
		return false
	case len(s) == 3:
		return s[1] == "ops"
	case len(s) == 4:
		return s[1] == "connections" && (s[3] == "http" || s[3] == "graphql" || s[3] == "mcp")
	case len(s) == 5:
		return s[1] == "connections" && s[3] == "ops"
	}
	return false
}

// tokenAnswerTimeout bounds how long a 401 waits to learn whether an admitted token still stands.
const tokenAnswerTimeout = 5 * time.Second

// tokenEnded reports whether a 401 is about the request's access token (RFC 6750 §3.1): it wasn't admitted, or its access
// ended since, as during a long-poll. A client then gets a new token, whatever its own clock says of the old one, and
// sends the request again. Said of a good token, that would renew it for nothing, and the Go SDK would drop an admin token
// that only signing in again brings back.
func (s *Server) tokenEnded(r *http.Request) bool {
	ri := info(r.Context())
	if ri.tokenRefused || ri.byToken == nil || s.cfg.Access == nil {
		return ri.tokenRefused
	}
	ctx, cancel := context.WithTimeout(r.Context(), tokenAnswerTimeout)
	defer cancel()
	_, err := s.cfg.Access(ctx, *ri.byToken)
	return problem.TokenRefused(kelso.CodeOf(err))
}

// requestError is a request the generated code could not bind (a malformed parameter or body). The binder's text
// may quote the input, so it is not shown.
func (s *Server) requestError(w http.ResponseWriter, r *http.Request, err error) {
	var be *gen.ClientDecisionBodyError
	if errors.As(err, &be) {
		s.clientDecisionBodyRefused(w, r, be)
		return
	}
	if r.URL.Path == oauthCallbackPath {
		s.callbackUnreadable(w, r)
		return
	}
	s.writeError(w, r, kelso.New(problem.InvalidInput, "request does not match the API schema"))
}

// clientDecisionBodyRefused refuses a client decision whose body the route doesn't take (gen.ClientDecisionBodyError)
// as the route refuses any other decision: the caller authenticated as for the route, then invalid_input with the
// body's fixed reason, audited as the app's refused decision (35 Audit). A caller that doesn't authenticate gets the
// route's own refusal and nothing is audited for an app.
func (s *Server) clientDecisionBodyRefused(w http.ResponseWriter, r *http.Request, be *gen.ClientDecisionBodyError) {
	refusal := kelso.New(problem.InvalidInput, be.Reason)
	h := s.authMiddleware(func(ctx context.Context, _ http.ResponseWriter, r *http.Request, _ any) (any, error) {
		p, err := principal(ctx)
		if err != nil {
			return nil, err
		}
		if ca, err := s.clientApprovals(); err == nil {
			ca.ClientRefused(ctx, p, core.ApprovalID(r.PathValue("approval")), refusal)
		}
		return nil, refusal
	}, "DecideApprovalByClient")
	if _, err := h(r.Context(), w, r, nil); err != nil && r.Context().Err() == nil {
		s.writeError(w, r, err)
	}
}

// oauthError renders an RFC 6749 error with its status, and the DPoP-Nonce header when it asks for one. A
// server_error's internal cause goes to the log, as writeError does for a problem, never to the client.
func (s *Server) oauthError(ctx context.Context, err error) (int, gen.OAuthError, bool) {
	var oe *core.OAuthError
	if !errors.As(err, &oe) {
		return 0, gen.OAuthError{}, false
	}
	if oe.Status >= http.StatusInternalServerError || oe.Code == "server_error" {
		r, path := info(ctx).r, ""
		if r.URL != nil {
			path = r.URL.Path
		}
		s.cfg.Log.ErrorContext(ctx, "internal error", "method", r.Method, "path", s.logPath(path), "err", oe.Err)
	}
	if errors.Is(oe.Err, store.ErrBusy) {
		info(ctx).header.Set("Retry-After", strconv.Itoa(int(core.BusyRetryAfter.Seconds())))
	}
	if oe.DPoPNonce != "" {
		info(ctx).header.Set("DPoP-Nonce", oe.DPoPNonce)
	}
	retry := seconds(oe.RetryAfter)
	if retry != nil {
		info(ctx).header.Set("Retry-After", strconv.Itoa(*retry))
	}
	status := oe.Status
	if status == 0 {
		status = http.StatusBadRequest
	}
	return status, gen.OAuthError{Error: oe.Code, ErrorDescription: nonEmpty(oe.Description),
		Code: (*gen.ErrorCode)(nonEmpty(string(oe.Problem))), CanPass: oe.CanPass,
		Detail: nonEmpty(oe.Detail), History: nonEmpty(oe.History), RetryAfter: retry}, true
}

// into converts a value to a generated type through JSON, for types whose JSON shapes already agree.
func into[T any](v any) (T, error) {
	var out T
	b, err := json.Marshal(v)
	if err != nil {
		return out, kelso.Wrap(problem.Internal, err, "")
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, kelso.Wrap(problem.Internal, err, "")
	}
	return out, nil
}

// unavailable is the error of an operation whose port this build doesn't wire.
func unavailable(what string) error {
	return kelso.Wrap(problem.Internal, errors.New("httpapi: "+what+" is not available in this build"), "")
}
