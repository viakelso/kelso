package kelso

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

// maxErrorBody bounds how much of an error response is read.
const maxErrorBody = 64 << 10

// Problem is an RFC 9457 problem detail returned by the gateway, with kelso's stable code (13 Errors). Its fields
// never carry request values: the gateway puts rule ids, paths or refusal codes in Detail, nothing more.
type Problem struct {
	Type     string `json:"type"`
	Title    string `json:"title"`
	Status   int    `json:"status"`
	Code     string `json:"code"`
	Detail   string `json:"detail,omitempty"`
	Call     string `json:"call,omitempty"`
	Approval string `json:"approval,omitempty"`
	Refusal  string `json:"refusal,omitempty"`
	// Reason says why the connection's credential may not be used (use_not_permitted). Values may be added.
	Reason string `json:"reason,omitempty"`
	// DecidedBy is the limit that refused the request, nil when it wasn't one or the gateway didn't say.
	DecidedBy *DecidedBy `json:"decided_by,omitempty"`
	// ReachedService says whether a request of the refused call may have reached the service: "no" (certainly not)
	// or "unknown". Read "", and any other value, as "unknown". Neither says that a retry is safe.
	ReachedService string `json:"reached_service,omitempty"`
	// Unanswered says that the service asked a question during the call and no response to it was sent; Detail says why, and
	// what became of the call.
	Unanswered bool           `json:"unanswered,omitempty"`
	RetryAfter *int           `json:"retry_after,omitempty"`
	CanPass    *bool          `json:"can_pass,omitempty"`  // whether the same request may succeed later as it is; nil: not said
	FitCapS    *int           `json:"fit_cap_s,omitempty"` // limit_exceeded poll_budget(_shared): the tightest cap that fits
	Setting    string         `json:"setting,omitempty"`   // limit_exceeded: the workspace setting that holds the limit
	Limit      *int           `json:"limit,omitempty"`     // limit_exceeded with Setting: its value in force
	Errors     []ProblemError `json:"errors,omitempty"`
	// Choices are the candidates of an ambiguity (account_ambiguous lists the visible connections that could
	// run the op).
	Choices []Choice `json:"choices,omitempty"`
	// Next holds the commands that would fix or continue the call, each an argv array. The CLI fills it; the
	// gateway never sends it.
	Next [][]string `json:"next,omitempty"`
}

// DecidedBy is the place whose limit refused a request, the deciding rule's id when it has one, and who can change it (13
// Errors). Values may be added.
type DecidedBy struct {
	Layer     string `json:"layer"`
	Rule      string `json:"rule,omitempty"`
	ChangedBy string `json:"changed_by"`
	Caller    bool   `json:"caller,omitempty"` // with connection_owner: the caller is that owner
}

// Choice is one candidate of an ambiguity: Ref names it ("github@github-work", or a profile name for
// profile_ambiguous), with the connection's id, label and the account at the service when known.
type Choice struct {
	Ref      string `json:"ref"`
	ID       string `json:"id,omitempty"`
	Label    string `json:"label,omitempty"`
	Identity string `json:"identity,omitempty"`
	// Kind is the account's kind at the service: "person", "bot", or "" when unknown (06 Identity probe).
	Kind string `json:"kind,omitempty"`
}

// ProblemError is one schema violation of an invalid_input problem: a path and a message, never the value.
type ProblemError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (p *Problem) Error() string {
	s := "kelso: " + p.Code
	if p.Title != "" {
		s += ": " + p.Title
	}
	if p.Detail != "" {
		s += " (" + p.Detail + ")"
	}
	return s
}

// ProblemCode returns the stable code of err if it is (or wraps) a *Problem, else "".
func ProblemCode(err error) string {
	var p *Problem
	if errors.As(err, &p) {
		return p.Code
	}
	return ""
}

// ParseProblem reads an error response. A body that is not a problem document still yields a Problem with a code
// derived from the status, so callers always get a stable code. The response body is consumed but not closed.
func ParseProblem(resp *http.Response) *Problem {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	return problemFromBody(resp.StatusCode, resp.Header, body)
}

func problemFromBody(status int, h http.Header, body []byte) *Problem {
	ct, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	if ct == "application/problem+json" || ct == "application/json" {
		var p Problem
		if json.Unmarshal(body, &p) == nil && p.Code != "" {
			if p.Status == 0 {
				p.Status = status
			}
			if p.RetryAfter = seconds(p.RetryAfter); p.RetryAfter == nil {
				p.RetryAfter = retryAfter(h)
			}
			return &p
		}
	}
	p := &Problem{Status: status, Code: codeForStatus(status), Title: http.StatusText(status), RetryAfter: retryAfter(h)}
	return p
}

// seconds is a body's retry_after when it is a wait (0 or more seconds); nil for a negative one, which says nothing.
func seconds(n *int) *int {
	if n == nil || *n < 0 {
		return nil
	}
	return n
}

func retryAfter(h http.Header) *int {
	if v := h.Get("Retry-After"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			return &n
		}
	}
	return nil
}

// codeForStatus maps a status without a problem body (a proxy, an old server) to the closest stable code.
func codeForStatus(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusRequestEntityTooLarge:
		return "invalid_input"
	case http.StatusUnauthorized:
		return "unauthenticated"
	case http.StatusForbidden:
		return "policy_denied"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusConflict:
		return "conflict"
	case http.StatusTooManyRequests:
		return "rate_limited"
	case http.StatusBadGateway:
		return "upstream_error"
	case http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return "transient"
	}
	return "internal"
}

// OAuthError is an RFC 6749 error from the authorization server endpoints. An answer that isn't an OAuth error
// keeps the gateway's own code when it is a problem document (rate_limited from the gateway's rate limit), else
// rate_limited for a 429 and server_error for anything else; RetryAfter is the problem's retry_after or the
// Retry-After header, in seconds.
type OAuthError struct {
	Status      int    `json:"-"`
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	// Cause is kelso's stable code for the cause, when it has one (user_disabled), and CanPass whether the same
	// request may succeed later as it is: keep the refresh token then.
	Cause      string `json:"code,omitempty"`
	CanPass    *bool  `json:"can_pass,omitempty"`
	RetryAfter *int   `json:"-"`
}

func (e *OAuthError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("kelso: oauth %s: %s", e.Code, e.Description)
	}
	return "kelso: oauth " + e.Code
}

func parseOAuthError(resp *http.Response) *OAuthError {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	e := &OAuthError{Status: resp.StatusCode, RetryAfter: retryAfter(resp.Header)}
	if json.Unmarshal(body, e) == nil && e.Code != "" {
		return e
	}
	e.Code, e.Description = "server_error", http.StatusText(resp.StatusCode)
	if resp.StatusCode == http.StatusTooManyRequests {
		e.Code = "rate_limited"
	}
	// The gateway answers some refusals of these endpoints (its rate limit) as a problem document.
	var p Problem
	if ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); ct == "application/problem+json" &&
		json.Unmarshal(body, &p) == nil && p.Code != "" {
		e.Code, e.Description = p.Code, p.Title
		if p.Detail != "" {
			e.Description += " (" + p.Detail + ")"
		}
		if ra := seconds(p.RetryAfter); ra != nil {
			e.RetryAfter = ra
		}
	}
	return e
}
