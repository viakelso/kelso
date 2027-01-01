package kit

import (
	"bytes"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
)

// CallError is a refusal by the kit itself, not by the service: invalid input, an invalid cursor, an unresolvable
// target, or a connector bug such as a request outside the op's manifest routes. Code is an api/problem code the
// gateway returns as is; Reason is fixed text plus field paths and limits, never input values, content or secrets.
type CallError struct {
	Code   problem.Code
	Reason string
}

func (e *CallError) Error() string { return string(e.Code) + ": " + e.Reason }

// Refusals with fixed reasons, for errors.Is.
var (
	// ErrRouteNotDeclared: op code built a request that is not one of its op's manifest routes (09: "a read op
	// can't send a write"). This is a connector bug; the request is never sent.
	ErrRouteNotDeclared = &CallError{Code: problem.Internal, Reason: "request outside the op's manifest routes"}
	// ErrCursorInvalid: the cursor was not issued for this op, connection and arguments, or it was altered.
	ErrCursorInvalid = &CallError{Code: problem.CursorInvalid, Reason: "cursor is not valid for this op, connection and arguments"}
	// ErrCursorOtherWay: the cursor is of a page that came by the service's API and the call goes by its MCP server, or the
	// other way round, as when a provider's rule begins between two pages.
	ErrCursorOtherWay = &CallError{Code: problem.CursorInvalid, Reason: "the page before came by the service's API and this call goes by " +
		"its MCP server, or the other way round, and neither can go on where the other stopped: begin the read again, without a cursor"}
	// ErrNoCursorSealer: a paginated op ran on a Ctx that can't seal cursors.
	ErrNoCursorSealer = &CallError{Code: problem.Internal, Reason: "the runtime can't seal pagination cursors"}
	// ErrNoPreview: RenderPreview on an op without a preview.
	ErrNoPreview = &CallError{Code: problem.Internal, Reason: "op has no preview"}
	// ErrNoRun: an op without Run.
	ErrNoRun = &CallError{Code: problem.Internal, Reason: "op has no Run"}
	// ErrUpstreamBody: a 2xx response that is not the JSON the op expects.
	ErrUpstreamBody = &CallError{Code: problem.UpstreamError, Reason: "service response is not the expected JSON"}
	// ErrRequestCap: a run of a read op asked for a request past MaxRequests; it is not sent. The input asks for
	// more than one run may read: a smaller page (limit) fits. A connector whose largest page fits the cap never
	// returns it.
	ErrRequestCap = &CallError{Code: problem.InvalidInput, Reason: "request_cap: the call needs more than " +
		strconv.Itoa(MaxRequests) + " requests in one op run; ask for a smaller limit"}
)

// Marks a runtime puts into the chain of an error of Do or DoRaw, beside the error's own code, for op code that can go on
// with less (errors.Is).
var (
	// ErrResponseTooLarge: the service's answer was over the connection's response limit; a smaller page may fit.
	ErrResponseTooLarge = errors.New("the service's answer is over the response limit")
	// ErrRateBudget: the connection's own budget had no room for the request, which was not sent.
	ErrRateBudget = errors.New("the connection's rate budget is empty")
)

// IsRateLimited reports whether err is a rate limit: the connection's own budget (ErrRateBudget), or the service's.
func IsRateLimited(err error) bool {
	var e *Error
	return errors.Is(err, ErrRateBudget) || errors.As(err, &e) && e.Class == ErrRateLimited
}

// StartLimiter is a Ctx that waits before it sends a request, for the pace of the connection's budget. After StartBy it
// starts no request later than t: one that would have to wait longer is refused with ErrRateBudget at once.
type StartLimiter interface{ StartBy(t time.Time) }

// notDone marks an error with NotDone.
type notDone struct{ err error }

func (e *notDone) Error() string { return e.err.Error() }
func (e *notDone) Unwrap() error { return e.err }

// NotDone marks the error of an at_most_once write whose op knows the change wasn't made: it looked at the service
// after an answer that didn't confirm the change, or it failed before the request that makes it (an upload's bytes,
// which nothing shows until a later request does). The op's own finding wins: the gateway returns err as it is, where
// it makes any other unconfirmed failure of such a write unknown_outcome.
func NotDone(err error) error { return &notDone{err} }

// IsNotDone reports whether err is one NotDone marked.
func IsNotDone(err error) bool {
	var nd *notDone
	return errors.As(err, &nd)
}

// MaxErrorMessage caps a service's own error text in Error.Message, in characters.
const MaxErrorMessage = 300

// DefaultRetryAfter is the wait, in seconds, when a rate-limited response doesn't say how long: never retry at once.
const DefaultRetryAfter = 60

// maxRetryAfter caps what a service may ask for.
const maxRetryAfter = 24 * 60 * 60

// ErrorFor classifies a non-2xx service response (09 Catalog conventions: errors). The message is the service's own
// text, taken from common JSON error shapes or a text/plain body, capped and scrubbed (Scrub). A 401 never carries
// the service's text: auth failures are where services echo credentials. now is used for an HTTP-date Retry-After.
func ErrorFor(resp *Response, now time.Time) *Error {
	if resp == nil {
		return &Error{Class: ErrTransient, Message: "no response"}
	}
	e := &Error{Status: resp.Status}
	switch s := resp.Status; {
	case s == http.StatusUnauthorized:
		e.Class = ErrAuthInvalid
	case s == http.StatusTooManyRequests:
		e.Class = ErrRateLimited
	case s == http.StatusForbidden && rateLimited(resp.Header):
		e.Class = ErrRateLimited
	case s == http.StatusForbidden:
		e.Class = ErrSourceForbidden
	case s == http.StatusNotFound || s == http.StatusGone:
		e.Class = ErrNotFound
	case s == http.StatusConflict || s == http.StatusPreconditionFailed:
		e.Class = ErrConflict
	case s == http.StatusRequestTimeout || s >= 500:
		e.Class = ErrTransient
	case s >= 400:
		e.Class = ErrInvalidInput
	default:
		e.Class = ErrTransient // 1xx and 3xx: the broker follows no redirects for ops that don't allow them
	}
	if e.Class == ErrRateLimited || resp.Status == http.StatusServiceUnavailable {
		e.RetryAfter = RetryAfter(resp.Header, now)
	}
	if e.Class != ErrAuthInvalid {
		e.Message = Scrub(serviceMessage(resp), MaxErrorMessage)
	}
	if e.Message == "" {
		e.Message = http.StatusText(resp.Status)
		if e.Message == "" {
			e.Message = "status " + strconv.Itoa(resp.Status)
		}
	}
	return e
}

// rateLimited recognises a 403 that is really a rate limit (GitHub's primary and secondary limits).
func rateLimited(h http.Header) bool {
	return h.Get("Retry-After") != "" || h.Get("X-RateLimit-Remaining") == "0"
}

// RetryAfter returns the seconds to wait before a retry: Retry-After as delta-seconds or an HTTP date, else an
// X-RateLimit-Reset epoch when X-RateLimit-Remaining is 0, else DefaultRetryAfter. The result is in [1, 86400].
func RetryAfter(h http.Header, now time.Time) int {
	clamp := func(s int64) int { return int(min(max(s, 1), maxRetryAfter)) }
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			return clamp(n)
		}
		if at, err := http.ParseTime(v); err == nil {
			return clamp(int64(at.Sub(now).Seconds() + 0.999))
		}
		return DefaultRetryAfter
	}
	if h.Get("X-RateLimit-Remaining") == "0" {
		if n, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-RateLimit-Reset")), 10, 64); err == nil {
			return clamp(n - now.Unix())
		}
	}
	return DefaultRetryAfter
}

// serviceMessage extracts the service's error text from common shapes: {"message"}, {"error_description"},
// {"error": "…"}, {"error": {"message"}}, {"errors": [{"message"}|"…"]}, {"errorMessages": ["…"]}, or a text/plain
// body.
func serviceMessage(resp *Response) string {
	body := resp.Body
	if len(body) > 64<<10 {
		body = body[:64<<10]
	}
	ct := ""
	if resp.Header != nil {
		ct, _, _ = mime.ParseMediaType(resp.Header.Get("Content-Type"))
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var m map[string]any
		if json.Unmarshal(trimmed, &m) == nil {
			return messageFrom(m)
		}
		return ""
	}
	if strings.HasPrefix(ct, "text/plain") {
		return string(body)
	}
	return ""
}

func messageFrom(m map[string]any) string {
	var parts []string
	add := func(v any) {
		if s, ok := v.(string); ok && s != "" {
			parts = append(parts, s)
		}
	}
	add(m["message"])
	add(m["error_description"])
	switch e := m["error"].(type) {
	case string:
		add(e)
	case map[string]any:
		add(e["message"])
	}
	for _, key := range []string{"errors", "errorMessages"} {
		if list, ok := m[key].([]any); ok {
			for i, x := range list {
				if i == 3 {
					break
				}
				switch y := x.(type) {
				case string:
					add(y)
				case map[string]any:
					add(y["message"])
				}
			}
		}
	}
	return strings.Join(parts, "; ")
}

var (
	// Token shapes of common services and of JWTs.
	tokenShapes = regexp.MustCompile(`(?i)\b(?:gh[pousr]_[a-z0-9_]{8,}|github_pat_[a-z0-9_]{8,}|xox[abposre]-[a-z0-9-]{8,}|xapp-[a-z0-9-]{8,}|ya29\.[a-z0-9._-]{8,}|sk-[a-z0-9_-]{16,}|akia[0-9a-z]{16}|eyj[a-z0-9_-]{6,}\.[a-z0-9._-]+)`)
	// An auth scheme followed by a credential.
	authValue = regexp.MustCompile(`(?i)\b(bearer|token|basic|apikey|api_key|access_token|refresh_token|client_secret|password)(\s*[:=]\s*|\s+)("?)[^\s"',;&]{6,}`)
	// Long runs of token characters: hashes and keys nobody needs in an error message.
	longRun = regexp.MustCompile(`[A-Za-z0-9+/_=.~-]{32,}`)
)

// Scrub prepares untrusted service text for an error message: secrets of known shapes, values after auth keywords
// and any run of 32 or more token characters become "[redacted]"; control and bidirectional formatting characters
// become spaces; whitespace collapses; the result is cut to max characters with "…". It is a second line of defence
// behind the broker's leak scan, which replaces the exact credential.
func Scrub(s string, maxChars int) string {
	if len(s) > 8*maxChars+64 {
		s = s[:8*maxChars+64]
	}
	s = strings.ToValidUTF8(s, "�")
	s = tokenShapes.ReplaceAllString(s, "[redacted]")
	s = authValue.ReplaceAllString(s, "$1$2$3[redacted]")
	s = longRun.ReplaceAllString(s, "[redacted]")
	return clip(clean(s), maxChars)
}

// clean replaces control, format (bidi overrides, zero-width) and line/paragraph separator characters with spaces,
// collapses whitespace runs and trims.
func clean(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

// clip cuts s to at most n characters, ending in "…" when cut.
func clip(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i, count := 0, 0
	for j := range s {
		if count == n-1 {
			i = j
			break
		}
		count++
	}
	return s[:i] + "…"
}

// DecodeResponse is what a Ctx.Do implementation does with a response: a non-2xx status becomes an *Error
// (ErrorFor); a 2xx JSON body is decoded into out (nil discards it; an empty body leaves out unchanged); a body
// that does not decode is ErrUpstreamBody.
func DecodeResponse(resp *Response, out any, now time.Time) error {
	if resp == nil {
		return ErrorFor(nil, now)
	}
	if resp.Status < 200 || resp.Status > 299 {
		return ErrorFor(resp, now)
	}
	if out == nil || len(bytes.TrimSpace(resp.Body)) == 0 {
		return nil
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		return ErrUpstreamBody
	}
	return nil
}

// Clock is what a Ctx implements to give kit helpers its time (for HTTP-date Retry-After values).
type Clock interface {
	Now() time.Time
}

// Decode is DecodeResponse for op code that used DoRaw (to read headers such as Link): it takes the time from ctx
// when ctx implements Clock, else from the system clock.
func Decode(ctx Ctx, resp *Response, out any) error {
	now := time.Now()
	if c, ok := ctx.(Clock); ok {
		now = c.Now()
	}
	return DecodeResponse(resp, out, now)
}
