package linear

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// doc is one fixed GraphQL document. Op code sends nothing else (TestDocuments).
type doc struct {
	name     string // the operation name, sent as operationName
	mutation bool
	root     string // the one root field a mutation writes
	text     string
}

// request is a GraphQL request body.
type request struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName"`
	Variables     map[string]any `json:"variables,omitempty"`
}

// gql sends one document with its variables and decodes the answer's data into out.
func gql(ctx kit.Ctx, d doc, vars map[string]any, out any) error {
	req := ctx.Request("POST", "/graphql", kit.JSON(request{Query: d.text, OperationName: d.name, Variables: vars}),
		kit.Header("Accept", "application/json"))
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return err
	}
	return decode(resp, out, now(ctx))
}

func now(ctx kit.Ctx) time.Time {
	if c, ok := ctx.(kit.Clock); ok {
		return c.Now()
	}
	return time.Now()
}

// envelope is a GraphQL answer. Errors are decoded one by one (gqlErrors), so an error list of another shape can't
// make the answer look clean.
type envelope struct {
	Data   json.RawMessage   `json:"data"`
	Errors []json.RawMessage `json:"errors"`
}

// gqlErr is the part of a GraphQL error the connector reads.
type gqlErr struct {
	Message    string `json:"message"`
	Extensions struct {
		Code string `json:"code"`
	} `json:"extensions"`
}

// decode turns a response into data or a classified error:
//
//   - an answer with errors is classified by its first error (errorFor), whatever the status;
//   - a non-2xx status without GraphQL errors is classified by the kit (kit.ErrorFor: capped, scrubbed text);
//   - a 2xx answer that is not a GraphQL answer with data is kit.ErrUpstreamBody.
func decode(resp *kit.Response, out any, at time.Time) error {
	if resp == nil {
		return kit.ErrorFor(nil, at)
	}
	var env envelope
	jsonErr := json.Unmarshal(resp.Body, &env)
	if jsonErr == nil && len(env.Errors) > 0 {
		return errorFor(resp, env.Errors, at)
	}
	if resp.Status < 200 || resp.Status > 299 {
		return kit.ErrorFor(resp, at)
	}
	if jsonErr != nil || len(bytes.TrimSpace(env.Data)) == 0 || string(bytes.TrimSpace(env.Data)) == "null" {
		return kit.ErrUpstreamBody
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return kit.ErrUpstreamBody
	}
	return nil
}

// codePattern is what a GraphQL error code looks like. A code of another shape (an echoed token, free text) is never
// quoted.
var codePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// Error codes by class. Codes not listed fall back to the HTTP status, or invalid_input at 2xx.
var codeClass = map[string]kit.ErrorClass{
	"AUTHENTICATION_ERROR":      kit.ErrAuthInvalid,
	"UNAUTHENTICATED":           kit.ErrAuthInvalid,
	"FORBIDDEN":                 kit.ErrSourceForbidden,
	"RATELIMITED":               kit.ErrRateLimited,
	"INTERNAL_SERVER_ERROR":     kit.ErrTransient,
	"INTERNAL_ERROR":            kit.ErrTransient,
	"SERVICE_UNAVAILABLE":       kit.ErrTransient,
	"CONFLICT":                  kit.ErrConflict,
	"INVALID_INPUT":             kit.ErrInvalidInput,
	"BAD_USER_INPUT":            kit.ErrInvalidInput,
	"GRAPHQL_VALIDATION_FAILED": kit.ErrInvalidInput,
	"GRAPHQL_PARSE_FAILED":      kit.ErrInvalidInput,
	"USER_ERROR":                kit.ErrInvalidInput,
}

// notFoundPrefix is how Linear says an id or identifier names nothing (with code INVALID_INPUT).
const notFoundPrefix = "Entity not found"

// errorFor classifies a GraphQL error answer by its first error (09 Catalog conventions: errors). The message is
// the error's code when it has a code's shape, or fixed text: Linear's messages quote input and content
// ("Entity not found: …"), so they never reach an error.
func errorFor(resp *kit.Response, raw []json.RawMessage, at time.Time) error {
	var e gqlErr
	_ = json.Unmarshal(raw[0], &e)
	code := e.Extensions.Code
	if !codePattern.MatchString(code) {
		code = ""
	}
	out := &kit.Error{Status: resp.Status}
	class, known := codeClass[code]
	switch {
	case strings.HasPrefix(e.Message, notFoundPrefix):
		out.Class, out.Message = kit.ErrNotFound, "entity not found"
		return out
	case known:
		out.Class = class
	case resp.Status < 200 || resp.Status > 299:
		out.Class = kit.ErrorFor(&kit.Response{Status: resp.Status, Header: resp.Header}, at).Class
	default:
		out.Class = kit.ErrInvalidInput
	}
	if out.Class == kit.ErrRateLimited {
		out.RetryAfter = retryAfter(resp, at)
	}
	out.Message = code
	if out.Message == "" {
		out.Message = string(out.Class)
	}
	return out
}

// maxRetryAfter caps what Linear may ask for (the kit's cap).
const maxRetryAfter = 24 * 60 * 60

// retryAfter is the wait of a rate-limited answer: Retry-After, else X-RateLimit-Requests-Reset (an epoch in
// milliseconds), else the kit's default.
func retryAfter(resp *kit.Response, at time.Time) int {
	h := resp.Header
	if h.Get("Retry-After") != "" {
		return kit.RetryAfter(h, at)
	}
	if ms, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-RateLimit-Requests-Reset")), 10, 64); err == nil && ms > 0 {
		s := (ms - at.UnixMilli() + 999) / 1000
		return int(min(max(s, 1), maxRetryAfter))
	}
	return kit.DefaultRetryAfter
}

// ErrorFor classifies a Linear response that failed: a GraphQL error answer or a non-2xx status. It returns nil for
// a 2xx answer without errors.
func ErrorFor(resp *kit.Response, at time.Time) *kit.Error {
	err := decode(resp, &json.RawMessage{}, at)
	var se *kit.Error
	if errors.As(err, &se) {
		return se
	}
	return nil
}

// moved is the answer for an issue whose team key is no longer the one its identifier names.
var moved = &kit.Error{Class: kit.ErrNotFound, Message: "the issue's team key has changed; use its current identifier"}

// invalidInput is a refusal of the input before anything is sent; reason is fixed text.
func invalidInput(reason string) error {
	return &kit.CallError{Code: problem.InvalidInput, Reason: reason}
}

// --- pagination ---

// pageInfo is a connection's page info.
type pageInfo struct {
	HasNextPage bool   `json:"hasNextPage"`
	EndCursor   string `json:"endCursor"`
}

// rest sets the page's state from the page info and returns its next: more behind a cursor kelso can't carry makes
// the page short (service_cap), not whole (kit.PageState.Rest).
func (p pageInfo) rest(st *kit.PageState) string { return st.Rest(p.HasNextPage, p.EndCursor) }

// pageVars are the first and after variables of a list request.
func pageVars(in kit.PageInput, def, maxLimit int, vars map[string]any) map[string]any {
	vars["first"] = kit.Limit(in.Limit, def, maxLimit)
	if in.Cursor != "" {
		vars["after"] = in.Cursor
	}
	return vars
}

// --- times ---

// stamp renders a Linear timestamp as RFC 3339 UTC, or "" when it isn't one.
func stamp(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
