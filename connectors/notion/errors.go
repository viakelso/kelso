package notion

import (
	"encoding/json"
	"strconv"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// nError is Notion's error body.
type nError struct {
	Object string `json:"object"`
	Status int    `json:"status"`
	Code   string `json:"code"`
}

// codeErrors maps Notion's error codes to a class and fixed text. The service's own message is never used: a
// validation_error quotes the request's values (titles, comment text), and object_not_found the id it looked up.
var codeErrors = map[string]struct {
	class kit.ErrorClass
	msg   string
}{
	"invalid_json":                    {kit.ErrInvalidInput, "Notion could not parse the request body"},
	"invalid_request_url":             {kit.ErrInvalidInput, "Notion does not know this request URL"},
	"invalid_request":                 {kit.ErrInvalidInput, "Notion does not support this request"},
	"validation_error":                {kit.ErrInvalidInput, "Notion refused the request's values (validation_error)"},
	"missing_version":                 {kit.ErrInvalidInput, "Notion requires a Notion-Version header; the broker's manifest sets it"},
	"unauthorized":                    {kit.ErrAuthInvalid, "Unauthorized"},
	"restricted_resource":             {kit.ErrSourceForbidden, "the integration lacks the capability for this request, or the page is not shared with it"},
	"object_not_found":                {kit.ErrNotFound, "not found, or not shared with the integration"},
	"conflict_error":                  {kit.ErrConflict, "Notion reports a conflicting change; retry"},
	"rate_limited":                    {kit.ErrRateLimited, "rate limited by Notion"},
	"internal_server_error":           {kit.ErrTransient, "Notion had an internal error"},
	"bad_gateway":                     {kit.ErrTransient, "Notion answered bad gateway"},
	"service_unavailable":             {kit.ErrTransient, "Notion is unavailable"},
	"database_connection_unavailable": {kit.ErrTransient, "Notion's database is unavailable"},
	"gateway_timeout":                 {kit.ErrTransient, "Notion timed out"},
}

// ErrorFor classifies a Notion response with a non-2xx status; nil for a 2xx status. The class comes from the
// error's code when Notion names a known one, else from the HTTP status (kit.ErrorFor); the message is always fixed
// text, at most the code or the status, never the body.
func ErrorFor(resp *kit.Response, now time.Time) *kit.Error {
	if resp != nil && resp.Status >= 200 && resp.Status <= 299 {
		return nil
	}
	e := kit.ErrorFor(resp, now)
	if resp == nil {
		return e
	}
	out := &kit.Error{Class: e.Class, Status: e.Status, RetryAfter: e.RetryAfter}
	var body nError
	known := false
	if json.Unmarshal(resp.Body, &body) == nil && body.Object == "error" {
		if c, ok := codeErrors[body.Code]; ok {
			out.Class, out.Message, known = c.class, c.msg, true
		}
	}
	if !known {
		out.Message = "Notion answered status " + strconv.Itoa(resp.Status)
	}
	switch {
	case out.Class == kit.ErrRateLimited && out.RetryAfter == 0:
		out.RetryAfter = kit.RetryAfter(resp.Header, now)
	case out.Class != kit.ErrRateLimited && resp.Status != 503:
		out.RetryAfter = 0
	}
	return out
}

// now returns the Ctx's time when it has one (kit.Clock), for HTTP-date Retry-After values.
func now(ctx kit.Ctx) time.Time {
	if c, ok := ctx.(kit.Clock); ok {
		return c.Now()
	}
	return time.Now()
}

// do sends a request and decodes the JSON answer into out (nil discards it); a non-2xx answer is ErrorFor's error.
func do(ctx kit.Ctx, req *kit.Request, out any) error {
	return via(ctx, "", req, out)
}

// via sends req as the op's own request when readOp is "", else as a declared read of readOp (kit.ReadRaw, 09
// Declared reads), and decodes the answer as do does.
func via(ctx kit.Ctx, readOp string, req *kit.Request, out any) error {
	var (
		resp *kit.Response
		err  error
	)
	if readOp == "" {
		resp, err = ctx.DoRaw(req)
	} else {
		resp, err = kit.ReadRaw(ctx, readOp, req)
	}
	if err != nil {
		return err
	}
	if se := ErrorFor(resp, now(ctx)); se != nil {
		return se
	}
	return kit.Decode(ctx, resp, out)
}
