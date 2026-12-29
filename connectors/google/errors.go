package google

import (
	"encoding/json"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Google error bodies look like {"error": {"code", "message", "status", "errors": [{"reason"}], "details":
// [{"reason"}]}}. Rate limits arrive as 429, or as 403 with a rate reason; a missing OAuth scope is a 403
// insufficientPermissions. kit.ErrorFor does the generic classification and scrubs the message; googleError
// corrects the classes Google expresses through reasons.

// HTTP statuses Google uses for the cases below (net/http is off limits to connectors).
const (
	statusBadRequest      = 400
	statusForbidden       = 403
	statusTooLarge        = 413
	statusTooManyRequests = 429
)

// rateReasons are the reasons Google gives for rate and quota limits.
var rateReasons = []string{"rateLimitExceeded", "userRateLimitExceeded", "quotaExceeded", "dailyLimitExceeded",
	"RATE_LIMIT_EXCEEDED", "RESOURCE_EXHAUSTED"}

// dailyRetryAfter is the wait for a daily quota without a Retry-After: retrying within the hour is pointless.
const dailyRetryAfter = 3600

type googleErrorBody struct {
	Error *struct {
		Status string `json:"status"`
		Errors []struct {
			Reason string `json:"reason"`
		} `json:"errors"`
		Details []struct {
			Reason string `json:"reason"`
		} `json:"details"`
	} `json:"error"`
}

// reasons returns the machine reasons of a Google error body (at most a few), or nil.
func reasons(body []byte) []string {
	var b googleErrorBody
	if len(body) > 64<<10 || json.Unmarshal(body, &b) != nil || b.Error == nil {
		return nil
	}
	var out []string
	for _, e := range b.Error.Errors {
		out = append(out, e.Reason)
	}
	for _, d := range b.Error.Details {
		out = append(out, d.Reason)
	}
	if b.Error.Status != "" {
		out = append(out, b.Error.Status)
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// googleError classifies a non-2xx Gmail response. The message is kit.ErrorFor's: the service's text, capped and
// scrubbed, never for a 401.
func googleError(resp *kit.Response, now time.Time) *kit.Error {
	e := kit.ErrorFor(resp, now)
	if resp == nil {
		return e
	}
	rs := reasons(resp.Body)
	has := func(names ...string) bool {
		return slices.ContainsFunc(rs, func(r string) bool { return slices.Contains(names, r) })
	}
	switch {
	case resp.Status == statusForbidden && has(rateReasons...):
		e.Class = kit.ErrRateLimited
		if resp.Header.Get("Retry-After") == "" && has("dailyLimitExceeded", "quotaExceeded") {
			e.RetryAfter = dailyRetryAfter
		} else {
			e.RetryAfter = kit.RetryAfter(resp.Header, now)
		}
	case resp.Status == statusTooManyRequests && resp.Header.Get("Retry-After") == "" && has("dailyLimitExceeded", "quotaExceeded"):
		e.RetryAfter = dailyRetryAfter
	case resp.Status == statusBadRequest && has("failedPrecondition", "FAILED_PRECONDITION"):
		// Gmail answers 400 failedPrecondition when the account can't do it now (mail service off, a send limit).
		e.Class = kit.ErrConflict
	}
	return e
}

// do sends one request and decodes a 2xx JSON answer into out (nil discards it); other statuses become a
// classified *kit.Error.
func do(ctx kit.Ctx, req *kit.Request, out any) error {
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return err
	}
	if resp.Status < 200 || resp.Status > 299 {
		return googleError(resp, now(ctx))
	}
	return kit.Decode(ctx, resp, out)
}

// read sends req as a declared read of readOp (kit.ReadRaw: a read op the calling op lists in its manifest
// reads) and decodes it as do does.
func read(ctx kit.Ctx, readOp string, req *kit.Request, out any) error {
	resp, err := kit.ReadRaw(ctx, readOp, req)
	if err != nil {
		return err
	}
	if resp.Status < 200 || resp.Status > 299 {
		return googleError(resp, now(ctx))
	}
	return kit.Decode(ctx, resp, out)
}

// now is the Ctx's clock when it has one, else the system clock.
func now(ctx kit.Ctx) time.Time {
	if c, ok := ctx.(kit.Clock); ok {
		return c.Now()
	}
	return time.Now()
}

// decodeUpload decodes the response of an upload step (kit.Upload) as do does.
func decodeUpload(ctx kit.Ctx, resp *kit.Response, out any) error {
	if resp.Status == statusTooLarge {
		// Gmail's own limit on the request, the attachments base64-encoded: kelso doesn't check it beforehand.
		return &kit.CallError{Code: problem.FileTooLarge, Reason: "Gmail refused the message as too large (status 413): " +
			"it takes up to 35 MB a message, the attachments base64-encoded"}
	}
	if resp.Status < 200 || resp.Status > 299 {
		return googleError(resp, now(ctx))
	}
	return kit.Decode(ctx, resp, out)
}
