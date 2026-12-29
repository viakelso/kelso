package jira

import (
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// HTTP statuses refine looks at.
const (
	statusUnauthorized = 401
	statusForbidden    = 403
	statusGone         = 410
)

// msgCaptcha is the fixed text of a Data Center sign-in that needs a CAPTCHA.
const msgCaptcha = "Jira asks this account for a CAPTCHA after failed sign-ins; sign in to Jira in a browser once, then retry"

// msgRemoved is the fixed text of a 410 from an API Jira Cloud removed.
const msgRemoved = "Jira answered that this API was removed; check that the connection's host is the right deployment"

// refine refines a service error the kit classified generically (kit.ErrorFor) with Jira's own shapes, using the
// response's X-Seraph-LoginReason header (reason), which the manifest keeps:
//
//   - a 401 or 403 with X-Seraph-LoginReason AUTHENTICATION_DENIED (Data Center's CAPTCHA after failed sign-ins) is
//     auth_invalid with fixed text: the credential works again only after a browser sign-in;
//   - a 403 with X-Seraph-LoginReason AUTHENTICATED_FAILED is auth_invalid, like a 401;
//   - a 410 is the answer of an API Jira Cloud removed (/search on a Cloud site): not_found with fixed text.
//
// Jira answers 404 for an issue or project the account can't browse, which the kit already makes not_found; 400
// carries Jira's errorMessages (a JQL error, for one), which the kit reads, caps and scrubs. The message is never
// extended with anything from the request or the response body.
func refine(se *kit.Error, reason string) *kit.Error {
	if se == nil {
		return nil
	}
	out := *se
	reason = strings.ToUpper(strings.TrimSpace(reason))
	switch {
	case (se.Status == statusUnauthorized || se.Status == statusForbidden) && strings.Contains(reason, "AUTHENTICATION_DENIED"):
		out.Class, out.Message, out.RetryAfter = kit.ErrAuthInvalid, msgCaptcha, 0
	case se.Status == statusForbidden && strings.Contains(reason, "AUTHENTICATED_FAILED"):
		out.Class, out.Message, out.RetryAfter = kit.ErrAuthInvalid, "Unauthorized", 0
	case se.Status == statusGone:
		out.Class, out.Message, out.RetryAfter = kit.ErrNotFound, msgRemoved, 0
	default:
		return se
	}
	return &out
}

// now returns the Ctx's time when it has one (kit.Clock), for HTTP-date Retry-After values.
func now(ctx kit.Ctx) time.Time {
	if c, ok := ctx.(kit.Clock); ok {
		return c.Now()
	}
	return time.Now()
}

// do sends a request and decodes the JSON answer into out (nil discards it); a non-2xx answer is a *kit.Error
// refined for Jira (ErrorFor).
func do(ctx kit.Ctx, req *kit.Request, out any) error {
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return err
	}
	if se := ErrorFor(resp, now(ctx)); se != nil {
		return se
	}
	return kit.Decode(ctx, resp, out)
}

// ErrorFor classifies a Jira response with a non-2xx status: kit.ErrorFor refined for Jira. It returns nil for a 2xx
// status.
func ErrorFor(resp *kit.Response, now time.Time) *kit.Error {
	if resp != nil && resp.Status >= 200 && resp.Status <= 299 {
		return nil
	}
	reason := ""
	if resp != nil {
		reason = resp.Header.Get("X-Seraph-LoginReason")
	}
	return refine(kit.ErrorFor(resp, now), reason)
}
