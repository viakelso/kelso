package gitlab

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// HTTP statuses the error mapping looks at (connector code doesn't import net/http).
const (
	statusAccepted            = 202
	statusBadRequest          = 400
	statusNotFound            = 404
	statusUnprocessableEntity = 422
	statusTooManyRequests     = 429
)

// Fixed messages. They name no request or response content.
const (
	msgMoved   = "GitLab redirected the request; check the connection's host"
	msgAwarded = "this emoji was already awarded by the connection's account"
)

// maxFieldErrors bounds the field errors a validation message names.
const maxFieldErrors = 5

// ErrorFor classifies a GitLab response with a non-2xx status: kit.ErrorFor, refined for GitLab's own shapes. It
// returns nil for a 2xx status.
//
//   - a validation error whose message is an object of field errors ({"message": {"title": ["can't be blank"]}},
//     GitLab's shape for 400 and 422) gets "title: can't be blank" as its message, field names checked and the text
//     scrubbed, at most five fields;
//   - "has already been taken" on the name field, or in the Award Emoji 404 text (an award emoji the user already
//     gave, 400 or 404 depending on the GitLab version), is conflict, with fixed text;
//   - a 429 without Retry-After waits until GitLab's RateLimit-Reset when RateLimit-Remaining is 0;
//   - a redirect (the broker follows none; an instance that moved) is not_found with fixed text.
//
// Everything else keeps kit.ErrorFor's class: 401 auth_invalid (without the service's text), 403 source_forbidden
// (GitLab's insufficient_scope too), 404 not_found (GitLab's answer for a project the token can't see), 409 and 412
// conflict, other 4xx invalid_input, 5xx transient.
func ErrorFor(resp *kit.Response, now time.Time) *kit.Error {
	if resp != nil && resp.Status >= 200 && resp.Status <= 299 {
		return nil
	}
	e := kit.ErrorFor(resp, now)
	if resp == nil {
		return e
	}
	switch s := resp.Status; {
	case s == 301 || s == 302 || s == 303 || s == 307 || s == 308:
		e.Class, e.Message, e.RetryAfter = kit.ErrNotFound, msgMoved, 0
		return e
	case s == statusTooManyRequests && resp.Header.Get("Retry-After") == "":
		if n, ok := rateLimitReset(resp, now); ok {
			e.RetryAfter = n
		}
	}
	if s := resp.Status; s == statusBadRequest || s == statusUnprocessableEntity {
		if msg := fieldErrors(resp.Body); msg != "" {
			e.Message = kit.Scrub(msg, kit.MaxErrorMessage)
		}
	}
	if (resp.Status == statusBadRequest || resp.Status == statusNotFound) && awardTaken(e.Message) {
		e.Class, e.Message = kit.ErrConflict, msgAwarded
	}
	return e
}

// awardTaken reports whether an error message is GitLab's answer to an award emoji the user already gave: the field
// error on name (current GitLab, "name: has already been taken") or the older 404 text ("404 Award Emoji Name has
// already been taken Not Found"). Another field's "already been taken" (a validation error of another op) is not.
func awardTaken(msg string) bool {
	return strings.HasPrefix(msg, "name: has already been taken") ||
		(strings.Contains(msg, "Award Emoji") && strings.Contains(msg, "already been taken"))
}

// rateLimitReset returns the seconds until GitLab's RateLimit-Reset (a Unix time) when RateLimit-Remaining is 0,
// clamped to [1, 86400].
func rateLimitReset(resp *kit.Response, now time.Time) (int, bool) {
	if strings.TrimSpace(resp.Header.Get("RateLimit-Remaining")) != "0" {
		return 0, false
	}
	at, err := strconv.ParseInt(strings.TrimSpace(resp.Header.Get("RateLimit-Reset")), 10, 64)
	if err != nil {
		return 0, false
	}
	return int(min(max(at-now.Unix(), 1), 86400)), true
}

// fieldErrors renders {"message": {"field": ["text", …], …}} as "field: text; …", sorted by field, or "" for any
// other shape. Field names that aren't identifiers are left out, so a body can't smuggle text in as a name.
func fieldErrors(body []byte) string {
	if len(body) > 64<<10 {
		return ""
	}
	var env struct {
		Message map[string]json.RawMessage `json:"message"`
	}
	if json.Unmarshal(bytes.TrimSpace(body), &env) != nil || len(env.Message) == 0 {
		return ""
	}
	var keys []string
	for k := range env.Message {
		if identifier(k) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	var parts []string
	for _, k := range keys {
		if len(parts) == maxFieldErrors {
			break
		}
		var texts []string
		if json.Unmarshal(env.Message[k], &texts) != nil {
			var one string
			if json.Unmarshal(env.Message[k], &one) != nil {
				continue
			}
			texts = []string{one}
		}
		texts = slices.DeleteFunc(texts, func(s string) bool { return s == "" })
		if len(texts) > 0 {
			parts = append(parts, k+": "+strings.Join(texts[:min(len(texts), 3)], ", "))
		}
	}
	return strings.Join(parts, "; ")
}

func identifier(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// now returns the Ctx's clock when it has one.
func now(ctx kit.Ctx) time.Time {
	if c, ok := ctx.(kit.Clock); ok {
		return c.Now()
	}
	return time.Now()
}
