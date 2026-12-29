package mattermost

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// HTTP statuses the error mapping looks at (connector code doesn't import net/http).
const (
	statusBadRequest      = 400
	statusForbidden       = 403
	statusNotFound        = 404
	statusNotImplemented  = 501
	statusTooManyRequests = 429
)

// Fixed messages. They name no request or response content.
const (
	msgMoved    = "Mattermost redirected the request; check the connection's host"
	msgDisabled = "the Mattermost server has this feature turned off"
)

// maxErrorID bounds the length of Mattermost's error id ("api.post.create_post.channel_id.app_error").
const maxErrorID = 128

// ErrorFor classifies a Mattermost response with a non-2xx status: kit.ErrorFor, refined for Mattermost's own
// shapes. It returns nil for a 2xx status. Mattermost answers errors as {"id": "api.….app_error", "message": "…",
// "detailed_error": "…", "request_id": "…", "status_code": n}; the message is the service's text (capped and
// scrubbed by the kit), and the id refines the class:
//
//   - a 400 whose id names a missing permission ("api.context.permissions.app_error") is source_forbidden;
//   - a 400 or 403 whose id says the item is gone or unknown ("….get.app_error" on a store lookup,
//     "store.sql_post.get.app_error", "app.post.get.app_error", "app.channel.get.find.app_error") is not_found;
//   - a 501 (a feature the server's admin turned off, such as personal access tokens or reactions) is
//     source_forbidden with fixed text;
//   - a 429 without Retry-After waits X-Ratelimit-Reset seconds (Mattermost sends seconds until the reset, not a
//     Unix time) when X-Ratelimit-Remaining is 0;
//   - a redirect (the broker follows none; a server that moved or a login page in front of it) is not_found with
//     fixed text.
//
// Everything else keeps kit.ErrorFor's class: 401 auth_invalid (without the service's text), 403 source_forbidden,
// 404 not_found, 409 and 412 conflict, other 4xx invalid_input, 5xx transient. The detailed_error is never used: it
// can quote stack traces and SQL.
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
	case s == statusNotImplemented:
		e.Class, e.Message, e.RetryAfter = kit.ErrSourceForbidden, msgDisabled, 0
		return e
	case s == statusTooManyRequests && strings.TrimSpace(resp.Header.Get("Retry-After")) == "":
		if n, ok := rateLimitReset(resp); ok {
			e.RetryAfter = n
		}
	}
	id := errorID(resp.Body)
	switch {
	case id == "":
	case resp.Status == statusBadRequest && strings.HasPrefix(id, "api.context.permissions"):
		e.Class = kit.ErrSourceForbidden
	case (resp.Status == statusBadRequest || resp.Status == statusForbidden) && missingItem(id):
		e.Class = kit.ErrNotFound
	}
	return e
}

// missingItem reports whether an error id is a store lookup that found nothing.
func missingItem(id string) bool {
	switch id {
	case "store.sql_post.get.app_error", "app.post.get.app_error", "app.channel.get.find.app_error",
		"store.sql_channel.get.existing.app_error", "app.team.get.find.app_error":
		return true
	}
	return false
}

// errorID returns the id of Mattermost's error object, or "" for any other shape or an id that isn't a dotted
// identifier (so a body can't smuggle text in through it).
func errorID(body []byte) string {
	if len(body) > 64<<10 {
		return ""
	}
	var env struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(bytes.TrimSpace(body), &env) != nil || env.ID == "" || len(env.ID) > maxErrorID {
		return ""
	}
	for i := 0; i < len(env.ID); i++ {
		c := env.ID[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '.' {
			return ""
		}
	}
	return env.ID
}

// rateLimitReset returns X-Ratelimit-Reset (seconds until the limit resets) when X-Ratelimit-Remaining is 0,
// clamped to [1, 86400].
func rateLimitReset(resp *kit.Response) (int, bool) {
	if strings.TrimSpace(resp.Header.Get("X-Ratelimit-Remaining")) != "0" {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(resp.Header.Get("X-Ratelimit-Reset")), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return int(min(max(n, 1), 86400)), true
}
