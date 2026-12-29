package github

import (
	"errors"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// HTTP statuses classify looks at (connector code doesn't import net/http).
const (
	statusForbidden        = 403
	statusMethodNotAllowed = 405
	statusLegal            = 451
)

// msgMoved is the fixed text of a redirect: GitHub redirects the old name of a renamed or transferred repository.
const msgMoved = "the repository has moved or was renamed; use its current owner and name"

// redirect reports a redirect status (301, 302, 307, 308).
func redirect(status int) bool {
	return status == 301 || status == 302 || status == 307 || status == 308
}

// classify refines a service error the kit classified generically (kit.ErrorFor) with GitHub's own shapes:
//
//   - a 403 whose text names a secondary rate limit (or abuse detection) is rate_limited, with the kit's
//     Retry-After or DefaultRetryAfter seconds; primary limits (X-RateLimit-Remaining: 0) and a Retry-After header
//     are already rate_limited;
//   - 405 is conflict: GitHub answers it for a pull request that is not mergeable;
//   - 451 (repository access blocked for legal reasons) is source_forbidden;
//   - a redirect (301 for reads, 307 for other methods: a renamed or transferred repository; the broker follows
//     none) is not_found with fixed text, so the caller gets a definite answer and a natural-idempotent write is
//     not retried as transient.
//
// Other errors, and errors that are not *kit.Error, are returned unchanged. The message is never extended with
// anything from the request or the response body.
func classify(err error) error {
	var se *kit.Error
	if err == nil || !errors.As(err, &se) {
		return err
	}
	out := *se
	switch {
	case se.Status == statusForbidden && secondaryLimit(se.Message):
		out.Class = kit.ErrRateLimited
		if out.RetryAfter == 0 {
			out.RetryAfter = kit.DefaultRetryAfter
		}
	case se.Status == statusMethodNotAllowed:
		out.Class = kit.ErrConflict
	case se.Status == statusLegal:
		out.Class = kit.ErrSourceForbidden
	case redirect(se.Status):
		out.Class, out.Message, out.RetryAfter = kit.ErrNotFound, msgMoved, 0
	default:
		return err
	}
	return &out
}

func secondaryLimit(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "secondary rate limit") || strings.Contains(m, "abuse detection")
}

// ErrorFor classifies a GitHub response with a non-2xx status: kit.ErrorFor refined by classify. It returns nil for
// a 2xx status.
func ErrorFor(resp *kit.Response, now time.Time) *kit.Error {
	if resp != nil && resp.Status >= 200 && resp.Status <= 299 {
		return nil
	}
	var se *kit.Error
	if errors.As(classify(kit.ErrorFor(resp, now)), &se) {
		return se
	}
	return nil
}
