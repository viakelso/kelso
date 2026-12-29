package google

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/kit"
)

func googleBody(status int, reason, msg string) []byte {
	return []byte(`{"error":{"code":` + strconv.Itoa(status) + `,"message":"` + msg + `","status":"X","errors":[{"reason":"` + reason + `","message":"` + msg + `"}]}}`)
}

// Google's error classes (rate limits as 429 and as 403 with a rate reason, a missing OAuth
// scope, daily quotas, gone and failed preconditions).
func TestGoogleError(t *testing.T) {
	now := time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)
	cases := []struct {
		name       string
		status     int
		header     http.Header
		body       []byte
		class      kit.ErrorClass
		retryAfter int
	}{
		{"429 with Retry-After", 429, http.Header{"Retry-After": {"7"}}, googleBody(429, "rateLimitExceeded", "Too many"), kit.ErrRateLimited, 7},
		{"429 daily quota", 429, nil, googleBody(429, "dailyLimitExceeded", "Daily limit"), kit.ErrRateLimited, dailyRetryAfter},
		{"403 user rate limit", 403, nil, googleBody(403, "userRateLimitExceeded", "Slow down"), kit.ErrRateLimited, kit.DefaultRetryAfter},
		{"403 quota", 403, nil, googleBody(403, "quotaExceeded", "Quota"), kit.ErrRateLimited, dailyRetryAfter},
		{"403 quota with Retry-After", 403, http.Header{"Retry-After": {"120"}}, googleBody(403, "quotaExceeded", "Quota"), kit.ErrRateLimited, 120},
		{"403 RESOURCE_EXHAUSTED detail", 403, nil, []byte(`{"error":{"details":[{"reason":"RATE_LIMIT_EXCEEDED"}]}}`), kit.ErrRateLimited, kit.DefaultRetryAfter},
		{"403 missing scope", 403, nil, googleBody(403, "insufficientPermissions", "Request had insufficient authentication scopes."), kit.ErrSourceForbidden, 0},
		{"403 delegation", 403, nil, googleBody(403, "forbidden", "Delegation denied."), kit.ErrSourceForbidden, 0},
		{"401", 401, nil, googleBody(401, "authError", "Invalid Credentials"), kit.ErrAuthInvalid, 0},
		{"404", 404, nil, googleBody(404, "notFound", "Requested entity was not found."), kit.ErrNotFound, 0},
		{"410", 410, nil, googleBody(410, "deleted", "Gone"), kit.ErrNotFound, 0},
		{"400 failed precondition", 400, nil, googleBody(400, "failedPrecondition", "Mail service not enabled"), kit.ErrConflict, 0},
		{"400 invalid argument", 400, nil, googleBody(400, "invalidArgument", "Invalid to header"), kit.ErrInvalidInput, 0},
		{"500", 500, nil, []byte("oops"), kit.ErrTransient, 0},
		{"503", 503, http.Header{"Retry-After": {"3"}}, nil, kit.ErrTransient, 3},
		{"not JSON", 403, nil, []byte("<html>denied</html>"), kit.ErrSourceForbidden, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := c.header
			if h == nil {
				h = http.Header{}
			}
			e := googleError(&kit.Response{Status: c.status, Header: h, Body: c.body}, now)
			if e.Class != c.class || e.RetryAfter != c.retryAfter || e.Status != c.status {
				t.Fatalf("got %s retry %d status %d, want %s retry %d", e.Class, e.RetryAfter, e.Status, c.class, c.retryAfter)
			}
			if c.status == 401 && strings.Contains(e.Message, "Invalid Credentials") {
				t.Fatal("a 401 carries no service text")
			}
		})
	}
	if e := googleError(nil, now); e.Class != kit.ErrTransient {
		t.Fatalf("nil response: %s", e.Class)
	}
}

func TestGoogleErrorNeverQuotesSecrets(t *testing.T) {
	tok := canary.GoogleAccess("errors")
	body := []byte(`{"error":{"message":"bad token ` + tok + `","errors":[{"reason":"rateLimitExceeded"}]}}`)
	for _, status := range []int{400, 401, 403, 404, 429, 500} {
		e := googleError(&kit.Response{Status: status, Header: http.Header{}, Body: body}, time.Now())
		if canary.Contains([]byte(e.Error())) {
			t.Fatalf("status %d: error quotes the credential", status)
		}
	}
}

func TestReasonsCapped(t *testing.T) {
	b := `{"error":{"errors":[` + strings.Repeat(`{"reason":"r"},`, 50) + `{"reason":"r"}]}}`
	if got := reasons([]byte(b)); len(got) != 8 {
		t.Fatalf("%d reasons", len(got))
	}
	if reasons([]byte("[]")) != nil || reasons(nil) != nil {
		t.Fatal("non-object bodies have no reasons")
	}
}
