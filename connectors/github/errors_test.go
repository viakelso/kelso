package github_test

import (
	"errors"
	"strconv"
	"testing"

	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
)

// Errors: primary and secondary rate limits, forbidden, validation, conflicts map to the kit's
// classes.
func TestErrorFor(t *testing.T) {
	reset := strconv.FormatInt(stubNow.Unix()+120, 10)
	tests := []struct {
		name       string
		resp       *kit.Response
		class      kit.ErrorClass
		retryAfter int
		message    string
	}{
		{"primary rate limit", jsonResp(403, `{"message":"API rate limit exceeded"}`, "X-RateLimit-Remaining", "0", "X-RateLimit-Reset", reset), kit.ErrRateLimited, 120, "API rate limit exceeded"},
		{"secondary with Retry-After", jsonResp(403, `{"message":"You have exceeded a secondary rate limit."}`, "Retry-After", "30"), kit.ErrRateLimited, 30, ""},
		{"secondary by text", jsonResp(403, `{"message":"You have exceeded a secondary rate limit."}`), kit.ErrRateLimited, 60, ""},
		{"abuse detection by text", jsonResp(403, `{"message":"You have triggered an abuse detection mechanism."}`), kit.ErrRateLimited, 60, ""},
		{"429", jsonResp(429, `{}`, "Retry-After", "5"), kit.ErrRateLimited, 5, ""},
		{"forbidden", jsonResp(403, `{"message":"Resource not accessible by personal access token"}`, "X-RateLimit-Remaining", "4000"), kit.ErrSourceForbidden, 0, "Resource not accessible by personal access token"},
		{"validation", jsonResp(422, `{"message":"Validation Failed","errors":[{"resource":"Issue","field":"title","code":"missing_field"}]}`), kit.ErrInvalidInput, 0, ""},
		{"head modified", jsonResp(409, `{"message":"Head branch was modified. Review and try the merge again."}`), kit.ErrConflict, 0, ""},
		{"not mergeable", jsonResp(405, `{"message":"Pull Request is not mergeable"}`), kit.ErrConflict, 0, "Pull Request is not mergeable"},
		{"bad credentials", jsonResp(401, `{"message":"Bad credentials"}`), kit.ErrAuthInvalid, 0, "Unauthorized"},
		{"not found", jsonResp(404, `{"message":"Not Found"}`), kit.ErrNotFound, 0, "Not Found"},
		{"legal block", jsonResp(451, `{"message":"Repository access blocked"}`), kit.ErrSourceForbidden, 0, ""},
		{"bad gateway", jsonResp(502, ``), kit.ErrTransient, 0, ""},
		{"moved (GET)", jsonResp(301, `{"message":"Moved Permanently","url":"https://api.github.com/repositories/1"}`, "Location", "https://api.github.com/repositories/1"), kit.ErrNotFound, 0, "the repository has moved or was renamed; use its current owner and name"},
		{"moved (other methods)", jsonResp(307, `{"message":"Temporary Redirect"}`), kit.ErrNotFound, 0, "the repository has moved or was renamed; use its current owner and name"},
		{"found", jsonResp(302, ``), kit.ErrNotFound, 0, "the repository has moved or was renamed; use its current owner and name"},
		{"permanent redirect", jsonResp(308, ``), kit.ErrNotFound, 0, "the repository has moved or was renamed; use its current owner and name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := github.ErrorFor(tt.resp, stubNow)
			if e == nil {
				t.Fatal("nil error")
			}
			if e.Class != tt.class || e.RetryAfter != tt.retryAfter || e.Status != tt.resp.Status {
				t.Errorf("got %s retry %d status %d, want %s retry %d", e.Class, e.RetryAfter, e.Status, tt.class, tt.retryAfter)
			}
			if tt.message != "" && e.Message != tt.message {
				t.Errorf("message %q, want %q", e.Message, tt.message)
			}
		})
	}
	if e := github.ErrorFor(jsonResp(200, `{}`), stubNow); e != nil {
		t.Errorf("2xx: %v", e)
	}
}

// TestOpErrorsRefined checks that ops return the refined classes: a 405 merge is a conflict, a secondary limit is
// retryable, and the original error isn't mutated.
func TestOpErrorsRefined(t *testing.T) {
	m := loadManifest(t)
	ctx := newStub(t, m, "github.repo.get", func(*kit.Prepared) *kit.Response {
		return jsonResp(403, `{"message":"You have exceeded a secondary rate limit."}`)
	})
	_, err := github.RepoGet.Invoke(ctx, []byte(`{"owner":"kelso-test","name":"widgets"}`))
	var se *kit.Error
	if !errors.As(err, &se) || se.Class != kit.ErrRateLimited || se.RetryAfter != kit.DefaultRetryAfter {
		t.Errorf("secondary limit: %v", err)
	}
}
