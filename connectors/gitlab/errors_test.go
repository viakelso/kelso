package gitlab_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
)

var errNow = time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)

func resp(status int, body string, kv ...string) *kit.Response { return jsonResp(status, body, kv...) }

// TestErrorFor: GitLab's statuses and error shapes map to the kit's classes; messages carry no credential and no
// body beyond the service's own short text.
func TestErrorFor(t *testing.T) {
	leak := canary.New("gitlab-error")
	tests := []struct {
		name  string
		resp  *kit.Response
		class kit.ErrorClass
		msg   string // substring of the message; "" means don't care
		retry int
	}{
		{"expired token", resp(401, `{"error":"invalid_token","error_description":"Token is expired. `+leak+`"}`), kit.ErrAuthInvalid, "", 0},
		{"insufficient scope", resp(403, `{"error":"insufficient_scope","error_description":"The request requires higher privileges than provided by the access token.","scope":"api"}`), kit.ErrSourceForbidden, "higher privileges", 0},
		{"project not visible", resp(404, `{"message":"404 Project Not Found"}`), kit.ErrNotFound, "404 Project Not Found", 0},
		{"conflict", resp(409, `{"message":"Branch already exists"}`), kit.ErrConflict, "", 0},
		{"field errors", resp(400, `{"message":{"title":["can't be blank","is too short"],"labels":["are invalid"]}}`), kit.ErrInvalidInput, "labels: are invalid; title: can't be blank, is too short", 0},
		{"field errors 422", resp(422, `{"message":{"assignees":["are invalid"]}}`), kit.ErrInvalidInput, "assignees: are invalid", 0},
		{"field names that aren't identifiers are dropped", resp(400, `{"message":{"a b":["x"],"ok":["y"]}}`), kit.ErrInvalidInput, "ok: y", 0},
		{"plain 400", resp(400, `{"error":"state_event does not have a valid value"}`), kit.ErrInvalidInput, "state_event does not have a valid value", 0},
		{"award taken, field shape", resp(400, `{"message":{"name":["has already been taken"]}}`), kit.ErrConflict, "already awarded", 0},
		{"award taken, older 404", resp(404, `{"message":"404 Award Emoji Name has already been taken Not Found"}`), kit.ErrConflict, "already awarded", 0},
		{"another field already taken", resp(400, `{"message":{"title":["has already been taken"]}}`), kit.ErrInvalidInput, "title: has already been taken", 0},
		{"plain text already taken", resp(404, `{"message":"404 Branch has already been taken"}`), kit.ErrNotFound, "", 0},
		{"rate limited with Retry-After", resp(429, `{"message":"Retry later"}`, "Retry-After", "30"), kit.ErrRateLimited, "", 30},
		{"rate limited until RateLimit-Reset", resp(429, `Retry later`, "RateLimit-Remaining", "0", "RateLimit-Reset", "1768469520"), kit.ErrRateLimited, "", 120},
		{"rate limited without hints", resp(429, ``), kit.ErrRateLimited, "", kit.DefaultRetryAfter},
		{"server error", resp(502, `<html>bad gateway</html>`), kit.ErrTransient, "", 0},
		{"unavailable", resp(503, `{"message":"maintenance"}`, "Retry-After", "5"), kit.ErrTransient, "", 5},
		{"redirect", resp(301, ``, "Location", "https://other.example/api/v4/projects/42"), kit.ErrNotFound, "redirected", 0},
		{"token in a message", resp(400, `{"message":{"title":["Bearer `+leak+`"]}}`), kit.ErrInvalidInput, "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := gitlab.ErrorFor(tt.resp, errNow)
			if e == nil || e.Class != tt.class || e.Status != tt.resp.Status {
				t.Fatalf("got %+v, want class %s", e, tt.class)
			}
			if tt.msg != "" && !strings.Contains(e.Message, tt.msg) {
				t.Errorf("message %q, want it to contain %q", e.Message, tt.msg)
			}
			if tt.retry != 0 && e.RetryAfter != tt.retry {
				t.Errorf("retry after %d, want %d", e.RetryAfter, tt.retry)
			}
			if canary.Contains([]byte(e.Message)) || canary.Contains([]byte(e.Error())) {
				t.Errorf("credential in %q", e.Message)
			}
		})
	}
	if gitlab.ErrorFor(resp(200, `{}`), errNow) != nil || gitlab.ErrorFor(resp(204, ``), errNow) != nil {
		t.Error("a 2xx is an error")
	}
	if e := gitlab.ErrorFor(nil, errNow); e == nil || e.Class != kit.ErrTransient {
		t.Errorf("nil response: %+v", e)
	}
}

// FuzzErrorFor: any status, body and headers give a classified error without a panic, a message within the cap and
// no canary.
func FuzzErrorFor(f *testing.F) {
	f.Add(400, `{"message":{"title":["can't be blank"]}}`, "", "")
	f.Add(404, `{"message":"404 Award Emoji Name has already been taken Not Found"}`, "", "")
	f.Add(429, `x`, "0", "99999999999999999999")
	f.Add(401, `{"error":"invalid_token"}`, "", "")
	f.Add(422, `{"message":{"`+strings.Repeat("a", 70)+`":[1,2]}}`, "", "")
	leak := fakes.GitLabToken
	f.Fuzz(func(t *testing.T, status int, body, remaining, reset string) {
		if status < 300 || status > 599 {
			status = 400
		}
		h := http.Header{}
		h.Set("RateLimit-Remaining", remaining)
		h.Set("RateLimit-Reset", reset)
		e := gitlab.ErrorFor(&kit.Response{Status: status, Header: h, Body: []byte(body + leak)}, errNow)
		if e == nil || e.Class == "" || len([]rune(e.Message)) > kit.MaxErrorMessage+1 || e.RetryAfter < 0 || e.RetryAfter > 86400 {
			t.Fatalf("ErrorFor(%d, %q) = %+v", status, body, e)
		}
		if canary.Contains([]byte(e.Message)) {
			t.Fatalf("canary in %q", e.Message)
		}
	})
}
