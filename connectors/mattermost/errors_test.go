package mattermost_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
)

var errNow = time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)

func resp(status int, body string, kv ...string) *kit.Response {
	h := http.Header{"Content-Type": {"application/json"}}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return &kit.Response{Status: status, Header: h, Body: []byte(body)}
}

// mmErr is Mattermost's error object.
func mmErr(status int, id, msg string) string {
	return `{"id":"` + id + `","message":"` + msg + `","detailed_error":"pq: relation posts SELECT * FROM Posts","request_id":"abc","status_code":` +
		strconv.Itoa(status) + `}`
}

// TestErrorFor: Mattermost's statuses and error objects map to the kit's classes; messages carry no credential, no
// detailed_error and no body beyond the service's own short text.
func TestErrorFor(t *testing.T) {
	leak := canary.New("mattermost-error")
	tests := []struct {
		name  string
		resp  *kit.Response
		class kit.ErrorClass
		msg   string // substring of the message; "" means don't care
		retry int
	}{
		{"expired session", resp(401, mmErr(401, "api.context.session_expired.app_error", "Invalid or expired session "+leak)), kit.ErrAuthInvalid, "", 0},
		{"no permission", resp(403, mmErr(403, "api.context.permissions.app_error", "You do not have the appropriate permissions.")), kit.ErrSourceForbidden, "appropriate permissions", 0},
		{"no permission as 400", resp(400, mmErr(400, "api.context.permissions.app_error", "You do not have the appropriate permissions.")), kit.ErrSourceForbidden, "", 0},
		{"post gone", resp(404, mmErr(404, "app.post.get.app_error", "Unable to get the post.")), kit.ErrNotFound, "Unable to get the post.", 0},
		{"post gone as 400", resp(400, mmErr(400, "store.sql_post.get.app_error", "Unable to get the post.")), kit.ErrNotFound, "", 0},
		{"channel gone as 403", resp(403, mmErr(403, "app.channel.get.find.app_error", "Unable to find the existing channel.")), kit.ErrNotFound, "", 0},
		{"bad root", resp(400, mmErr(400, "api.post.create_post.root_id.app_error", "Invalid RootId parameter.")), kit.ErrInvalidInput, "Invalid RootId parameter.", 0},
		{"feature off", resp(501, mmErr(501, "api.context.token_provided.app_error", "Personal access tokens are disabled.")), kit.ErrSourceForbidden, "turned off", 0},
		{"an id with text in it is ignored", resp(400, `{"id":"api.context.permissions app error","message":"x"}`), kit.ErrInvalidInput, "", 0},
		{"rate limited with Retry-After", resp(429, `limit exceeded`, "Retry-After", "7", "X-Ratelimit-Remaining", "0", "X-Ratelimit-Reset", "1"), kit.ErrRateLimited, "", 7},
		{"rate limited until X-Ratelimit-Reset (seconds from now)", resp(429, `limit exceeded`, "X-Ratelimit-Remaining", "0", "X-Ratelimit-Reset", "12"), kit.ErrRateLimited, "", 12},
		{"rate limited without hints", resp(429, ``), kit.ErrRateLimited, "", kit.DefaultRetryAfter},
		{"server error", resp(500, mmErr(500, "app.post.save.app_error", "Unable to save the post.")), kit.ErrTransient, "", 0},
		{"redirect to a login page", resp(302, ``, "Location", "https://sso.example/login"), kit.ErrNotFound, "redirected", 0},
		{"token in a message", resp(400, `{"id":"api.post.x.app_error","message":"Bearer `+leak+`"}`), kit.ErrInvalidInput, "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := mattermost.ErrorFor(tt.resp, errNow)
			if e == nil || e.Class != tt.class || e.Status != tt.resp.Status {
				t.Fatalf("got %+v, want class %s", e, tt.class)
			}
			if tt.msg != "" && !strings.Contains(e.Message, tt.msg) {
				t.Errorf("message %q, want it to contain %q", e.Message, tt.msg)
			}
			if tt.retry != 0 && e.RetryAfter != tt.retry {
				t.Errorf("retry after %d, want %d", e.RetryAfter, tt.retry)
			}
			if canary.Contains([]byte(e.Message)) || canary.Contains([]byte(e.Error())) || strings.Contains(e.Message, "SELECT") {
				t.Errorf("credential or detail in %q", e.Message)
			}
		})
	}
	if mattermost.ErrorFor(resp(200, `{}`), errNow) != nil || mattermost.ErrorFor(resp(201, ``), errNow) != nil {
		t.Error("a 2xx is an error")
	}
	if e := mattermost.ErrorFor(nil, errNow); e == nil || e.Class != kit.ErrTransient {
		t.Errorf("nil response: %+v", e)
	}
}

// FuzzErrorFor: any status, body and headers give a classified error without a panic, a message within the cap and
// no canary.
func FuzzErrorFor(f *testing.F) {
	f.Add(400, `{"id":"api.context.permissions.app_error","message":"x"}`, "", "")
	f.Add(429, `x`, "0", "99999999999999999999")
	f.Add(429, `x`, "0", "-5")
	f.Add(401, `{"id":"api.context.session_expired.app_error"}`, "", "")
	f.Add(403, `{"id":"`+strings.Repeat("a", 200)+`"}`, "", "")
	leak := fakes.MattermostToken
	f.Fuzz(func(t *testing.T, status int, body, remaining, reset string) {
		if status < 300 || status > 599 {
			status = 400
		}
		h := http.Header{}
		h.Set("X-Ratelimit-Remaining", remaining)
		h.Set("X-Ratelimit-Reset", reset)
		e := mattermost.ErrorFor(&kit.Response{Status: status, Header: h, Body: []byte(body + leak)}, errNow)
		if e == nil || e.Class == "" || len([]rune(e.Message)) > kit.MaxErrorMessage+1 || e.RetryAfter < 0 || e.RetryAfter > 86400 {
			t.Fatalf("ErrorFor(%d, %q) = %+v", status, body, e)
		}
		if canary.Contains([]byte(e.Message)) {
			t.Fatalf("canary in %q", e.Message)
		}
	})
}
