package kelso

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// An authorization server answer that isn't an OAuth error keeps what it says: the gateway's rate limit (a problem
// document) is rate_limited with its retry_after, a bare 429 is rate_limited with the Retry-After header, and
// anything else stays server_error. An OAuth error keeps its own code, with the Retry-After header when sent.
func TestOAuthErrorRateLimited(t *testing.T) {
	type answer struct {
		status          int
		ct, retry, body string
	}
	resp := func(status int, ct, retry, body string) answer { return answer{status, ct, retry, body} }
	build := func(a answer) *http.Response {
		status, ct, retry, body := a.status, a.ct, a.retry, a.body
		h := http.Header{}
		if ct != "" {
			h.Set("Content-Type", ct)
		}
		if retry != "" {
			h.Set("Retry-After", retry)
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}
	}
	for _, c := range []struct {
		name  string
		resp  answer
		code  string
		retry int // -1: none
	}{
		{"problem", resp(429, "application/problem+json", "", `{"type":"about:blank","title":"Rate limited","status":429,"code":"rate_limited","detail":"device authorization","retry_after":12}`), "rate_limited", 12},
		{"problem, header", resp(429, "application/problem+json", "5", `{"title":"Rate limited","status":429,"code":"rate_limited"}`), "rate_limited", 5},
		{"bare 429", resp(429, "text/plain", "30", "slow down"), "rate_limited", 30},
		{"bare 429 without a header", resp(429, "", "", ""), "rate_limited", -1},
		{"oauth error", resp(400, "application/json", "", `{"error":"invalid_grant"}`), "invalid_grant", -1},
		{"oauth slow_down", resp(400, "application/json", "9", `{"error":"slow_down"}`), "slow_down", 9},
		{"bare 502", resp(502, "text/html", "", "<html>"), "server_error", -1},
		{"negative retry_after, header", resp(429, "application/problem+json", "5", `{"code":"rate_limited","retry_after":-3}`), "rate_limited", 5},
		{"negative retry_after", resp(429, "application/problem+json", "", `{"code":"rate_limited","retry_after":-3}`), "rate_limited", -1},
		{"negative header", resp(429, "", "-4", ""), "rate_limited", -1},
		{"date header", resp(429, "", "Wed, 21 Oct 2026 07:28:00 GMT", ""), "rate_limited", -1},
		{"overflowing header", resp(429, "", "99999999999999999999999", ""), "rate_limited", -1},
	} {
		r := build(c.resp)
		e := parseOAuthError(r)
		_ = r.Body.Close()
		if e.Code != c.code {
			t.Errorf("%s: code %q, want %q", c.name, e.Code, c.code)
		}
		switch {
		case c.retry < 0 && e.RetryAfter != nil:
			t.Errorf("%s: retry_after %d, want none", c.name, *e.RetryAfter)
		case c.retry >= 0 && (e.RetryAfter == nil || *e.RetryAfter != c.retry):
			t.Errorf("%s: retry_after %v, want %d", c.name, e.RetryAfter, c.retry)
		}
	}
}

// A gateway problem's negative retry_after says nothing: the Retry-After header, if any, is used instead.
func TestProblemNegativeRetryAfter(t *testing.T) {
	h := http.Header{"Content-Type": {"application/problem+json"}}
	if p := problemFromBody(429, h, []byte(`{"code":"rate_limited","retry_after":-1}`)); p.RetryAfter != nil {
		t.Fatalf("retry_after %d, want none", *p.RetryAfter)
	}
	h.Set("Retry-After", "8")
	if p := problemFromBody(429, h, []byte(`{"code":"rate_limited","retry_after":-1}`)); p.RetryAfter == nil || *p.RetryAfter != 8 {
		t.Fatalf("retry_after %v, want 8", p.RetryAfter)
	}
}
