package linear_test

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
)

var errAt = time.Date(2026, 1, 15, 9, 0, 0, 0, time.UTC)

func gqlError(code, message string) string {
	return `{"errors":[{"message":` + strconv.Quote(message) + `,"extensions":{"code":` + strconv.Quote(code) + `}}],"data":null}`
}

// TestErrorFor: Linear's error answers by class (09 Catalog conventions: errors). GraphQL errors come at 200 and at
// 4xx; the code decides, then the status. The message of an error is the code or fixed text, never Linear's message,
// which quotes input and content.
func TestErrorFor(t *testing.T) {
	secret := canary.New("linear-error")
	reset := func(d time.Duration) http.Header {
		return http.Header{"X-Ratelimit-Requests-Reset": {strconv.FormatInt(errAt.Add(d).UnixMilli(), 10)}}
	}
	for _, tc := range []struct {
		name   string
		status int
		header http.Header
		body   string
		class  kit.ErrorClass // "" means no error
		retry  int
	}{
		{"ok", 200, nil, `{"data":{"viewer":{"id":"x"}}}`, "", 0},
		{"not_found", 200, nil, gqlError("INVALID_INPUT", "Entity not found: Issue - "+secret), kit.ErrNotFound, 0},
		{"invalid_input", 200, nil, gqlError("INVALID_INPUT", "Argument "+secret+" is wrong"), kit.ErrInvalidInput, 0},
		{"validation", 400, nil, gqlError("GRAPHQL_VALIDATION_FAILED", "Cannot query field "+secret), kit.ErrInvalidInput, 0},
		{"auth", 401, nil, gqlError("AUTHENTICATION_ERROR", "Bad token "+secret), kit.ErrAuthInvalid, 0},
		{"forbidden", 403, nil, gqlError("FORBIDDEN", "Invalid scope: write for "+secret), kit.ErrSourceForbidden, 0},
		{"ratelimited", 400, reset(90 * time.Second), gqlError("RATELIMITED", "Rate limit exceeded"), kit.ErrRateLimited, 90},
		{"ratelimited_partial_second", 400, reset(1500 * time.Millisecond), gqlError("RATELIMITED", ""), kit.ErrRateLimited, 2},
		{"ratelimited_retry_after", 429, http.Header{"Retry-After": {"7"}}, gqlError("RATELIMITED", ""), kit.ErrRateLimited, 7},
		{"internal", 500, nil, gqlError("INTERNAL_SERVER_ERROR", secret), kit.ErrTransient, 0},
		{"unknown_code_by_status", 503, nil, gqlError("SOMETHING_NEW", secret), kit.ErrTransient, 0},
		{"unknown_code_at_200", 200, nil, gqlError("SOMETHING_NEW", secret), kit.ErrInvalidInput, 0},
		{"echoed_code", 401, nil, gqlError(secret, secret), kit.ErrAuthInvalid, 0},
		{"code_free_text", 200, nil, gqlError("bad input "+secret, secret), kit.ErrInvalidInput, 0},
		{"no_errors_401", 401, nil, `{"message":"` + secret + `"}`, kit.ErrAuthInvalid, 0},
		{"html_502", 502, nil, `<html>` + secret + `</html>`, kit.ErrTransient, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := linear.ErrorFor(&kit.Response{Status: tc.status, Header: tc.header, Body: []byte(tc.body)}, errAt)
			if tc.class == "" {
				if got != nil {
					t.Fatalf("got %v", got)
				}
				return
			}
			if got == nil || got.Class != tc.class {
				t.Fatalf("got %+v, want %s", got, tc.class)
			}
			if tc.retry != 0 && got.RetryAfter != tc.retry {
				t.Errorf("retry after %d, want %d", got.RetryAfter, tc.retry)
			}
			if strings.Contains(got.Error(), secret) || strings.Contains(got.Message, secret) {
				t.Errorf("the error quotes the answer: %q", got.Message)
			}
		})
	}
}

// messageShape is what an error message may be: a class, a GraphQL code, an HTTP status text or one of the
// package's fixed texts, none of which can carry the answer's bytes.
var messageShape = regexp.MustCompile(`^[A-Za-z0-9 _,;'.-]{1,80}$`)

// FuzzErrorFor: any answer is classified without a panic, the wait is bounded, and the message has a fixed shape.
func FuzzErrorFor(f *testing.F) {
	f.Add(400, "1768467690000", gqlError("RATELIMITED", "x"))
	f.Add(200, "", gqlError("INVALID_INPUT", "Entity not found: x"))
	f.Add(200, "-5", `{"errors":[1]}`)
	f.Add(401, "99999999999999999999", `{"errors":[{"extensions":{"code":null}}]}`)
	f.Add(500, "", `{"errors":[]}`)
	f.Fuzz(func(t *testing.T, status int, reset, body string) {
		h := http.Header{"X-Ratelimit-Requests-Reset": {reset}}
		got := linear.ErrorFor(&kit.Response{Status: status, Header: h, Body: []byte(body)}, errAt)
		if got == nil {
			return
		}
		if got.Class == "" || got.RetryAfter < 0 || got.RetryAfter > 24*60*60 {
			t.Fatalf("got %+v", got)
		}
		if !messageShape.MatchString(got.Message) {
			t.Fatalf("message %q", got.Message)
		}
	})
}

// FuzzCanonical: the canonicalisers never panic, accept only their shape, and are idempotent.
func FuzzCanonical(f *testing.F) {
	for _, s := range []string{"ENG", "eng", "ENG-1", "eng-12", "00000000-0000-4000-8000-000000000001",
		"00000000-0000-4000-8000-00000000000A", "", "-1", "ÉNG"} {
		f.Add(s)
	}
	shapes := []struct {
		fn    func(kit.Ctx, string) (string, error)
		shape *regexp.Regexp
	}{
		{linear.CanonicalTeam, regexp.MustCompile(`^[A-Z][A-Z0-9]{0,15}$`)},
		{linear.CanonicalIssue, regexp.MustCompile(`^[A-Z][A-Z0-9]{0,15}-[1-9][0-9]{0,8}$`)},
		{linear.CanonicalID, regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)},
	}
	f.Fuzz(func(t *testing.T, v string) {
		for i, s := range shapes {
			got, err := s.fn(nil, v)
			if err != nil {
				continue
			}
			if !s.shape.MatchString(got) {
				t.Fatalf("%d: %q gave %q", i, v, got)
			}
			if again, err := s.fn(nil, got); err != nil || again != got {
				t.Fatalf("%d: not idempotent on %q: %q %v", i, got, again, err)
			}
		}
	})
}
