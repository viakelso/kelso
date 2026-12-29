package jira_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/atlassian/jira"
	"viakelso.com/kelso/connectors/kit"
)

// TestErrorFor: Jira's error shapes map to the kit's classes; fixed text replaces Jira's where it would mislead, and
// the service's text never carries a credential.
func TestErrorFor(t *testing.T) {
	now := time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)
	leaked := canary.New("jira-error")
	tests := []struct {
		name    string
		status  int
		header  http.Header
		body    string
		class   kit.ErrorClass
		message string
		retry   int
	}{
		{"ok", 200, nil, `{}`, "", "", 0},
		{"unauthorized", 401, http.Header{"X-Seraph-Loginreason": {"AUTHENTICATED_FAILED"}}, `{"errorMessages":["token ` + leaked + `"]}`, kit.ErrAuthInvalid, "Unauthorized", 0},
		{"captcha", 403, http.Header{"X-Seraph-Loginreason": {"AUTHENTICATION_DENIED"}}, `{"errorMessages":["CAPTCHA_CHALLENGE"]}`, kit.ErrAuthInvalid, "CAPTCHA", 0},
		{"failed_as_403", 403, http.Header{"X-Seraph-Loginreason": {"AUTHENTICATED_FAILED"}}, `{}`, kit.ErrAuthInvalid, "Unauthorized", 0},
		{"forbidden", 403, nil, `{"errorMessages":["You do not have permission to edit this issue."]}`, kit.ErrSourceForbidden, "permission", 0},
		{"not_found", 404, nil, `{"errorMessages":["Issue does not exist or you do not have permission to see it."],"errors":{}}`, kit.ErrNotFound, "Issue does not exist", 0},
		{"removed_api", 410, nil, `{"errorMessages":["The requested API has been removed."]}`, kit.ErrNotFound, "removed", 0},
		{"jql", 400, nil, `{"errorMessages":["Error in the JQL Query: field 'x' does not exist"]}`, kit.ErrInvalidInput, "JQL", 0},
		{"field_errors", 400, nil, `{"errorMessages":[],"errors":{"comment":"Comment body can not be empty!"}}`, kit.ErrInvalidInput, "Bad Request", 0},
		{"rate_limited", 429, http.Header{"Retry-After": {"7"}}, `{}`, kit.ErrRateLimited, "", 7},
		{"unavailable", 503, http.Header{"Retry-After": {"30"}}, ``, kit.ErrTransient, "", 30},
		{"echoed_secret", 400, nil, `{"errorMessages":["bad value Authorization: Basic ` + leaked + `"]}`, kit.ErrInvalidInput, "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := jira.ErrorFor(&kit.Response{Status: tt.status, Header: tt.header, Body: []byte(tt.body)}, now)
			if tt.class == "" {
				if e != nil {
					t.Fatalf("got %v for a success", e)
				}
				return
			}
			if e == nil || e.Class != tt.class || e.RetryAfter != tt.retry || !strings.Contains(e.Message, tt.message) {
				t.Fatalf("got %+v, want class %s retry %d message ~%q", e, tt.class, tt.retry, tt.message)
			}
			if canary.Contains([]byte(e.Message)) {
				t.Fatalf("message carries the canary: %q", e.Message)
			}
		})
	}
}
