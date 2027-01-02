package core_test

import (
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// A person and an agent read in sentences why an answer stayed behind, never a bare rule, right or code.
func TestAnUnsentAnswerSaysWhyInWords(t *testing.T) {
	const unsent = " No response to the service's question was sent, so the call stopped there."
	for _, tc := range []struct {
		err  *kelso.Error
		says string
	}{
		{kelso.New(problem.Unauthenticated, "revoked"), "The access of the one who made the call was removed or has ended."},
		{kelso.New(problem.Unauthenticated, "expired"), "The access of the one who made the call has expired."},
		{kelso.New(problem.UserDisabled, ""), "The user the call was made for is disabled."},
		{&kelso.Error{Code: problem.UserUnknown, History: "h"}, "The user the call was made for was removed."},
		{kelso.New(problem.InsufficientScope, "ops:write"), "The one who made the call no longer has the permission ops:write."},
		{&kelso.Error{Code: problem.PolicyDenied, Rule: "team.forbid", Detail: "team.forbid"}, "Kelso's rules no longer allow this call."},
		{kelso.New(problem.PolicyDenied, ""), "Kelso's rules no longer allow this call."},
		{kelso.New(problem.CeilingDenied, "trash"), "The limit set for this connection or app no longer allows this call: trash."},
		{kelso.New(problem.NotFound, "op"), "The connection or the operation is no longer available to the one who made the call."},
		{&kelso.Error{Code: problem.BrokerRefused, Refusal: "credential_missing"}, "The connection's credential was removed or replaced after the service asked."},
		{&kelso.Error{Code: problem.BrokerRefused, Refusal: "service_question_expired", Detail: "service_question_expired"}, "The time to answer had run out."},
		{&kelso.Error{Code: problem.BrokerRefused, Refusal: "service_question_closed", Detail: "service_question_closed"}, "The broker no longer holds this question."},
		{&kelso.Error{Code: problem.BrokerRefused, Refusal: "oauth_refresh_rejected", Detail: "oauth_refresh_rejected"},
			"The service no longer accepts the connection's sign-in, so an admin has to sign in to it again."},
		{&kelso.Error{Code: problem.BrokerRefused, Refusal: "request_mismatch", Detail: "request_mismatch"}, "The broker refused to send the response (request_mismatch)."},
		{kelso.New(problem.BrokerUnavailable, ""), "The connection's broker could not be reached or was not ready."},
		{kelso.New(problem.Internal, "journal"), "Kelso had an internal error."},
		{kelso.New(problem.UseNotPermitted, "nobody agreed to this use."), "Nobody agreed to this use."},
		{kelso.New(problem.DefinitionChanged, ""), "The service changed the tool after it asked."},
		{kelso.New(problem.RateLimited, ""), "Kelso stopped the call: " + title(t, problem.RateLimited) + "."},
	} {
		got, _ := errors.AsType[*kelso.Error](core.Unanswered(tc.err, false))
		if got == nil || got.Detail != tc.says+unsent || got.Code != tc.err.Code || !got.Unanswered {
			t.Errorf("%v: %+v", tc.err, got)
		}
		if again := core.Unanswered(got, true); again.Error() != got.Error() {
			t.Error("the reason was said twice", again)
		}
		live, _ := errors.AsType[*kelso.Error](core.UnansweredLive(tc.err))
		if live == nil || live.Code != problem.UnknownOutcome || !live.Unanswered || live.Detail != tc.says+" No response to the service's question was sent. The call's outcome is unknown; do not repeat it." {
			t.Errorf("%v on a session: %+v", tc.err, live)
		}
	}
	if got := core.Unanswered(kelso.New(problem.PolicyDenied, ""), true); !strings.HasSuffix(got.Error(), " Anything it did before the question stays done.") {
		t.Error("the steps before the question are not mentioned", got)
	}
	unknown := kelso.New(problem.UnknownOutcome, "broker timeout")
	if got, _ := errors.AsType[*kelso.Error](core.Unanswered(unknown, false)); got != unknown {
		t.Error("an answer that may have been sent is called unsent")
	}
}

func title(t *testing.T, c problem.Code) string {
	info, ok := problem.Lookup(c)
	if !ok {
		t.Fatal("unknown code", c)
	}
	return info.Title
}
