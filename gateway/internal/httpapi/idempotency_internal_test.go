package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// A key is kept only once a request may have been sent (kelso.Error.Sent), the outcome is unknown, or an approval
// names the call: a retry then never runs it twice. Any failure before anything was sent (a refusal, an internal
// or transient error, an error that isn't a kelso one, the client going away) frees it, so a retry re-decides it
// against the current state. What is kept names the problem's code, ids, rule and refusal, never its detail.
func TestIdempotencyOutcome(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		keep bool
	}{
		{"internal, nothing sent", &kelso.Error{Code: problem.Internal, Call: "call_1"}, false},
		{"transient, nothing sent", &kelso.Error{Code: problem.Transient, Call: "call_1"}, false},
		{"not a kelso error", errors.New("boom"), false},
		{"context cancelled", context.Canceled, false},
		{"rate limited, nothing sent", kelso.New(problem.RateLimited, ""), false},
		{"broker unavailable, nothing sent", kelso.New(problem.BrokerUnavailable, ""), false},
		{"denied", &kelso.Error{Code: problem.PolicyDenied, Rule: "no-writes", Detail: "secret value"}, false},
		{"consent required", kelso.New(problem.ConsentRequired, ""), false},
		{"internal after sending", &kelso.Error{Code: problem.Internal, Call: "call_1", Sent: true}, true},
		{"transient after sending", &kelso.Error{Code: problem.Transient, Call: "call_1", Sent: true}, true},
		{"rate limited after a request was sent", &kelso.Error{Code: problem.RateLimited, Call: "call_1", Sent: true,
			Detail: "secret value"}, true},
		{"broker unavailable after a request was sent", &kelso.Error{Code: problem.BrokerUnavailable, Call: "call_1",
			Sent: true}, true},
		{"unknown outcome", &kelso.Error{Code: problem.UnknownOutcome, Call: "call_1"}, true},
		{"a result that can't be rendered", unrendered("call_1", errors.New("boom")), true},
		{"an approval's call", &kelso.Error{Code: problem.ApprovalClosed, Approval: "apr_1"}, true},
	} {
		o, keep := outcomeOf(nil, c.err)
		if keep != c.keep {
			t.Errorf("%s: keep %v", c.name, keep)
		}
		if !keep {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(o.Meta, &m); err != nil {
			t.Fatal(err)
		}
		if _, ok := m["detail"]; ok {
			t.Errorf("%s: detail kept: %s", c.name, o.Meta)
		}
		// The replay names the same call and approval, each as what it is, with a generic detail.
		_, err := (&Server{}).replay(context.Background(), core.Principal{}, o)
		var want, got *kelso.Error
		errors.As(c.err, &want)
		if !errors.As(err, &got) || got.Code != want.Code || got.Call != want.Call || got.Approval != want.Approval ||
			got.Detail != replayedDetail {
			t.Errorf("%s: replay %+v", c.name, err)
		}
	}
}

// A replayed problem says of the service what the first answer said, and unknown when its record doesn't: a "no" made
// up for an old record would invite a second write.
func TestReplayKeepsReachedService(t *testing.T) {
	for _, c := range []struct {
		first kelso.Error
		want  string
	}{
		{kelso.Error{Code: problem.BrokerUnavailable, Approval: "apr_1", Reached: kelso.ReachedNo}, "no"},
		{kelso.Error{Code: problem.Transient, Sent: true, Reached: kelso.ReachedUnknown}, "unknown"},
		{kelso.Error{Code: problem.ApprovalClosed, Approval: "apr_1"}, "unknown"},
	} {
		o, _ := outcomeOf(nil, &c.first)
		_, err := (&Server{}).replay(context.Background(), core.Principal{}, o)
		if p := problemOf(err); p.ReachedService == nil || string(*p.ReachedService) != c.want {
			t.Errorf("%+v: replayed %v, want %s", c.first, p.ReachedService, c.want)
		}
	}
	if p := problemOf(kelso.New(problem.InvalidInput, "")); p.ReachedService != nil {
		t.Errorf("a problem of no call claims %s", *p.ReachedService)
	}
}

// A replay says why a use wasn't permitted, as the first answer did: who can change it depends on that.
func TestReplayKeepsTheReason(t *testing.T) {
	o, _ := outcomeOf(nil, &kelso.Error{Code: problem.UseNotPermitted, Approval: "apr_1", Refusal: "use_not_permitted", Reason: "app_not_verified"})
	_, err := (&Server{}).replay(context.Background(), core.Principal{}, o)
	if p := problemOf(err); p.Code != "use_not_permitted" || p.Reason == nil || *p.Reason != "app_not_verified" {
		t.Errorf("replayed %+v", p)
	}
}

// A replay names the place that decided, without the rule, as its detail doesn't repeat it. A first answer that kept the
// rule from the caller had no place, and its replay doesn't make one up.
func TestReplayKeepsTheLayer(t *testing.T) {
	for _, c := range []struct {
		first kelso.Error
		want  bool
	}{
		{kelso.Error{Code: problem.PolicyDenied, Approval: "apr_1", Rule: "r1", Detail: "r1", Layer: kelso.LayerAuthorization}, true},
		{kelso.Error{Code: problem.PolicyDenied, Approval: "apr_1", Rule: "r1", Layer: kelso.LayerAuthorization}, false},
	} {
		o, _ := outcomeOf(nil, &c.first)
		_, err := (&Server{}).replay(context.Background(), core.Principal{}, o)
		by := problemOf(err).DecidedBy
		if (by != nil) != c.want || by != nil && (by.Layer != "authorization" || by.Rule != nil) {
			t.Errorf("%+v: replayed %+v", c.first, by)
		}
	}
}
