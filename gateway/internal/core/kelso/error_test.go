package kelso

import (
	"errors"
	"fmt"
	"testing"

	"viakelso.com/kelso/api/problem"
)

func TestErrorRendering(t *testing.T) {
	cause := errors.New("pq: secret-ish internal text")
	e := Wrap(problem.PolicyDenied, cause, "rule bots-never-write")
	if e.Error() != "policy_denied: rule bots-never-write" {
		t.Fatalf("got %q", e.Error())
	}
	if !errors.Is(e, cause) || e.Status() != 403 {
		t.Fatal("unwrap or status")
	}
	wrapped := fmt.Errorf("handler: %w", e)
	if CodeOf(wrapped) != problem.PolicyDenied || !errors.Is(wrapped, New(problem.PolicyDenied, "")) {
		t.Fatal("code lookup through wrapping")
	}
	if CodeOf(cause) != problem.Internal {
		t.Fatal("plain errors are internal")
	}
}

// What an error may claim about the service: an unknown outcome is never "no", a request that may have been sent is
// never left out, and an error of no call claims nothing.
func TestReachedService(t *testing.T) {
	for _, c := range []struct {
		e    Error
		want Reached
	}{
		{Error{Code: problem.PolicyDenied, Reached: ReachedNo}, "no"},
		{Error{Code: problem.Transient, Reached: ReachedUnknown}, "unknown"},
		{Error{Code: problem.UnknownOutcome}, "unknown"},
		{Error{Code: problem.UnknownOutcome, Reached: ReachedNo}, "unknown"},
		{Error{Code: problem.Internal, Sent: true}, "unknown"},
		{Error{Code: problem.Internal, Reached: "maybe"}, "unknown"},
		{Error{Code: problem.InvalidInput}, ""},
	} {
		if got := c.e.ReachedService(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.e, got, c.want)
		}
	}
}
