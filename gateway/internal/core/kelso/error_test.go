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
