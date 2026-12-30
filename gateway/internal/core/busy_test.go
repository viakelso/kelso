package core_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// A busy database is answered as something to try again, without a claim that nothing happened; a call that may have
// reached the broker, and every other error, keep their own answer.
func TestAnswerOfABusyDatabase(t *testing.T) {
	busy := fmt.Errorf("store: begin: %w", store.ErrBusy)
	for name, err := range map[string]error{"plain": busy, "wrapped": kelso.Wrap(problem.Internal, busy, "")} {
		a := core.AnswerOf(err)
		if a.Code != problem.Transient || a.RetryAfter != core.BusyRetryAfter || !strings.Contains(a.Detail, "check whether it was made") {
			t.Errorf("%s: %+v", name, a)
		}
	}
	sent := kelso.Wrap(problem.Internal, busy, "")
	sent.Sent, sent.Call = true, "call_1"
	if a := core.AnswerOf(sent); a.Code != problem.Internal || a.Call != "call_1" || a.RetryAfter != 0 {
		t.Errorf("a sent call: %+v", a)
	}
	if a := core.AnswerOf(kelso.Wrap(problem.UnknownOutcome, busy, "")); a.Code != problem.UnknownOutcome {
		t.Errorf("an unknown outcome: %+v", a)
	}
	if a := core.AnswerOf(errors.New("other")); a.Code != problem.Internal || a.RetryAfter != 0 {
		t.Errorf("another error: %+v", a)
	}
}
