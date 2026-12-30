package core

import (
	"errors"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// BusyRetryAfter is when a caller refused because the database was busy (store.ErrBusy) should try again.
const BusyRetryAfter = 5 * time.Second

// busyDetail promises nothing about the request: a transaction waited in vain, but an earlier one of the same request
// may have been committed, or a broker asked.
const busyDetail = "the gateway's database was busy; before repeating a change, check whether it was made"

// Denial is the refusal of a call that d denies: its deny code and deciding rule. A policy that couldn't be read because
// the database was busy (transient) also says when to try again.
func Denial(d Decision) *kelso.Error {
	code := problem.Code(d.DenyCode)
	if _, ok := problem.Lookup(code); !ok || code == "" {
		code = problem.PolicyDenied
	}
	e := &kelso.Error{Code: code}
	if code == problem.Transient {
		e.RetryAfter = BusyRetryAfter
	}
	if len(d.Rules) > 0 {
		e.Rule, e.Detail = d.Rules[0], d.Rules[0]
		if len(d.DecidedAs) > 0 {
			e.Detail += ", decided as " + strings.Join(d.DecidedAs, ", ")
		}
	}
	return e
}

// AnswerOf is err as the caller is told it: its *kelso.Error, or internal for any other error. An internal error that
// comes from a busy database is transient instead, so clients try again, unless the call may already have reached the
// broker (kelso.Error.Sent): repeating that isn't safe, and its answer stays internal with the call's id.
func AnswerOf(err error) *kelso.Error {
	var ke *kelso.Error
	if !errors.As(err, &ke) {
		ke = kelso.New(problem.Internal, "")
	}
	if ke.Code != problem.Internal || ke.Sent || !errors.Is(err, store.ErrBusy) {
		return ke
	}
	busy := *ke
	busy.Code, busy.Detail, busy.RetryAfter = problem.Transient, busyDetail, BusyRetryAfter
	return &busy
}
