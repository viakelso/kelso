// Package kelso holds the typed error every gateway boundary returns (17 Coding rules, 13 Errors). It is a leaf
// package so every block can use it without import cycles.
//
// Public contract (docs/design/36-contracts.md, How a contract may change). Codes, HTTP statuses and
// CLI exit codes are the registry in api/problem.
//
// Error strings never contain secrets or content: Detail may name a rule id, a field path or a refusal code, never a
// value. A canary test injects secrets everywhere and checks every rendered error.
package kelso

import (
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
)

// Code is a stable error code (api/problem).
type Code = problem.Code

// Error is the typed error at every boundary. Internal causes wrap with %w in Err and are never rendered to clients.
type Error struct {
	Code       Code
	Detail     string        // safe detail: a rule id, a path, a refusal code; never values
	Rule       string        // the deciding rule for policy_denied / floor_denied / taint_denied
	Layer      Layer         // the place whose limit refused, "" when it isn't one or Detail doesn't name it; read it with DecidedBy
	Caller     bool          // with LayerConnection: the caller is the owner whose limit it is
	Refusal    string        // the broker refusal code for broker_refused
	Reason     string        // for use_not_permitted: why, an appuse.Reason
	RetryAfter time.Duration // for rate_limited, broker_unavailable, transient
	FitCapS    int           // for limit_exceeded poll_budget and poll_budget_shared: the tightest cap that fits, 0 none
	Setting    string        // for limit_exceeded: the workspace setting that holds the limit (core.Setting*), "" none
	Limit      int           // for limit_exceeded with Setting: the setting's value in force
	Call       string        // call id, when one exists
	Approval   string        // approval id, when one exists
	Sent       bool          // a request may have reached the broker (the call failed during or after execution)
	Reached    Reached       // whether a request of the call may have reached the service; read it with ReachedService
	Unanswered bool          // the service asked a question during the call, and no response to it was sent
	History    string        // workspace_deleted, workspace_unknown, user_unknown, an outcome that is not_found: the database's history they were read from (37)
	Final      bool          // workspace_deleting: it can't be restored any more
	Choices    []Choice      // account_ambiguous, account_unknown, outside_focus: accounts the caller can see that could run the op
	Err        error         // internal cause; logged, never sent
}

// Reached says whether a request of a refused call may have reached the service (13 Errors, reached_service).
type Reached string

const (
	// ReachedNo is certain: no request of the call was sent to the service, kelso's own declared reads aside.
	ReachedNo Reached = "no"
	// ReachedUnknown: a request may have reached the service, or this gateway can't tell.
	ReachedUnknown Reached = "unknown"
)

// ReachedService is what e may claim, "" when it says nothing (an error of no call): never ReachedNo for an
// unknown_outcome, and never silent about a request that may have been sent.
func (e *Error) ReachedService() Reached {
	switch {
	case e.Code == problem.UnknownOutcome:
		return ReachedUnknown
	case e.Reached == ReachedNo:
		return ReachedNo
	case e.Reached != "" || e.Sent:
		return ReachedUnknown
	}
	return ""
}

// CanPass says whether the same request may succeed later as it is, nil when e doesn't say. Only a refused token can: a
// call or an approval that ended with the same code is over.
func (e *Error) CanPass() *bool {
	if e.Call != "" || e.Approval != "" {
		return nil
	}
	if e.Code == problem.WorkspaceDeleting {
		can := !e.Final
		return &can
	}
	return problem.CanPass(e.Code)
}

// Choice is one candidate of an ambiguity (24 Choosing the account for a call): a connection the caller can see, named
// as "<service>@<label>" (or "<service>@<id>" without a label), with its id, label and the account at the service (the
// broker's identity probe), when known.
type Choice struct {
	Ref      string
	ID       string
	Label    string
	Identity string
	Kind     string // the account's kind: "person", "bot", or "" when unknown
}

// New returns an Error with a code and a safe detail.
func New(code Code, detail string) *Error { return &Error{Code: code, Detail: detail} }

// Wrap returns an Error with a code that wraps an internal cause.
func Wrap(code Code, err error, detail string) *Error {
	return &Error{Code: code, Detail: detail, Err: err}
}

// Error renders the code and the safe detail only.
func (e *Error) Error() string {
	if e.Detail == "" {
		return string(e.Code)
	}
	return string(e.Code) + ": " + e.Detail
}

// Unwrap returns the internal cause.
func (e *Error) Unwrap() error { return e.Err }

// Is matches another *Error by code, so errors.Is(err, kelso.New(problem.NotFound, "")) works.
func (e *Error) Is(target error) bool {
	var t *Error
	if errors.As(target, &t) {
		return t.Code == e.Code
	}
	return false
}

// Status is the HTTP status of the code (500 for an unregistered code).
func (e *Error) Status() int {
	if i, ok := problem.Lookup(e.Code); ok {
		return i.Status
	}
	return 500
}

// CodeOf returns the code of err if it is or wraps an *Error, and problem.Internal otherwise.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return problem.Internal
}
