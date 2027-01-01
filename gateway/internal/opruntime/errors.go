package opruntime

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// ErrorFor maps an error from op code or the kit to the caller's typed error (09 Catalog conventions: errors):
//
//   - a *kelso.Error passes through;
//   - a *kit.CallError keeps its code; its reason is shown except for internal errors (connector bugs);
//   - a *kit.Error (a classified service error) maps by class: auth_invalid → upstream_error with detail
//     "auth_invalid" (the broker's credential was refused: re-authorise the connection), source_forbidden,
//     not_found, rate_limited (with Retry-After), conflict, transient and invalid_input to the code of the same
//     name. The service's own message is never returned; the connector's Reason (fixed text or a code it knows) is
//     the detail (auth_invalid's stays the bare class), so a refusal says why (missing_scope (needed: reactions:read));
//   - anything else is internal, with the cause kept for the log only.
func ErrorFor(err error) error {
	if err == nil {
		return nil
	}
	var ke *kelso.Error
	if errors.As(err, &ke) {
		return ke
	}
	var ce *kit.CallError
	if errors.As(err, &ce) {
		if ce.Code == problem.Internal || ce.Code == "" {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if _, ok := problem.Lookup(ce.Code); !ok {
			return kelso.Wrap(problem.Internal, err, "")
		}
		return &kelso.Error{Code: ce.Code, Detail: ce.Reason, Err: err}
	}
	var se *kit.Error
	if errors.As(err, &se) {
		e := &kelso.Error{Err: err}
		switch se.Class {
		case kit.ErrAuthInvalid:
			e.Code, e.Detail = problem.UpstreamError, string(kit.ErrAuthInvalid)
		case kit.ErrSourceForbidden:
			e.Code, e.Layer = problem.SourceForbidden, kelso.LayerService
		case kit.ErrNotFound:
			e.Code = problem.NotFound
		case kit.ErrRateLimited:
			e.Code = problem.RateLimited
			e.RetryAfter = time.Duration(se.RetryAfter) * time.Second
		case kit.ErrConflict:
			e.Code = problem.Conflict
		case kit.ErrInvalidInput:
			e.Code = problem.InvalidInput
			e.Detail = "rejected by the service"
		default:
			e.Code = problem.Transient
			e.RetryAfter = time.Duration(se.RetryAfter) * time.Second
		}
		// auth_invalid's detail stays the bare class: health reads it (a refused credential), and its fix is signing in
		// again, whatever the service's code.
		if r := kit.Scrub(se.Reason, kit.MaxErrorMessage); r != "" && se.Class != kit.ErrAuthInvalid {
			if e.Detail != "" {
				e.Detail += ": " + r
			} else {
				e.Detail = r
			}
		}
		return e
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// unconfirmed makes a failure of an at_most_once write whose change may have been made unknown_outcome (09 Catalog
// conventions: idempotency), for every op alike, so no caller retries it into a second issue, comment or message.
// It is one when a tool of the op's own ran, or the service answered a request of the op's own over HTTP (every such request of a write op is a
// write; its reads are declared reads, which don't count) and the op then failed with a class that doesn't say no:
// transient (a 5xx, a 408, a service's own internal error in a 200) or an answer that isn't what the op expects
// (kit.ErrUpstreamBody). A step before the last counts too: the gateway can't tell which one makes the change.
//
// The op's own finding wins: an error marked kit.NotDone (the op looked, and the change wasn't made) keeps its code,
// as does an unknown_outcome the op returns itself. Every other error keeps its code too: a refusal by the service (4xx,
// rate_limited), a declared read that failed before anything was sent, the gateway's or the broker's own word that a
// request didn't run (after an answered write the pipeline replaces it: brokenOff), and a mail verb's answer, which the
// mail connector maps itself.
func (c *runCtx) unconfirmed(err error) error {
	c.mu.Lock()
	status, toolRan := c.httpStatus, c.toolRan
	c.mu.Unlock()
	if c.op.Idempotency != manifest.IdempotencyAtMostOnce || status == 0 && !toolRan || kit.IsNotDone(err) {
		return err
	}
	var se *kit.Error
	if !errors.Is(err, kit.ErrUpstreamBody) && (!errors.As(err, &se) || se.Class != kit.ErrTransient) {
		return err
	}
	last := ""
	if status != 0 {
		last = " (last status " + strconv.Itoa(status) + ")"
	}
	return kelso.Wrap(problem.UnknownOutcome, err, "the service may have made the change but did not confirm it"+last+
		"; check there before trying again")
}

// noteStop records that a request of the run's own ended with err. Such an error is never the service's refusal, which is
// an answer (a response, a mail verb's NO): kelso or its broker stopped the request.
func (c *runCtx) noteStop(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = c.stopped || (err != nil && c.wrote)
	c.lost = c.lost || kelso.CodeOf(err) == problem.UnknownOutcome
}

// liveRefused reports that the live check refused a request of the run's own.
func (c *runCtx) liveRefused() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unsigned
}

// afterLoss is a gateway's refusal in the middle of a run, unless the answer to an earlier write of the run never came: the
// refusal says nothing about that write, and whoever reads its code would send it again. Then the outcome stays unknown, in op
// code's words (err) if it said so. brokenOff is the same for a write that was answered.
func (c *runCtx) afterLoss(refusal, err error) error {
	c.mu.Lock()
	lost := c.lost
	c.mu.Unlock()
	if !lost || c.op.Kind == manifest.KindRead {
		return refusal
	}
	if said := ErrorFor(err); kelso.CodeOf(said) == problem.UnknownOutcome {
		return said
	}
	return kelso.Wrap(problem.UnknownOutcome, refusal, "the service may have made the change, and kelso could not look; check there before trying again")
}

// brokenOff reports whether kelso broke off a write that may have taken effect in part (core.RunResult.BrokenOff):
// the service answered a write of the run's own, and then one of its requests was stopped, whatever op code made of
// that, or err, the run's error, is the gateway's own (a declared read the token may not make). An error with the
// service's class or op code's reason under it stays what it says, but for internal: a connector's bug says nothing
// about the write. An unknown_outcome says so already.
func (c *runCtx) brokenOff(err error) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.op.Kind == manifest.KindRead || !c.wrote || kelso.CodeOf(err) == problem.UnknownOutcome {
		return false
	}
	var se *kit.Error
	var ce *kit.CallError
	return c.stopped || kelso.CodeOf(err) == problem.Internal || (!errors.As(err, &se) && !errors.As(err, &ce))
}

// blankAnswer is kit.ErrUpstreamBody when an at_most_once op ended well on a 2xx that says nothing (no body, null or
// {}): it decodes without an error, so the op would report a created item without an id. A 204 says so on purpose.
func (c *runCtx) blankAnswer() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.op.Idempotency == manifest.IdempotencyAtMostOnce && c.blank {
		return kit.ErrUpstreamBody
	}
	return nil
}

// isBlank reports whether a service's answer is a 2xx, other than 204, without content: no body, null or {}.
func isBlank(status int, body []byte) bool {
	if status < 200 || status > 299 || status == http.StatusNoContent {
		return false
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return true
	}
	var m map[string]json.RawMessage
	return json.Unmarshal(body, &m) == nil && len(m) == 0
}

// errRequestCap refuses the request past the run's cap (requestCap) in one op run; it is never sent. A read is
// refused as invalid_input (kit.ErrRequestCap: a smaller page fits). A write has sent its cap of requests already,
// any of which may have changed something, so its outcome is unknown and it is never retried.
func errRequestCap(op manifest.Op, limit int) error {
	if op.Kind == manifest.KindRead {
		return ErrorFor(kit.ErrRequestCap)
	}
	return kelso.New(problem.UnknownOutcome, "request_cap: the write needed more than "+strconv.Itoa(limit)+
		" requests in one op run; some were sent")
}

// withoutWait takes the wait off the error of a write when the service had answered an earlier request of it: a wait says
// that the same call may be sent again, and that would repeat what is done (an upload whose note is rate limited). A
// write whose only request was refused keeps it.
func (c *runCtx) withoutWait(err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ke *kelso.Error
	if c.op.Kind == manifest.KindRead || !c.earlier || !errors.As(err, &ke) || ke.RetryAfter == 0 {
		return err
	}
	e := *ke
	e.RetryAfter = 0
	return &e
}
