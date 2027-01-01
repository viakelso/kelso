package core

import (
	"context"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// CheckRetryAfter is what check_unavailable tells a client to wait.
const CheckRetryAfter = 5 * time.Second

// ManagedStandings answers what the identity side says of a workspace (37 The ceiling and the stop). It is read before
// the workspace's own transaction: no transaction spans both sides, and none may be opened inside the other.
type ManagedStandings interface {
	// Standing never fails: what can't be read is in Standing.Refusal. The home workspace has none, and nothing is read.
	Standing(ctx context.Context, wsp WorkspaceID) Standing
}

// Standing is the identity side's part of the live check, all of one moment. The zero value is a workspace no app runs. While
// such a one is being deleted it has Refusal, ComesBack, Deleting and Final, and nothing else.
type Standing struct {
	App AppID // the managing app; "" for none
	// Refusal is why nothing may be used now, by the app's stop or the workspace's state, or check_unavailable.
	Refusal *kelso.Error
	// ComesBack is false while the workspace is being created and once it is removed for good, whatever
	// Refusal names first.
	ComesBack bool
	// Deleting is set while the workspace is being deleted, whatever Refusal names first.
	Deleting bool
	// Final is set once the deletion is recorded as final. Until then it can be taken back, or that may just be happening,
	// whatever a gateway's clock says of the grace period.
	Final bool
	// Epoch counts the stops of the app and of the workspace. What waits carries the one it began under.
	Epoch int64
	// Narrowings counts the changes that took something out of the app's ceiling.
	Narrowings int64
	// Ceiling is the app's as it is now, set whenever App is.
	Ceiling        *AppCeiling
	Automation     AppAutomation
	MintTaintFloor Taint
	ActKids        []string // the app's act keys that work
	// History is the database's, by this side, and the one the gateway started with.
	History string
}

// CheckUnavailable is a live check that can't read what it needs, or whose two sides disagree.
func CheckUnavailable(err error) *kelso.Error {
	return &kelso.Error{Code: problem.CheckUnavailable, RetryAfter: CheckRetryAfter, Err: err}
}

// ManagingCaller is a managing app on its management routes (37 API). It is no Principal: it acts for nobody.
type ManagingCaller struct {
	App AppID
	Kid string // the manage key its token was issued with
}

// Fields adds to an entry of a managed workspace's log which app did this, and with which key.
func (c ManagingCaller) Fields(f map[string]any) map[string]any {
	f["app"], f["via"], f["with_kid"] = string(c.App), "app", c.Kid
	return f
}

// StoppedSince is the detail of a conflict: the app or the workspace was stopped after the work began, and may be used again.
const StoppedSince = "stopped_since"

// NarrowedSince is the detail of a conflict: something was taken out of the app's ceiling after the call was decided.
const NarrowedSince = "ceiling_narrowed_since"

// ManagedSide is what the workspace's side says, read with the token's families.
type ManagedSide struct {
	App     AppID
	History string
	Kid     string // the act key the first family was issued with
	NoUser  bool   // the root user was removed
	NoToken bool   // kelso's own work: there is no key and no user to ask about
}

// agrees reports that both sides name the same app and are of the same history, or that neither names one in a workspace that
// is being deleted.
func (s Standing) agrees(w ManagedSide) bool {
	if s.App == "" && s.Deleting {
		return w.App == ""
	}
	return s.App != "" && s.App == w.App && s.History != "" && s.History == w.History
}

// ordinary reports that no app runs the workspace, by both sides.
func (s Standing) ordinary(w ManagedSide) bool { return s.App == "" && s.Refusal == nil && w.App == "" }

// CheckRenewal is Check for renewing an item kelso keeps at a service: it goes on while the workspace rests, since a scheduled
// draft that isn't moved on posts by itself (37 Background work while suspended). It doesn't go by the refusal that Check would
// show, because that one names a stop before it says that the sides disagree or that the workspace is gone.
func (s Standing) CheckRenewal(w ManagedSide) *kelso.Error {
	switch {
	case s.ordinary(w):
		return nil
	case !s.agrees(w): // also when a side couldn't be read
		return CheckUnavailable(nil)
	case s.Refusal == nil || s.ComesBack:
		return nil
	}
	return s.Refusal
}

// CheckEnding is Check for ending an item kelso keeps at a service. While the workspace rests that waits, also in a deletion
// that can still be taken back. Once that is final the workspace loses its credentials next, and what isn't ended before acts by
// itself. So then it goes on, whoever stopped the app or suspended the workspace before (37 Background work while suspended).
func (s Standing) CheckEnding(w ManagedSide) *kelso.Error {
	if s.Final && s.agrees(w) {
		return nil
	}
	_, refusal := s.Check(w)
	return refusal
}

// Check joins both sides (37 The order of the checks). revoked: the key the token depends on is retired. A refusal is told
// only to a caller that proved the token is theirs.
func (s Standing) Check(w ManagedSide) (revoked bool, refusal *kelso.Error) {
	if s.ordinary(w) {
		return false, nil
	}
	// A row lost on one side makes no ordinary workspace of a managed one, and after a restore of one side alone nothing it
	// says of the other holds.
	agree := s.agrees(w)
	switch {
	case !agree && s.Refusal != nil && s.Refusal.Code == problem.AppStopped: // a stop that was read holds all the same
		return false, s.Refusal
	case s.Refusal != nil && s.Refusal.Code == problem.CheckUnavailable:
		return false, s.Refusal
	case !agree:
		return false, CheckUnavailable(nil)
	case s.App != "" && !w.NoToken && !slices.Contains(s.ActKids, w.Kid):
		return true, nil
	case s.Refusal != nil:
		return false, s.Refusal
	case !w.NoUser:
		return false, nil
	}
	return false, &kelso.Error{Code: problem.UserUnknown, History: s.History}
}

// Fault is the answer when the workspace's side couldn't be read: err itself where no app runs the workspace. proven: the
// caller proved the token is theirs.
func (s Standing) Fault(err error, proven bool) error {
	if err == nil || s.App == "" && s.Refusal == nil || kelso.CodeOf(err) != problem.Internal {
		return err
	}
	if proven && s.Refusal != nil && s.Refusal.Code == problem.AppStopped {
		return s.Refusal
	}
	return CheckUnavailable(err)
}

// HostAppText is what people of a managed workspace are told when its OAuth app is missing, or refused by the service. The app
// is the business of its broker pool's host (37 OAuth apps).
const HostAppText = "The host of this workspace's broker pool has no OAuth app that this workspace may use here, or the service doesn't accept it. " +
	"Only the host can change that."
