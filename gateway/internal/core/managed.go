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

// Standing is the identity side's part of the live check, all of one moment. The zero value is a workspace no app runs.
type Standing struct {
	App AppID // the managing app; "" for none
	// Refusal is why nothing may be used now, by the app's stop or the workspace's state, or check_unavailable.
	Refusal *kelso.Error
	// Epoch counts the stops of the app and of the workspace. What waits carries the one it began under.
	Epoch int64
	// Narrowings counts the changes that took something out of the app's ceiling.
	Narrowings int64
	ActKids    []string // the app's act keys that work
	// History is the database's, by this side, and the one the gateway started with.
	History string
}

// CheckUnavailable is a live check that can't read what it needs, or whose two sides disagree.
func CheckUnavailable(err error) *kelso.Error {
	return &kelso.Error{Code: problem.CheckUnavailable, RetryAfter: CheckRetryAfter, Err: err}
}

// Rests reports a refusal of the live check that lasts for a while: the app is stopped, or the workspace is suspended or can
// still be restored. Nothing is gone, and kelso can tell. Only a renewal of an item kelso keeps goes on then
// (37 Background work while suspended).
func Rests(refusal *kelso.Error) bool {
	switch refusal.Code {
	case problem.AppStopped, problem.WorkspaceSuspended:
		return true
	case problem.WorkspaceDeleting:
		return !refusal.Final
	}
	return false
}

// ManagedSide is what the workspace's side says, read with the token's families.
type ManagedSide struct {
	App     AppID
	History string
	Kid     string // the act key the first family was issued with
	NoUser  bool   // the root user was removed
	NoToken bool   // kelso's own work: there is no key and no user to ask about
}

// Check joins both sides (37 The order of the checks). revoked: the key the token depends on is retired. A refusal is told
// only to a caller that proved the token is theirs.
func (s Standing) Check(w ManagedSide) (revoked bool, refusal *kelso.Error) {
	if s.App == "" && s.Refusal == nil && w.App == "" {
		return false, nil
	}
	// A row lost on one side makes no ordinary workspace of a managed one, and after a restore of one side alone nothing it
	// says of the other holds.
	agree := s.App != "" && s.App == w.App && s.History != "" && s.History == w.History
	switch {
	case !agree && s.Refusal != nil && s.Refusal.Code == problem.AppStopped: // a stop that was read holds all the same
		return false, s.Refusal
	case s.Refusal != nil && s.Refusal.Code == problem.CheckUnavailable:
		return false, s.Refusal
	case !agree:
		return false, CheckUnavailable(nil)
	case !w.NoToken && !slices.Contains(s.ActKids, w.Kid):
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
