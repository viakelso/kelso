package approvals

import "viakelso.com/kelso/gateway/internal/core"

// transitions is the state machine of 08 State machine. Every status change in this package goes through a
// compare-and-set whose from-set is taken from this table (see from), so a transition the design doesn't draw can't
// happen.
var transitions = map[core.ApprovalStatus][]core.ApprovalStatus{
	core.ApprovalPending:   {core.ApprovalApproved, core.ApprovalDenied, core.ApprovalExpired, core.ApprovalCancelled},
	core.ApprovalApproved:  {core.ApprovalExecuting, core.ApprovalFailed, core.ApprovalExpired, core.ApprovalCancelled},
	core.ApprovalExecuting: {core.ApprovalExecuted, core.ApprovalFailed, core.ApprovalUnknown},
}

// Allowed reports whether the state machine has an edge from → to.
func Allowed(from, to core.ApprovalStatus) bool {
	for _, t := range transitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// Terminal reports whether s is a final status: nothing leaves it, and its sealed input is gone.
func Terminal(s core.ApprovalStatus) bool {
	switch s {
	case core.ApprovalDenied, core.ApprovalExpired, core.ApprovalCancelled, core.ApprovalExecuted,
		core.ApprovalFailed, core.ApprovalUnknown:
		return true
	}
	return false
}

// from returns every status with an edge to to, as the from-set of a compare-and-set.
func from(to core.ApprovalStatus) []string {
	var out []string
	for _, f := range []core.ApprovalStatus{core.ApprovalPending, core.ApprovalApproved, core.ApprovalExecuting} {
		if Allowed(f, to) {
			out = append(out, string(f))
		}
	}
	return out
}

// statuses lists every status, for validating filters.
var statuses = []core.ApprovalStatus{
	core.ApprovalPending, core.ApprovalApproved, core.ApprovalDenied, core.ApprovalExpired, core.ApprovalCancelled,
	core.ApprovalExecuting, core.ApprovalExecuted, core.ApprovalFailed, core.ApprovalUnknown,
}
