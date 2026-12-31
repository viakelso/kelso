package tokens

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// AccessLimits are the limits by which an access ends (05 The clock), each in seconds. 0 is none.
type AccessLimits struct {
	IdleDefault int32 `json:"idle_default_s"` // without use, unless its person chose to keep it
	IdleMax     int32 `json:"idle_max_s"`     // without use, whatever its person chose
	AgeMax      int32 `json:"age_max_s"`      // since it was given, used or not
}

// DefaultAccessLimits are those of a kelso where nobody set any.
var DefaultAccessLimits = AccessLimits{IdleDefault: 30 * 86400}

const (
	minAccessLimit = 24 * time.Hour
	maxAccessLimit = 50 * 365 * 24 * time.Hour // seconds in 32 bits end at 68 years, and the database adds to them
)

// ParseAccessLimit reads one limit: days (90d), a duration (36h), or "never" for none.
func ParseAccessLimit(s string) (int32, error) {
	if s == "never" {
		return 0, nil
	}
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.ParseUint(n, 10, 16)
		if err != nil {
			return 0, errAccessLimit
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, errAccessLimit
		}
	}
	if d < minAccessLimit || d > maxAccessLimit {
		return 0, errAccessLimit
	}
	return int32(d / time.Second), nil
}

var errAccessLimit = errors.New("want days (90d) or a duration (36h) of at least a day and at most 18250 days (50 years), or never")

// limitText says a limit as ParseAccessLimit reads it.
func limitText(s int32) string {
	switch {
	case s == 0:
		return "never"
	case s%86400 == 0:
		return fmt.Sprintf("%dd", s/86400)
	}
	return (time.Duration(s) * time.Second).String()
}

func (l AccessLimits) String() string {
	return fmt.Sprintf("without use %s, at most without use %s, at most in all %s", limitText(l.IdleDefault), limitText(l.IdleMax), limitText(l.AgeMax))
}

// looser is the later of two limits.
func looser(a, b int32) int32 {
	if a == 0 || b == 0 {
		return 0
	}
	return max(a, b)
}

// AccessLimiter reads and changes the limits of a workspace's accesses.
type AccessLimiter struct {
	st    *store.Store
	audit core.AuditLog
	now   func() time.Time
}

// NewAccessLimiter returns one. now is the clock of the audit log and of the time an access is marked with; when an access is over
// is the database's to say.
func NewAccessLimiter(st *store.Store, log core.AuditLog, now func() time.Time) *AccessLimiter {
	return &AccessLimiter{st: st, audit: log, now: now}
}

// LimitsState is what holds in a workspace and what was asked for. Where Asked is stricter it waits for Apply.
type LimitsState struct {
	Holds, Asked AccessLimits
	Ends         int64 // how many accesses the change ended, or would end (WouldEnd)
}

// Waits reports whether a stricter limit waits.
func (s LimitsState) Waits() bool { return s.Holds != s.Asked }

// Ask is the start of a gateway with these limits. If it isn't what was asked for last, whatever is looser holds from now on and
// whatever is stricter waits, so that a slip ends nothing. In a workspace that never had an access all of it holds.
func (a *AccessLimiter) Ask(ctx context.Context, wsp core.WorkspaceID, want AccessLimits) (LimitsState, error) {
	return a.change(ctx, wsp, "gateway start", func(s LimitsState, used bool) (LimitsState, error) {
		s.Asked = want
		s.Holds = AccessLimits{IdleDefault: looser(s.Holds.IdleDefault, want.IdleDefault), IdleMax: looser(s.Holds.IdleMax, want.IdleMax),
			AgeMax: looser(s.Holds.AgeMax, want.AgeMax)}
		if !used {
			s.Holds = want
		}
		return s, nil
	})
}

// Apply makes what was asked for hold, and ends the accesses that are over by it. asked is what the caller was shown: another
// wish since then is refused.
func (a *AccessLimiter) Apply(ctx context.Context, wsp core.WorkspaceID, asked AccessLimits) (LimitsState, error) {
	return a.change(ctx, wsp, "host", func(s LimitsState, _ bool) (LimitsState, error) {
		if s.Asked != asked {
			return s, kelso.New(problem.Conflict, "a gateway started with other limits in the meantime; look at them again")
		}
		s.Holds = s.Asked
		return s, nil
	})
}

// errDryRun takes a change back.
var errDryRun = errors.New("tokens: a dry run")

// Show returns what holds, what was asked for, and how many accesses Apply would end. It is Apply, counted and taken back.
func (a *AccessLimiter) Show(ctx context.Context, wsp core.WorkspaceID) (LimitsState, error) {
	var s LimitsState
	err := a.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		var err error
		if s, _, err = lockLimits(ctx, q, wsp); err != nil || !s.Waits() {
			return err
		}
		before, err := q.CountLivingAccesses(ctx, string(wsp))
		if err != nil {
			return err
		}
		if err := setLimits(ctx, q, wsp, LimitsState{Holds: s.Asked, Asked: s.Asked}); err != nil {
			return err
		}
		after, err := q.CountLivingAccesses(ctx, string(wsp))
		if err != nil {
			return err
		}
		s.Ends = max(before-after, 0)
		return errDryRun
	})
	if err != nil && !errors.Is(err, errDryRun) {
		return LimitsState{}, asKelso(err)
	}
	return s, nil
}

// change sets what next says. In the one transaction that changes the limits it first marks what has ended under the old ones and
// then what has ended under the new, so a looser limit brings nothing back. A use at the same time has an order with that: both take
// the row of the access, and one that is marked records no use.
func (a *AccessLimiter) change(ctx context.Context, wsp core.WorkspaceID, via string,
	next func(s LimitsState, used bool) (LimitsState, error)) (LimitsState, error) {
	var out LimitsState
	err := a.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		cur, used, err := lockLimits(ctx, q, wsp)
		if err != nil {
			return err
		}
		if out, err = next(cur, used); err != nil || out == cur {
			return err
		}
		if out.Holds == cur.Holds {
			return setLimits(ctx, q, wsp, out)
		}
		if _, err := a.markEnded(ctx, q, wsp); err != nil {
			return err
		}
		if err := setLimits(ctx, q, wsp, out); err != nil {
			return err
		}
		if out.Ends, err = a.markEnded(ctx, q, wsp); err != nil {
			return err
		}
		if a.audit == nil {
			return nil
		}
		return a.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAuth, Event: audit.EventSettingsAccessLimitsChanged,
			Time: a.now(), Fields: map[string]any{"from": cur.Holds, "to": out.Holds, "ended": out.Ends, "via": via}})
	})
	if err != nil {
		return LimitsState{}, asKelso(err)
	}
	return out, nil
}

// allowForPause records that kelso runs, and returns how many accesses a pause before it was added to (05 The clock). It comes
// before anything that marks accesses as ended. The lock makes two gateways that start together count the pause once.
func allowForPause(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) (int64, error) {
	if err := q.LockAlive(ctx, string(wsp)); err != nil {
		return 0, err
	}
	n, err := q.AllowForPause(ctx, string(wsp))
	if err != nil {
		return 0, err
	}
	return n, q.RecordAlive(ctx, string(wsp))
}

func lockLimits(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) (s LimitsState, used bool, err error) {
	if _, err := allowForPause(ctx, q, wsp); err != nil {
		return s, false, err
	}
	r, err := q.LockAccessLimits(ctx, string(wsp))
	if err != nil {
		return s, false, err
	}
	s.Holds = AccessLimits{IdleDefault: deref(r.AccessIdleDefaultS), IdleMax: deref(r.AccessIdleMaxS), AgeMax: deref(r.AccessAgeMaxS)}
	s.Asked = DefaultAccessLimits
	if r.AccessLimitsAsked != nil {
		err = json.Unmarshal(r.AccessLimitsAsked, &s.Asked)
	}
	return s, r.Used, err
}

func setLimits(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, s LimitsState) error {
	asked, err := json.Marshal(s.Asked)
	if err != nil {
		return err
	}
	null := func(n int32) *int32 {
		if n == 0 {
			return nil
		}
		return &n
	}
	return q.SetAccessLimits(ctx, store.SetAccessLimitsParams{WorkspaceID: string(wsp), Asked: asked,
		IdleDefaultS: null(s.Holds.IdleDefault), IdleMaxS: null(s.Holds.IdleMax), AgeMaxS: null(s.Holds.AgeMax)})
}

// markEnded marks, in q's transaction, the accesses that are over with all that hangs on them, and returns how many. What was
// exchanged or lent under a living access and wasn't renewed stays as it is: marking it would pause the watches made with it, and
// they are use of that access.
func (a *AccessLimiter) markEnded(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) (n int64, err error) {
	for after := ""; ; {
		ended, err := q.ListEndedAccesses(ctx, string(wsp), after, maxPageSize)
		if err != nil {
			return n, err
		}
		for _, id := range ended {
			marked, err := markEndedAccess(ctx, q, a.audit, wsp, id, a.now())
			if err != nil {
				return n, err
			}
			if marked {
				n++
			}
		}
		if len(ended) < maxPageSize {
			return n, nil
		}
		after = ended[len(ended)-1]
	}
}

// markEndedAccess marks an access that is over, with all that hangs on it and the reason, unless it was used or revoked since.
func markEndedAccess(ctx context.Context, q *store.Queries, log core.AuditLog, wsp ids.WorkspaceID, id string, now time.Time) (bool, error) {
	fixed, err := q.LockEndedAccess(ctx, string(wsp), id)
	if store.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	reason := problem.AuthorizationInactive
	if fixed {
		reason = problem.AuthorizationExpired
	}
	_, err = revokeTreeAt(ctx, q, log, wsp, id, string(reason), now)
	return err == nil, err
}

// revokeTreeAt revokes a family subtree at now, closes the sessions those families created, and writes the audit entry.
func revokeTreeAt(ctx context.Context, q *store.Queries, log core.AuditLog, wsp ids.WorkspaceID, family, reason string, now time.Time) ([]string, error) {
	reason = safeReason(reason)
	revoked, err := q.RevokeTokenFamilyTree(ctx, &now, &reason, string(wsp), family)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return revoked, audit.FamiliesRevoked(ctx, q, log, wsp, now, revoked, reason)
}
