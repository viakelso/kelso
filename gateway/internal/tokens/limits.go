package tokens

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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

// WorkspaceLimits are the limits that the admins of a workspace chose for its accesses, each in seconds. 0 is none. The shortest
// of these and the host's holds.
type WorkspaceLimits struct {
	IdleMax int32 `json:"idle_max_s"` // without use, whatever its person chose
	AgeMax  int32 `json:"age_max_s"`  // since it was given, used or not
}

// looserThan reports whether something ends later under l than under o.
func (l WorkspaceLimits) looserThan(o WorkspaceLimits) bool {
	later := func(a, b int32) bool { return a != b && looser(a, b) == a }
	return later(l.IdleMax, o.IdleMax) || later(l.AgeMax, o.AgeMax)
}

// within refuses limits that are no limits of a workspace under the host's. One that stays as it was isn't looked at: the host may
// have become stricter since, and then the host's holds.
func (l WorkspaceLimits) within(host AccessLimits, was WorkspaceLimits) error {
	for _, c := range []struct {
		name           string
		own, was, host int32
	}{{"idle_max_s", l.IdleMax, was.IdleMax, host.IdleMax}, {"age_max_s", l.AgeMax, was.AgeMax, host.AgeMax}} {
		switch {
		case c.own == 0 || c.own == c.was:
		case time.Duration(c.own)*time.Second < minAccessLimit || time.Duration(c.own)*time.Second > maxAccessLimit:
			return kelso.New(problem.InvalidInput, c.name+": at least a day and at most 50 years")
		case c.host != 0 && c.own > c.host:
			return kelso.New(problem.InvalidInput, c.name+": longer than whoever runs this kelso allows, which is "+limitText(c.host))
		}
	}
	return nil
}

// ownLimitNotice is what an access still has when a stricter limit of its workspace would end it sooner: its person gets the notice
// (accessEnd) and can use it, or give it again.
const ownLimitNotice = 7 * 24 * time.Hour

// AccessLimiter reads and changes the limits of a workspace's accesses.
type AccessLimiter struct {
	st    *store.Store
	audit core.AuditLog
	now   func() time.Time
	rule  LimitRule // Under
}

// NewAccessLimiter returns one. now is the clock of the audit log and of the time an access is marked with; when an access is over
// is the database's to say.
func NewAccessLimiter(st *store.Store, log core.AuditLog, now func() time.Time) *AccessLimiter {
	return &AccessLimiter{st: st, audit: log, now: now}
}

// LimitsState is what holds in a workspace and what was asked for. Where Asked is stricter it waits for Apply.
type LimitsState struct {
	Holds, Asked AccessLimits
	Own          WorkspaceLimits
	Ends         int64 // how many accesses the change ended, or would end (WouldEnd)
}

// Waits reports whether a stricter limit waits.
func (s LimitsState) Waits() bool { return s.Holds != s.Asked }

// Ask is the start of a gateway with these limits. If it isn't what was asked for last, whatever is looser holds from now on and
// whatever is stricter waits, so that a slip ends nothing. In a workspace that never had an access all of it holds.
func (a *AccessLimiter) Ask(ctx context.Context, wsp core.WorkspaceID, want AccessLimits) (LimitsState, error) {
	return a.change(ctx, wsp, map[string]any{"via": "gateway start"}, func(s LimitsState, used bool) (LimitsState, error) {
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
	return a.change(ctx, wsp, map[string]any{"via": "host"}, func(s LimitsState, _ bool) (LimitsState, error) {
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

// Reached is whom stricter limits of a workspace reach at once: the accesses that would end within the notice if nobody used them.
type Reached struct {
	Own    []core.EndingAccess // of the person who asks, the nearest end first
	Others map[core.UserID]int // how many devices, agents and apps other members gave such an access to
	// WorkspaceAgents counts the agents of the workspace, which are no member's.
	WorkspaceAgents int
}

// OwnChange is what a change of a workspace's own limits did or, only previewed, would do.
type OwnChange struct {
	LimitsState
	Loosens bool
	Reached Reached
}

// OwnLimits returns what holds in a workspace, its own limits among it.
func (a *AccessLimiter) OwnLimits(ctx context.Context, wsp core.WorkspaceID) (LimitsState, error) {
	var s LimitsState
	err := a.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		s, _, err = lockLimits(ctx, q, wsp)
		return err
	})
	return s, asKelso(err)
}

// PreviewOwnLimits is SetOwnLimits, looked at and taken back.
func (a *AccessLimiter) PreviewOwnLimits(ctx context.Context, p core.Principal, want WorkspaceLimits) (OwnChange, error) {
	return a.setOwn(ctx, p, want, nil, true, true)
}

// SetOwnLimits changes the limits that the workspace of p chose, from was. They hold at once; an access that they would end within
// the notice goes on until that is over, or until the end it had. A looser one needs a step-up
// and, while the two-person rule holds, waits for a second person: then nothing changes and the error is a core.HeldError.
func (a *AccessLimiter) SetOwnLimits(ctx context.Context, p core.Principal, was, want WorkspaceLimits, stepped bool) (OwnChange, error) {
	return a.setOwn(ctx, p, want, &was, stepped, false)
}

func (a *AccessLimiter) setOwn(ctx context.Context, p core.Principal, want WorkspaceLimits, was *WorkspaceLimits, stepped, dry bool) (OwnChange, error) {
	var out OwnChange
	var old WorkspaceLimits
	waits := false
	var reached []store.HoldAccessesOffRow
	err := a.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		var err error
		out.LimitsState, err = a.changeIn(ctx, q, p.Workspace, map[string]any{"via": "workspace", "by": string(p.ID)},
			func(s LimitsState, _ bool) (LimitsState, error) {
				if was != nil && s.Own != *was {
					return s, kelso.New(problem.Conflict, "somebody changed these limits in the meantime; look at them again")
				}
				if err := want.within(s.Holds, s.Own); err != nil {
					return s, err
				}
				if out.Loosens = want.looserThan(s.Own); out.Loosens && !stepped {
					return s, kelso.New(problem.StepUpRequired, "a longer time for accesses, or none, needs step-up")
				}
				if out.Loosens && !dry {
					var err error
					if waits, err = a.mustWait(ctx, q, p.Workspace); err != nil || waits {
						old = s.Own
						return s, err
					}
				}
				s.Own = want
				return s, nil
			}, &reached)
		if err != nil || waits {
			return err
		}
		if out.Reached, err = whomReached(ctx, q, p, reached); err == nil && dry {
			err = errDryRun
		}
		return err
	})
	if err != nil && !errors.Is(err, errDryRun) {
		return OwnChange{}, asKelso(err)
	}
	if waits {
		return OwnChange{}, a.hold(ctx, p, old, want)
	}
	return out, nil
}

// whomReached names the reader's own and counts those of others, whom no list shows to an admin.
func whomReached(ctx context.Context, q *store.Queries, p core.Principal, rows []store.HoldAccessesOffRow) (Reached, error) {
	out := Reached{Others: map[core.UserID]int{}}
	type given struct{ user, holder string } // members connect the same app
	seen := map[given]bool{}
	mine := map[string]bool{}
	me := string(p.Root())
	for _, r := range rows {
		g := given{deref(r.RootPrincipalID), r.Holder}
		switch {
		case g.user == me:
			mine[r.ID] = true
		case seen[g]:
		case core.PrincipalID(g.user).Kind() == ids.KindAgent:
			out.WorkspaceAgents++
		default:
			out.Others[core.UserID(g.user)]++
		}
		seen[g] = true
	}
	living, err := livingAccesses(ctx, q, p.Workspace, me)
	if err != nil {
		return out, err
	}
	names, err := holderNames(ctx, q, p.Workspace, me)
	if err != nil {
		return out, err
	}
	for holder, a := range living {
		if mine[a.row.ID] && a.end.At != nil {
			out.Own = append(out.Own, core.EndingAccess{Holder: holder, Name: names[holder], End: a.end})
		}
	}
	slices.SortFunc(out.Own, func(a, b core.EndingAccess) int {
		return cmp.Or(a.End.At.Compare(*b.End.At), cmp.Compare(a.Holder, b.Holder))
	})
	return out, nil
}

func (a *AccessLimiter) change(ctx context.Context, wsp core.WorkspaceID, fields map[string]any,
	next func(s LimitsState, used bool) (LimitsState, error)) (LimitsState, error) {
	var out LimitsState
	err := a.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		out, err = a.changeIn(ctx, q, wsp, fields, next, nil)
		return err
	})
	if err != nil {
		return LimitsState{}, asKelso(err)
	}
	return out, nil
}

// changeIn sets what next says. In the one transaction that changes the limits it first marks what has ended under the old ones and
// then what has ended under the new, so a looser limit brings nothing back. A use at the same time has an order with that: both take
// the row of the access, and one that is marked records no use. reached gets the accesses that new limits of the workspace itself
// would have ended within the notice.
func (a *AccessLimiter) changeIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, fields map[string]any,
	next func(s LimitsState, used bool) (LimitsState, error), reached *[]store.HoldAccessesOffRow) (LimitsState, error) {
	var out LimitsState
	err := func() error {
		cur, used, err := lockLimits(ctx, q, wsp)
		if err != nil {
			return err
		}
		if out, err = next(cur, used); err != nil || out == cur {
			return err
		}
		if out.Holds == cur.Holds && out.Own == cur.Own {
			return setLimits(ctx, q, wsp, out)
		}
		if _, err := a.markEnded(ctx, q, wsp); err != nil {
			return err
		}
		from, to := any(cur.Holds), any(out.Holds)
		if out.Own != cur.Own {
			from, to = cur.Own, out.Own
			idle, age := orNull(out.Own.IdleMax), orNull(out.Own.AgeMax)
			if *reached, err = q.HoldAccessesOff(ctx, int32(ownLimitNotice/time.Second), string(wsp), idle, age); err != nil {
				return err
			}
			if err := q.SetOwnAccessLimits(ctx, idle, age, string(wsp)); err != nil {
				return err
			}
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
		fields["from"], fields["to"], fields["ended"] = from, to, out.Ends
		return a.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAuth, Event: audit.EventSettingsAccessLimitsChanged,
			Time: a.now(), Fields: fields})
	}()
	return out, err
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
	s.Own = WorkspaceLimits{IdleMax: deref(r.AccessOwnIdleMaxS), AgeMax: deref(r.AccessOwnAgeMaxS)}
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
	return q.SetAccessLimits(ctx, store.SetAccessLimitsParams{WorkspaceID: string(wsp), Asked: asked,
		IdleDefaultS: orNull(s.Holds.IdleDefault), IdleMaxS: orNull(s.Holds.IdleMax), AgeMaxS: orNull(s.Holds.AgeMax)})
}

// orNull is a limit as it is stored.
func orNull(n int32) *int32 {
	if n == 0 {
		return nil
	}
	return &n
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
