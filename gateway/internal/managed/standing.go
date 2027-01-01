package managed

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// standingTimeout bounds the identity side's read: a database that hangs must not hold a request.
const standingTimeout = 5 * time.Second

// ErrHistory is a database whose history isn't the one the gateway started with, or differs between its two sides: a backup
// was restored and given a new one. Nothing may be answered from it until that is so on both sides and the gateway started again.
var ErrHistory = errors.New("managed: the two sides of the database have different histories, or another one than at the start: " +
	"a backup was restored on one side, or while the gateway ran")

// Standings implements core.ManagedStandings.
type Standings struct {
	st      *store.Store
	idn     *store.Identity
	home    core.WorkspaceID
	history string
	clock   core.Clock

	mu      sync.Mutex
	changes map[core.WorkspaceID][2]int64 // as Changed last saw them
}

// NewStandings reads the database's history, on both sides, and remembers it. It fails with ErrHistory when they differ.
func NewStandings(ctx context.Context, st *store.Store, idn *store.Identity, home core.WorkspaceID, clock core.Clock) (*Standings, error) {
	if clock == nil {
		clock = core.SystemClock{}
	}
	s := &Standings{st: st, idn: idn, home: home, clock: clock}
	a, b, err := s.histories(ctx)
	if err != nil {
		return nil, err
	}
	if a == "" || a != b {
		return nil, ErrHistory
	}
	s.history = a
	s.changes, err = s.lastChanges(ctx)
	return s, err
}

// Changed returns the workspaces among all whose state or whose app was changed since the last call, or since s was made: a
// stop, a suspension, another ceiling, and their end.
func (s *Standings) Changed(ctx context.Context, all []core.WorkspaceID) ([]core.WorkspaceID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, err := s.lastChanges(ctx)
	if err != nil {
		return nil, err
	}
	var out []core.WorkspaceID
	for _, wsp := range all {
		if at, ok := now[wsp]; ok && at != s.changes[wsp] {
			out = append(out, wsp)
		}
	}
	s.changes = now
	return out, nil
}

func (s *Standings) lastChanges(ctx context.Context) (map[core.WorkspaceID][2]int64, error) {
	out := map[core.WorkspaceID][2]int64{}
	err := s.idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		rows, err := q.ManagedChanges(ctx)
		for _, r := range rows {
			out[core.WorkspaceID(r.WorkspaceID)] = [2]int64{r.WorkspaceChanged.UnixMicro(), r.AppChanged.UnixMicro()}
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("managed: changes: %w", err)
	}
	return out, nil
}

func (s *Standings) histories(ctx context.Context) (workspace, identity string, err error) {
	if err = s.st.WithWorkspace(ctx, s.home, func(q *store.Queries) error {
		r, err := q.GetManagedSide(ctx, string(s.home))
		workspace = r.History
		return err
	}); err != nil {
		return "", "", fmt.Errorf("managed: history: %w", err)
	}
	if err = s.idn.WithIdentity(ctx, func(q *identitydb.Queries) (err error) {
		identity, err = q.GetIdentityHistory(ctx)
		return err
	}); err != nil {
		return "", "", fmt.Errorf("managed: history: %w", err)
	}
	return workspace, identity, nil
}

// SameHistory fails with ErrHistory once either side has another history than at the start.
func (s *Standings) SameHistory(ctx context.Context) error {
	a, b, err := s.histories(ctx)
	if err == nil && (a != s.history || b != s.history) {
		return ErrHistory
	}
	return err
}

// Standing implements core.ManagedStandings.
func (s *Standings) Standing(ctx context.Context, wsp core.WorkspaceID) core.Standing {
	if wsp == s.home {
		return core.Standing{}
	}
	ctx, cancel := context.WithTimeout(ctx, standingTimeout)
	defer cancel()
	var r identitydb.GetManagedStandingRow
	if err := s.idn.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) (err error) {
		r, err = q.GetManagedStanding(ctx, string(wsp))
		return err
	}); err != nil {
		return core.Standing{Refusal: core.CheckUnavailable(err)}
	}
	out := core.Standing{App: core.AppID(r.AppID), Epoch: r.Epoch, Narrowings: r.Narrowings, ActKids: r.ActKids, History: r.History, Automation: core.AppAutomation(r.Automation), MintTaintFloor: core.Taint(r.MintTaintFloor)}
	out.ComesBack = r.History == s.history && (r.State == "active" || r.State == "deleting" && !r.Final)
	out.Deleting = r.History == s.history && r.State == "deleting"
	out.Final = out.Deleting && r.Final
	if r.AppID != "" {
		out.Ceiling = &core.AppCeiling{Scopes: r.Scopes, Connectors: r.Connectors, Operations: r.Operations, RawHTTP: r.RawHttp,
			RawGraphQL: r.RawGraphql, MCPTools: r.McpTools, SteeringOff: r.Steering == "off", Read: core.Outcome(r.LoosestRead),
			Write: core.Outcome(r.LoosestWrite), Outward: core.Outcome(r.LoosestOutward), HighRisk: core.Outcome(r.LoosestHighRisk)}
	}
	switch {
	case r.AppID == "" && r.Removing:
		return core.Standing{Refusal: &kelso.Error{Code: problem.WorkspaceDeleting, Final: r.Final}, ComesBack: !r.Final, Deleting: true, Final: r.Final}
	case r.AppID == "":
		return core.Standing{}
	case r.AppStatus != "active":
		out.Refusal = kelso.New(problem.AppStopped, "")
	case r.History != s.history:
		out.Refusal = core.CheckUnavailable(ErrHistory)
	default:
		out.Refusal = s.stateRefusal(r)
	}
	return out
}

// forGood is what a caller is told: that the time to undo a deletion is over. What is ended or renewed goes by the record alone.
func (s *Standings) forGood(r identitydb.GetManagedStandingRow) bool {
	return r.RestorableUntil == nil || !s.clock.Now().Before(*r.RestorableUntil)
}

func (s *Standings) stateRefusal(r identitydb.GetManagedStandingRow) *kelso.Error {
	switch {
	case r.State == "creating":
		return kelso.New(problem.WorkspaceCreating, "")
	case r.State == "deleting":
		return &kelso.Error{Code: problem.WorkspaceDeleting, Detail: r.DeletedBy, Final: s.forGood(r)}
	case r.State == "deleted":
		return &kelso.Error{Code: problem.WorkspaceDeleted, History: r.History}
	case r.State != "active" || r.Removing: // a deletion that has its record, and not yet its state
		return core.CheckUnavailable(nil)
	case r.SuspendedByOperator: // also when both did
		return kelso.New(problem.WorkspaceSuspended, "by_operator")
	case r.SuspendedByApp:
		return kelso.New(problem.WorkspaceSuspended, "by_app")
	}
	return nil
}

// MayUse implements core.MayUse for kelso's own background work, which has no token: the app and the workspace alone are asked.
func (s *Standings) MayUse(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
	_, may, err := s.InUse(ctx, wsp)
	return may, err
}

// InUse implements core.InUse.
func (s *Standings) InUse(ctx context.Context, wsp core.WorkspaceID) (now core.Begun, may bool, err error) {
	now, refusal, err := s.own(ctx, wsp, func(st core.Standing, w core.ManagedSide) *kelso.Error {
		_, refusal := st.Check(w)
		return refusal
	})
	return now, err == nil && refusal == nil, err
}

// MayEnd implements core.EndCheck: ending what kelso keeps at a service goes on once the workspace's deletion is final.
func (s *Standings) MayEnd(ctx context.Context, wsp core.WorkspaceID) (now core.Begun, waits *kelso.Error, err error) {
	return s.own(ctx, wsp, core.Standing.CheckEnding)
}

// Ceiling implements core.CeilingOf. A workspace whose two sides disagree has no ceiling to go by, which is an error.
func (s *Standings) Ceiling(ctx context.Context, wsp core.WorkspaceID) (*core.AppCeiling, error) {
	var c *core.AppCeiling
	_, _, err := s.own(ctx, wsp, func(st core.Standing, w core.ManagedSide) *kelso.Error {
		c = st.Ceiling
		_, refusal := st.Check(w)
		return refusal
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// MayKeep implements core.MayUse for renewing what kelso keeps at a service, which goes on while the workspace rests.
func (s *Standings) MayKeep(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
	_, refusal, err := s.own(ctx, wsp, core.Standing.CheckRenewal)
	return err == nil && refusal == nil, err
}

// own is the live check for kelso's own work. What can't be read is an error.
func (s *Standings) own(ctx context.Context, wsp core.WorkspaceID, check func(core.Standing, core.ManagedSide) *kelso.Error) (now core.Begun, refusal *kelso.Error, err error) {
	if wsp == s.home {
		return core.Begun{}, nil, nil
	}
	st := s.Standing(ctx, wsp)
	side := core.ManagedSide{NoToken: true}
	if err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		r, err := q.GetManagedSide(ctx, string(wsp))
		side.App, side.History = core.AppID(r.Manager), r.History
		return err
	}); err != nil {
		return core.Begun{}, nil, err
	}
	if refusal = check(st, side); refusal != nil && refusal.Code == problem.CheckUnavailable {
		return core.Begun{}, nil, refusal
	}
	return core.Begun{Stops: st.Epoch, Narrowings: st.Narrowings}, refusal, nil
}
