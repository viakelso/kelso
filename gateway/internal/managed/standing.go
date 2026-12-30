package managed

import (
	"context"
	"errors"
	"fmt"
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
	return s, nil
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
	out := core.Standing{App: core.AppID(r.AppID), Epoch: r.Epoch, Narrowings: r.Narrowings, ActKids: r.ActKids, History: r.History}
	switch {
	case r.AppID == "":
		return core.Standing{}
	case r.AppStatus == "stopped":
		out.Refusal = kelso.New(problem.AppStopped, "")
	case r.History != s.history:
		out.Refusal = core.CheckUnavailable(ErrHistory)
	case r.AppStatus != "active":
		out.Refusal = core.CheckUnavailable(nil)
	default:
		out.Refusal = s.stateRefusal(r)
	}
	return out
}

func (s *Standings) stateRefusal(r identitydb.GetManagedStandingRow) *kelso.Error {
	switch {
	case r.State == "creating":
		return kelso.New(problem.WorkspaceCreating, "")
	case r.State == "deleting":
		return &kelso.Error{Code: problem.WorkspaceDeleting, Detail: r.DeletedBy,
			Final: r.RestorableUntil == nil || !s.clock.Now().Before(*r.RestorableUntil)}
	case r.State == "deleted":
		return &kelso.Error{Code: problem.WorkspaceDeleted, History: r.History}
	case r.State != "active":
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
	if wsp == s.home {
		return true, nil
	}
	st := s.Standing(ctx, wsp)
	side := core.ManagedSide{NoToken: true}
	if err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		r, err := q.GetManagedSide(ctx, string(wsp))
		side.App, side.History = core.AppID(r.Manager), r.History
		return err
	}); err != nil {
		return false, err
	}
	_, refusal := st.Check(side)
	switch {
	case refusal == nil:
		return true, nil
	case refusal.Code == problem.CheckUnavailable:
		return false, refusal
	}
	return false, nil
}
