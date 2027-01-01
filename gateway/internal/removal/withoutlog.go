package removal

import (
	"context"
	"errors"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// Why an operator can't let a deletion go on without its log.
var (
	ErrNoDeletion = errors.New("the workspace isn't being deleted, or its deletion doesn't need the log any more")
	ErrDecided    = errors.New("that was decided for this deletion already")
)

// GoOnWithoutLog records an operator's decision, by their name by, that the deletion of wsp ends although its audit log can't be
// signed to its end, and returns why it can't. The running gateway's job goes on by itself. It still signs the log if that works
// again, and a restore voids the decision.
func GoOnWithoutLog(ctx context.Context, home core.WorkspaceID, idn *store.Identity, log *audit.Log, wsp core.WorkspaceID, by string) (problem error, err error) {
	all, err := idn.Removals(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range all {
		if d.WorkspaceID != string(wsp) || d.State == "open" || d.LogKeptAt != nil {
			continue
		}
		if d.Unsigned {
			return nil, ErrDecided
		}
		problem, err := log.Problem(ctx, wsp)
		if err != nil {
			return nil, err
		}
		if problem == nil {
			return nil, audit.ErrNoProblem
		}
		from, err := log.UnsignedFrom(ctx, wsp)
		if err != nil {
			return nil, err
		}
		why := audit.ProblemWord(problem)
		e, err := homeEntry(home, wsp, EventLogGivenUp, map[string]any{"by": by, "problem": why, "unsigned_from": from})
		if err != nil {
			return nil, err
		}
		if first, err := idn.UnsignRemoval(ctx, wsp, d.Generation, by, why, from, e); err != nil {
			return nil, err
		} else if !first {
			return nil, ErrDecided
		}
		return problem, nil
	}
	return nil, ErrNoDeletion
}
