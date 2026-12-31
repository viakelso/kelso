package removal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// Audit events, of kind admin. EventBegun and EventRestored are also in the home workspace's log, EventTakenOver only there.
const (
	EventBegun     = "workspace.deletion_began"      // asked_by, restorable_until; at home also workspace
	EventTakenOver = "workspace.deletion_taken_over" // workspace, asked_by: the operator ordered an app's deletion too
	EventStopped   = "workspace.connections_stopped" // connections, open_calls, oldest_open_call
	EventRestored  = "workspace.restored"            // nothing; at home by and workspace
)

const (
	// Grace is how long a workspace can be restored.
	Grace = 7 * 24 * time.Hour
	// logStays is how long the audit log stays after a deletion began. It is less than the shortest time for which an operator
	// can have the content of entries kept (audit.MinRetentionDays), because a sealed log isn't pruned any more, and nothing
	// can take a single content out of it yet.
	logStays = 7 * 24 * time.Hour
	// settleTime is how long calls that run when a deletion begins may go on before their connections are stopped.
	settleTime = 10 * time.Minute
	// draftTime is how long the ending of drafts is tried at least. It goes on as long as the workspace can be restored: a
	// broker that is away may come back.
	draftTime = time.Hour
)

// Order asks for the deletion of a workspace.
type Order struct {
	Workspace core.WorkspaceID
	By        string // the managing app's id, the person's, or the operator's name
	NoGrace   bool   // the workspace can't be restored; only for one that an app runs
}

// Begin begins the deletion of a workspace: from here on nothing may be used there but the ending of drafts. Ordered again, it
// carries on with the running one; that never gives it a new grace period, but NoGrace ends the one it has, unless an app asks
// for it and the operator ordered the deletion too. A restore that isn't finished is finished first. The deletion has begun
// when the answer is nil, and Round finishes whatever of it fails here.
func (r *Remover) Begin(ctx context.Context, o Order) error {
	was, err := r.cfg.Identity.Removing(ctx, o.Workspace)
	if err != nil {
		return fmt.Errorf("removal: %w", err)
	}
	asApp, err := standing(was, o.By)
	if err != nil {
		return err
	}
	if was.AppID == "" && o.NoGrace {
		return kelso.New(problem.InvalidInput, "only a workspace that an app runs can be deleted without a grace period")
	}
	if was.Reopening {
		if err := r.carryOn(ctx, o.Workspace, r.reopen); err != nil {
			return fmt.Errorf("removal: finishing the restore before this deletion: %w", err)
		}
	}
	grace, gen := Grace, was.Generation
	if o.NoGrace {
		grace = 0
	}
	running := was.State != "open"
	if !running {
		gen++
	}
	defer r.cfg.Wake() // also when a step fails after the order was written down
	if !running || o.NoGrace && was.Restorable {
		fields := map[string]any{"asked_by": o.By}
		if grace > 0 {
			fields["restorable_until"] = time.Now().Add(grace).UTC().Format(time.RFC3339)
		}
		e, err := r.homeEntry(o.Workspace, EventBegun, fields)
		if err != nil {
			return err
		}
		if err := r.cfg.Identity.BeginRemoval(ctx, o.Workspace, gen, grace, logStays, o.By, e); errors.Is(err, store.ErrOperatorsDeletion) {
			return &kelso.Error{Code: problem.WorkspaceDeleting, Detail: "by_operator"}
		} else if err != nil {
			return fmt.Errorf("removal: %w", err)
		}
	}
	// The order stands. An operator's makes the deletion theirs, so that has to be known before the answer.
	e, err := r.homeEntry(o.Workspace, EventTakenOver, map[string]any{"asked_by": o.By})
	if err != nil {
		return err
	}
	if err := r.cfg.Identity.MarkDeleting(ctx, o.Workspace, gen, !asApp, e); err != nil {
		return fmt.Errorf("removal: %w", err)
	}
	if err := r.carryOn(ctx, o.Workspace, r.closeAndStop); err != nil {
		r.cfg.Log.ErrorContext(ctx, "a workspace's deletion has begun, and its job goes on with what failed", "workspace", string(o.Workspace), "err", err.Error())
	}
	return nil
}

// Restore takes back a deletion whose grace period runs. by is as Order.By; an app restores only what no operator deleted.
// What the deletion ended stays so: people sign in again, and connections are made anew. The workspace is restored when the
// answer is nil, and Round finishes whatever of it fails here.
func (r *Remover) Restore(ctx context.Context, wsp core.WorkspaceID, by string) error {
	was, err := r.cfg.Identity.Removing(ctx, wsp)
	if err != nil {
		return fmt.Errorf("removal: %w", err)
	}
	asApp, err := standing(was, by)
	switch {
	case err != nil:
		return err
	case was.State == "open":
		return kelso.New(problem.Conflict, "the workspace isn't being deleted")
	case !was.Restorable:
		return tooLate(was)
	}
	defer r.cfg.Wake()
	e, err := r.homeEntry(wsp, EventRestored, map[string]any{"by": by})
	if err != nil {
		return err
	}
	err = r.cfg.Identity.UndoRemoval(ctx, wsp, was.Generation+1, asApp, e)
	if errors.Is(err, store.ErrOperatorsDeletion) {
		return &kelso.Error{Code: problem.WorkspaceDeleting, Detail: "by_operator"}
	}
	if err != nil {
		if now, nerr := r.cfg.Identity.Removing(ctx, wsp); nerr == nil && now.State != "open" && !now.Restorable { // it ended meanwhile
			return tooLate(now)
		}
		return fmt.Errorf("removal: %w", err)
	}
	if err := r.carryOn(ctx, wsp, r.reopen); err != nil {
		r.cfg.Log.ErrorContext(ctx, "a workspace is restored, and its job goes on with what failed", "workspace", string(wsp), "err", err.Error())
	}
	return nil
}

// tooLate is the refusal of a restore after the grace period.
func tooLate(is store.RemovalStanding) error {
	e := &kelso.Error{Code: problem.WorkspaceDeleting, Final: true}
	if is.AppID != "" {
		if e.Detail = "by_app"; is.ByOperator {
			e.Detail = "by_operator"
		}
	}
	return e
}

// standing refuses who may not order anything here, and says whether by is the app that runs the workspace.
func standing(was store.RemovalStanding, by string) (asApp bool, err error) {
	switch {
	case by == "":
		return false, errors.New("removal: nobody is named who orders it")
	case strings.HasPrefix(by, string(ids.PrefixApp)) && by != was.AppID:
		return false, kelso.New(problem.NotFound, "workspace")
	case was.State == "sealed" || was.ManagedState == "deleted":
		return false, &kelso.Error{Code: problem.WorkspaceDeleted}
	}
	return by == was.AppID, nil
}

// carryOn runs a step on the record as it is now. The caller may be gone: the order stands.
func (r *Remover) carryOn(ctx context.Context, wsp core.WorkspaceID, step func(context.Context, core.WorkspaceID, store.Removal) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	list, err := r.cfg.Identity.Removals(ctx)
	if err != nil {
		return err
	}
	for _, d := range list {
		if d.WorkspaceID == string(wsp) {
			return step(ctx, wsp, d)
		}
	}
	return nil
}

// closeAndStop closes the workspace on its own side too, and ends everything that could ask for a call: tokens, sign-ins and
// approvals. Watches end with the tokens of their owners (events.Watches.Enforce). Connections stay until the calls that run
// have ended (settle).
func (r *Remover) closeAndStop(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	grace, stays := max(0, d.RowsAfter.Sub(d.Now)), max(0, d.LogAfter.Sub(d.Now))
	if d.Stopped {
		if grace > 0 {
			return nil
		}
		return r.cfg.Store.CloseWorkspace(ctx, wsp, d.Generation, 0, stays) // the rest of the grace period may have been skipped
	}
	if err := r.cfg.Identity.MarkDeleting(ctx, wsp, d.Generation, false, store.HomeEntry{}); err != nil {
		return err
	}
	err := r.cfg.Store.CloseWorkspace(ctx, wsp, d.Generation, grace, stays)
	if err != nil && d.Generation > 2 { // the restore before this deletion didn't get as far as this side
		if r.cfg.Store.ReopenWorkspace(ctx, wsp, d.Generation-1) == nil {
			err = r.cfg.Store.CloseWorkspace(ctx, wsp, d.Generation, grace, stays)
		}
	}
	if err != nil {
		return err
	}
	now := time.Now()
	var pending []string
	if err := r.closed(ctx, wsp, d, func(q *store.Queries) error {
		families, err := q.RemovalRevokeFamilies(ctx, now, string(wsp))
		if err != nil {
			return err
		}
		if _, err := q.RemovalRevokePATs(ctx, now, string(wsp)); err != nil {
			return err
		}
		// Only these are cancelled: when that runs, the workspace may be restored and have new ones.
		if pending, err = q.ApprovalPendingIDs(ctx, string(wsp)); err != nil {
			return err
		}
		fields := map[string]any{"asked_by": d.AskedBy, "families_revoked": families}
		if grace > 0 {
			fields["restorable_until"] = d.RowsAfter.UTC().Format(time.RFC3339)
		}
		return r.append(ctx, q, wsp, EventBegun, fields)
	}); err != nil {
		return err
	}
	if err := r.endSignIns(ctx, wsp, d); err != nil {
		return err
	}
	if err := r.cfg.Withdraw(ctx, wsp, pending); err != nil {
		return fmt.Errorf("withdrawing approvals: %w", err)
	}
	return r.cfg.Identity.StepRemoval(ctx, wsp, d.Generation, store.StepStopped)
}

// endSignIns ends every sign-in to the workspace, only while that is closed for this deletion, as closed does on the other side.
func (r *Remover) endSignIns(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	return r.cfg.Identity.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		if err := q.RemovalHold(ctx, string(wsp)); err != nil {
			return err
		}
		if is, err := q.RemovalClosedAt(ctx, string(wsp), d.Generation); err != nil {
			return err
		} else if !is {
			return errNotClosed
		}
		_, err := q.EndWorkspaceGrants(ctx, time.Now(), string(wsp))
		return err
	})
}

// settle waits until the calls that ran when the deletion began have ended, and then stops the connections. A call that makes
// a draft records it before it asks the service, so whatever can still appear there has its record. A call that doesn't end is
// named, and holds the deletion up no longer: the seal waits for it (kelso_seal).
func (r *Remover) settle(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	left := d.ClosedAt.Add(settleTime).Sub(d.Now)
	now := time.Now()
	waiting := false
	if err := r.closed(ctx, wsp, d, func(q *store.Queries) error {
		open, err := q.CallStartOldest(ctx, string(wsp))
		if err != nil {
			return err
		}
		if waiting = len(open) > 0 && left > 0; waiting {
			return nil
		}
		stopped, err := q.RemovalStopConnections(ctx, now, string(wsp))
		if err != nil {
			return err
		}
		if err := keeper.MarkEnding(ctx, q, wsp, stopped, now); err != nil {
			return err
		}
		fields := map[string]any{"connections": stopped, "open_calls": 0}
		if len(open) > 0 {
			c := open[0]
			fields["open_calls"] = c.Open
			fields["oldest_open_call"] = map[string]any{"call": c.CallID, "op": c.Op, "connection": c.ConnectionID, "gateway": c.Executor}
			r.cfg.Log.WarnContext(ctx, "workspace deletion goes on although calls haven't ended", "workspace", string(wsp), "open", c.Open,
				"oldest", c.CallID, "op", c.Op, "connection", c.ConnectionID, "gateway", c.Executor)
		}
		return r.append(ctx, q, wsp, EventStopped, fields)
	}); err != nil {
		return err
	}
	if waiting {
		return waits{min(left, time.Second)}
	}
	return r.cfg.Identity.StepRemoval(ctx, wsp, d.Generation, store.StepSettled)
}

// drafts ends what kelso keeps at services, with the credentials that made it. What can't be ended is tried as long as the
// workspace can be restored, then given up and named, so that it doesn't hold the deletion up for good.
func (r *Remover) drafts(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	until := d.ClosedAt.Add(draftTime)
	if d.RowsAfter.After(until) {
		until = d.RowsAfter
	}
	left := until.Sub(d.Now)
	open, err := r.cfg.Drafts(ctx, wsp, left <= 0)
	if err != nil {
		return err
	}
	if open > 0 {
		if left <= 0 {
			left = time.Minute
		}
		return waits{min(left, time.Minute)}
	}
	return r.cfg.Identity.StepRemoval(ctx, wsp, d.Generation, store.StepDrafts)
}

// reopen finishes a restore. The identity side comes first (store.ReopenWorkspace), and has.
func (r *Remover) reopen(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	if d.State != "open" { // deleted again meanwhile: opened at that deletion's number, this side could never be closed for it
		return errors.New("the workspace is being deleted again")
	}
	if err := r.cfg.Identity.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		if err := q.RemovalHold(ctx, string(wsp)); err != nil {
			return err
		}
		_, err := q.ManagedRestored(ctx, string(wsp), d.Generation)
		return err
	}); err != nil {
		return err
	}
	if err := r.cfg.Store.ReopenWorkspace(ctx, wsp, d.Generation); err != nil {
		// The deletion may not have got as far as this side. It gets the mark now, and this restore lifts it: then a step of that
		// deletion that is still on its way is refused by its number.
		if cerr := r.cfg.Store.CloseWorkspace(ctx, wsp, d.Generation-1, Grace, logStays); cerr != nil {
			return errors.Join(err, cerr)
		}
		if err := r.cfg.Store.ReopenWorkspace(ctx, wsp, d.Generation); err != nil {
			return err
		}
	}
	if err := r.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		return r.append(ctx, q, wsp, EventRestored, nil)
	}); err != nil {
		return err
	}
	return r.cfg.Identity.StepRemoval(ctx, wsp, d.Generation, store.StepReopened)
}

// errNotClosed is that the workspace was restored since the step read of the deletion.
var errNotClosed = errors.New("the workspace isn't closed for this deletion")

// closed runs fn in a transaction on the workspace's own side, only while that is closed for this deletion: d can be from before
// a restore, which nothing of the deletion may reach.
func (r *Remover) closed(ctx context.Context, wsp core.WorkspaceID, d store.Removal, fn func(q *store.Queries) error) error {
	return r.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := q.FenceHold(ctx, string(wsp)); err != nil {
			return err
		}
		if is, err := q.FenceClosedAt(ctx, string(wsp), d.Generation); err != nil {
			return err
		} else if !is {
			return errNotClosed
		}
		return fn(q)
	})
}

// append writes an entry into the workspace's own log.
func (r *Remover) append(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, event string, fields map[string]any) error {
	return r.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Time: time.Now().UTC(), Kind: core.AuditAdmin, Event: event, Fields: fields})
}

// homeEntry is an entry about the workspace for the home workspace's log.
func (r *Remover) homeEntry(wsp core.WorkspaceID, event string, fields map[string]any) (store.HomeEntry, error) {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["workspace"] = string(wsp)
	raw, err := json.Marshal(core.AuditEntry{Workspace: r.cfg.Home, Time: time.Now().UTC(), Kind: core.AuditAdmin, Event: event, Fields: fields})
	return store.HomeEntry{Home: r.cfg.Home, Entry: raw}, err
}
