package removal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/store"
)

// Audit events, of kind admin. EventBegun and EventRestored are also in the home workspace's log, EventTakenOver only there.
const (
	EventBegun     = "workspace.deletion_began"      // asked_by, restorable_until; at home also workspace, and with_kid for an app
	EventTakenOver = "workspace.deletion_taken_over" // workspace, asked_by: the operator ordered an app's deletion too
	EventStopped   = "workspace.connections_stopped" // connections, open_calls, oldest_open_call; once more for those that browsers needed
	EventRestored  = "workspace.restored"            // nothing; at home by, workspace, and with_kid for an app
)

const (
	// Grace is how long a workspace can be restored.
	Grace = 7 * 24 * time.Hour
	// logStays is how long the audit log stays after a deletion began. It is less than the shortest time for which an operator
	// can have the content of entries kept (audit.MinRetentionDays), because a sealed log isn't pruned any more, and nothing
	// can take a single content out of it yet.
	logStays = 7 * 24 * time.Hour
	// settleTime is how long calls that still run after the grace period may go on before their connections are stopped: with
	// no grace period those from before the deletion, else the renewals of drafts.
	settleTime = 10 * time.Minute
	// draftTime is how long after the grace period the ending of drafts is tried: a broker that is away may come back.
	draftTime = 24 * time.Hour
	// itemsPerEntry is how many drafts one entry names.
	itemsPerEntry = 100
)

// Order asks for the deletion of a workspace.
type Order struct {
	Workspace core.WorkspaceID
	By        string // the managing app's id, the person's, or the operator's name
	Kid       string // the key with which an app orders it; without one that stands no app's order is recorded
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
		var as *store.AppOrder
		if asApp {
			as, fields["with_kid"] = &store.AppOrder{App: o.By, Kid: o.Kid, NoGrace: o.NoGrace}, o.Kid
		}
		if grace > 0 {
			fields["restorable_until"] = time.Now().Add(grace).UTC().Format(time.RFC3339)
		}
		e, err := r.homeEntry(o.Workspace, EventBegun, fields)
		if err != nil {
			return err
		}
		if err := r.cfg.Identity.BeginRemoval(ctx, o.Workspace, gen, grace, logStays, o.By, as, e); err != nil {
			return refusal(err)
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
// Connections and drafts go on as they were. Tokens, sign-ins, approvals and watches that the deletion ended or paused stay
// so. kid is as Order.Kid. The workspace is restored when the answer is nil, and Round finishes whatever of it fails here.
func (r *Remover) Restore(ctx context.Context, wsp core.WorkspaceID, by, kid string) error {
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
	// What the deletion ends must not come back, also when it was ordered a moment ago or its gateway died: once it is taken back
	// its number is over, and no step of it could end that any more.
	if err := r.carryOn(ctx, wsp, func(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
		if d.State != "closed" || d.Stopped {
			return nil
		}
		return r.closeAndStop(ctx, wsp, d)
	}); err != nil {
		return fmt.Errorf("removal: ending what the deletion ends, before the restore: %w", err)
	}
	fields := map[string]any{"by": by}
	var as *store.AppOrder
	if asApp {
		as, fields["with_kid"] = &store.AppOrder{App: by, Kid: kid}, kid
	}
	e, err := r.homeEntry(wsp, EventRestored, fields)
	if err != nil {
		return err
	}
	err = r.cfg.Identity.UndoRemoval(ctx, wsp, was.Generation+1, as, e)
	if err != nil {
		if now, nerr := r.cfg.Identity.Removing(ctx, wsp); nerr == nil && now.State != "open" && !now.Restorable { // it ended meanwhile
			return tooLate(now)
		}
		return refusal(err)
	}
	if err := r.carryOn(ctx, wsp, r.reopen); err != nil {
		r.cfg.Log.ErrorContext(ctx, "a workspace is restored, and its job goes on with what failed", "workspace", string(wsp), "err", err.Error())
	}
	return nil
}

// refusal is the answer to an order that wasn't recorded.
func refusal(err error) error {
	switch {
	case errors.Is(err, store.ErrOperatorsDeletion):
		return &kelso.Error{Code: problem.WorkspaceDeleting, Detail: "by_operator"}
	case errors.Is(err, store.ErrAppKey):
		return kelso.New(problem.Unauthenticated, "")
	case errors.Is(err, store.ErrAppStopped):
		return kelso.New(problem.AppStopped, "")
	case errors.Is(err, store.ErrAppNeedGrace):
		return kelso.New(problem.CeilingDenied, "grace")
	}
	return fmt.Errorf("removal: %w", err)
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
// approvals. Watches pause because the workspace is closed (events.Watches.Enforce). Connections and drafts stay as they are,
// for a restore.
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
	if err := r.cfg.Identity.EndSignIns(ctx, wsp, d.Generation); err != nil {
		return err
	}
	if err := r.cfg.Withdraw(ctx, wsp, pending); err != nil {
		return fmt.Errorf("withdrawing approvals: %w", err)
	}
	return r.cfg.Identity.StepRemoval(ctx, wsp, d.Generation, store.StepStopped)
}

// settle waits until the calls that still run after the grace period have ended, and then stops the connections. A call that makes
// a draft records it before it asks the service, so whatever can still appear there has its record. A call that doesn't end is
// named, and holds the deletion up no longer: the seal waits for it (kelso_seal).
func (r *Remover) settle(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	left := d.RowsAfter.Add(settleTime).Sub(d.Now)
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
		stopped, _, err := r.stopConnections(ctx, q, wsp, now)
		if err != nil {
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

// stopConnections stops every connection for good but those of browser providers with a browser that runs or may still run: it
// can be ended only through them. browsers are these.
func (r *Remover) stopConnections(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, now time.Time) (stopped []string, browsers []store.RemovalBrowsersRow, err error) {
	if browsers, err = q.RemovalBrowsers(ctx, string(wsp)); err != nil {
		return nil, nil, err
	}
	needed := make([]string, 0, len(browsers))
	for _, b := range browsers {
		needed = append(needed, b.ProviderID)
	}
	if stopped, err = q.RemovalStopConnections(ctx, now, string(wsp), needed); err != nil {
		return nil, nil, err
	}
	return stopped, browsers, keeper.MarkEnding(ctx, q, wsp, stopped, now)
}

// browsers waits until no browser at a provider runs or may still run, and stops the connections that were left for them. It is
// asked anew before each step that takes a credential away: a browser that was lost can be found late, and without the
// provider's key nothing ends it. No time limit helps here, but an operator can say that a browser is gone
// (browsers.Service.SayGone).
func (r *Remover) browsers(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	var open []store.RemovalBrowsersRow
	if err := r.closed(ctx, wsp, d, func(q *store.Queries) error {
		stopped, left, err := r.stopConnections(ctx, q, wsp, time.Now())
		if open = left; err != nil || len(stopped) == 0 {
			return err
		}
		return r.append(ctx, q, wsp, EventStopped, map[string]any{"connections": stopped})
	}); err != nil || len(open) == 0 {
		return err
	}
	if left := d.RowsAfter.Add(draftTime).Sub(d.Now); left > 0 {
		return waits{min(left, time.Minute)}
	}
	return fmt.Errorf("%d run or may still run, the oldest is %s at the provider %s; they have to end first, or an operator says that they are gone",
		len(open), open[0].ID, open[0].ProviderID)
}

// drafts ends what kelso keeps at services, with the credentials that made it. What can't be ended is tried for
// draftTime, then given up, so that it doesn't hold the deletion up for good. The home workspace's log names it: the
// workspace's own goes, and nobody there can be told any more. The record of the deletion has it for the app that manages the workspace.
func (r *Remover) drafts(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	left := d.RowsAfter.Add(draftTime).Sub(d.Now)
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
	var given []core.KeptLeft
	var scheduled core.ScheduledLeft
	if err := r.closed(ctx, wsp, d, func(q *store.Queries) error {
		if given, err = keeper.GivenUp(ctx, q, wsp); err != nil {
			return err
		}
		// Also what an earlier disconnection left, for the app that manages the workspace.
		rows, err := q.ScheduledLeftAfter(ctx, string(wsp), d.ClosedAt, core.MaxScheduledLeft)
		scheduled = core.ScheduledLeft{}
		for _, l := range rows {
			scheduled.Count = int(l.Total)
			scheduled.Items = append(scheduled.Items, core.ScheduledItem{Connection: core.ConnectionID(l.ConnectionID), ActsAt: l.ActsAt})
		}
		return err
	}); err != nil {
		return err
	}
	raw, err := json.Marshal(scheduled.Items)
	if err != nil {
		return err
	}
	var entries []store.HomeEntry
	for some := range slices.Chunk(given, itemsPerEntry) {
		items := make([]map[string]any, len(some))
		for i, l := range some {
			items[i] = map[string]any{"connection": string(l.Connection), "item": l.Item, "code": l.Code}
			if !l.ActsAt.IsZero() {
				items[i]["acts_at"] = l.ActsAt.Format(time.RFC3339)
			}
		}
		e, err := r.homeEntry(wsp, EventDraftsLeft, map[string]any{"items": items})
		if err != nil {
			return err
		}
		entries = append(entries, e)
	}
	return r.cfg.Identity.DraftsEnded(ctx, wsp, d.Generation, scheduled.Count, raw, entries...)
}

// reopen finishes a restore. The identity side comes first (store.ReopenWorkspace), and has.
func (r *Remover) reopen(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	if d.State != "open" { // deleted again meanwhile: opened at that deletion's number, this side could never be closed for it
		return errors.New("the workspace is being deleted again")
	}
	if err := r.cfg.Identity.MarkRestored(ctx, wsp, d.Generation); err != nil {
		return err
	}
	if err := r.cfg.Store.ReopenWorkspace(ctx, wsp, d.Generation); err != nil {
		return err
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
	return homeEntry(r.cfg.Home, wsp, event, fields)
}

func homeEntry(home, wsp core.WorkspaceID, event string, fields map[string]any) (store.HomeEntry, error) {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["workspace"] = string(wsp)
	raw, err := json.Marshal(core.AuditEntry{Workspace: home, Time: time.Now().UTC(), Kind: core.AuditAdmin, Event: event, Fields: fields})
	return store.HomeEntry{Home: home, Entry: raw}, err
}
