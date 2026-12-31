// Package removal deletes workspaces for good (docs/design/11-data-model-and-keys.md, Deletion and crypto-shredding).
//
// It takes a deletion that has begun from the end of its grace period to the last row. The record of the deletion on the
// identity side says which steps are done; the database checks each step for itself and refuses one that comes too early. So
// a round starts wherever the last one ended, in this process or another, and every step can be repeated. Two gateways that
// work on the same workspace only do the same thing twice.
//
// Nothing begins a deletion yet.
package removal

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
)

// Audit events, of kind admin, in the home workspace's log: the workspace's own goes with it.
const (
	EventSealed     = "workspace.sealed"      // workspace, asked_by, log_size, log_root: nothing is written there any more
	EventRemoved    = "workspace.removed"     // workspace: every row but its audit log's is gone, and its keys
	EventLogRemoved = "workspace.log_removed" // workspace
)

// Confirmed is what Config.Outside answers when every broker and browser host confirmed.
const Confirmed = "confirmed"

// roundTime is how long a round goes on before it leaves the rest to the next one.
const roundTime = 4 * time.Minute

// Config configures a Remover. All but Outside and Log are required.
type Config struct {
	Home     core.WorkspaceID
	Store    *store.Store
	Identity *store.Identity
	Audit    *audit.Log
	Pins     *audit.FilePins
	Keys     *keys.Manager
	// Outside removes what brokers and browser hosts have of the workspace, and is asked until it answers who says that
	// nothing is left: Confirmed, or the operator who went on without knowing it. "" is not yet. Without it no deletion
	// gets past its grace period. It must not answer while the workspace has a connection that can be used: closing refuses
	// no call, so until then a token that is still valid can record one, and the seal would wait for it.
	Outside func(ctx context.Context, wsp core.WorkspaceID) (by string, err error)
	Log     *slog.Logger
}

// Remover deletes workspaces.
type Remover struct{ cfg Config }

// New checks cfg and returns a Remover.
func New(cfg Config) (*Remover, error) {
	if cfg.Home == "" || cfg.Store == nil || cfg.Identity == nil || cfg.Audit == nil || cfg.Pins == nil || cfg.Keys == nil {
		return nil, errors.New("removal: Home, Store, Identity, Audit, Pins and Keys are required")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &Remover{cfg: cfg}, nil
}

// waits is how a deletion that can't go on by itself says when to look again; 0 is with the pauses of something overdue.
type waits struct{ in time.Duration }

func (w waits) Error() string { return fmt.Sprintf("removal: goes on in %v", w.in) }

// Round takes every deletion as far as it goes now, and returns how long until one goes on, as jobs.Job.Run does. It belongs
// to no single workspace: a workspace that is being deleted leaves the directory before its deletion has ended. One that
// fails doesn't hold up the others.
func (r *Remover) Round(ctx context.Context) (next time.Duration, err error) {
	began := time.Now()
	list, err := r.cfg.Identity.Removals(ctx)
	if err != nil {
		return 0, fmt.Errorf("removal: %w", err)
	}
	overdue := false
	var errs []error
	for _, d := range list {
		var w waits
		switch err := r.remove(ctx, began.Add(roundTime), d); {
		case err == nil:
			r.cfg.Log.InfoContext(ctx, "workspace deleted", "workspace", d.WorkspaceID)
		case errors.As(err, &w) && w.in <= 0:
			overdue = true
		case errors.As(err, &w):
			if next == 0 || w.in < next {
				next = w.in
			}
		default:
			errs = append(errs, fmt.Errorf("removal: %s: %w", d.WorkspaceID, err))
		}
	}
	errs = append(errs, r.cfg.Pins.Sweep(ctx, r.cfg.Identity.Keyless))
	if err := errors.Join(errs...); err != nil {
		return 0, err
	}
	if overdue && (next == 0 || next > time.Second) { // what is overdue is looked at sooner than what isn't due yet
		return -1, nil
	}
	return next, nil
}

// remove does what is left of one deletion. nil is that it has ended.
func (r *Remover) remove(ctx context.Context, until time.Time, d store.Removal) error {
	wsp, gen := core.WorkspaceID(d.WorkspaceID), d.Generation
	if in := d.RowsAfter.Sub(d.Now); in > 0 {
		return waits{in}
	}
	if d.OutsideAt == nil {
		if err := r.outside(ctx, wsp, d); err != nil {
			return err
		}
	}
	if d.LogKeptAt == nil {
		if err := r.seal(ctx, wsp, d); err != nil {
			return err
		}
	}
	if d.KeysDestroyedAt == nil {
		if err := r.cfg.Keys.Shred(ctx, wsp); err != nil {
			return err
		}
		if err := r.cfg.Keys.Destroy(ctx, wsp, 0); err != nil {
			return err
		}
		if err := r.cfg.Identity.NoteRemoval(ctx, wsp, gen, store.RemovalNote{Step: store.StepKeys}); err != nil {
			return err
		}
	}
	if d.RowsRemovedAt == nil {
		if err := r.rows(ctx, until, wsp, d); err != nil {
			return err
		}
	}
	if in := d.LogAfter.Sub(d.Now); in > 0 {
		return waits{in}
	}
	return r.log(ctx, until, wsp, d)
}

// outside makes the deletion final and has everything removed that isn't in the database.
func (r *Remover) outside(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	if r.cfg.Outside == nil {
		return errors.New("nothing here can remove what brokers and browser hosts have of the workspace")
	}
	if d.FinalAt == nil {
		// A log that can't be signed to its end stops the deletion before the seal. It is found out here, where the workspace can
		// still be restored.
		if err := r.cfg.Audit.Finish(ctx, wsp); err != nil {
			return err
		}
		if err := r.cfg.Identity.NoteRemoval(ctx, wsp, d.Generation, store.RemovalNote{Step: store.StepFinal}); err != nil {
			return err
		}
	}
	by, err := r.cfg.Outside(ctx, wsp)
	if err != nil {
		return err
	}
	if by == "" {
		return waits{}
	}
	if err := r.cfg.Store.OutsideRemoved(ctx, wsp, d.Generation, by); err != nil {
		return err
	}
	return r.cfg.Identity.NoteRemoval(ctx, wsp, d.Generation, store.RemovalNote{Step: store.StepOutside})
}

// seal ends all writing, first on the identity side, whose entries still go to the workspace's log, and then keeps in the
// record how the log can be verified without the workspace's keys.
func (r *Remover) seal(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	if err := r.cfg.Identity.SealRemoval(ctx, wsp, d.Generation); err != nil {
		return err
	}
	if err := r.finishLog(ctx, wsp, d); err != nil {
		return err
	}
	end, err := r.cfg.Audit.End(ctx, wsp)
	if err != nil {
		return err
	}
	if end.Keys == nil {
		end.Keys = []tlog.KeyPin{}
	}
	pins, err := json.Marshal(end.Keys)
	if err != nil {
		return err
	}
	fields := map[string]any{"asked_by": d.AskedBy, "log_size": end.Size}
	if end.Size > 0 {
		fields["log_root"] = hex.EncodeToString(end.Root[:])
	}
	return r.note(ctx, wsp, d, store.RemovalNote{Step: store.StepLogKept, Checkpoint: &end.Checkpoint, Keys: pins}, EventSealed, fields)
}

// finishLog signs the log to its end and seals the workspace, unless an earlier round did.
func (r *Remover) finishLog(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	err := r.cfg.Audit.Finish(ctx, wsp)
	if err != nil && !store.IsDeleting(err) { // sealed already: its log was at its end then
		return err
	}
	if err := r.cfg.Store.SealWorkspace(ctx, wsp, d.Generation); err != nil {
		return errors.Join(err, r.openCall(ctx, wsp))
	}
	return nil
}

// openCall names the recorded call that holds the seal back, nil if none does: one that never ends needs an operator, who
// has to know which gateway to restart.
func (r *Remover) openCall(ctx context.Context, wsp core.WorkspaceID) error {
	var open []store.CallStartOldestRow
	if err := r.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		open, err = q.CallStartOldest(ctx, string(wsp))
		return err
	}); err != nil || len(open) == 0 {
		return err
	}
	c := open[0]
	return fmt.Errorf("calls that haven't ended: %d, the oldest is %s (%s with %s), run by gateway %s since %s",
		c.Open, c.CallID, c.Op, c.ConnectionID, c.Executor, c.StartedAt.UTC().Format(time.RFC3339))
}

// rows removes every row but the audit log's.
func (r *Remover) rows(ctx context.Context, until time.Time, wsp core.WorkspaceID, d store.Removal) error {
	var codes []string
	if err := r.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		codes, err = q.ListInviteAndEnrolCodeIDs(ctx, string(wsp))
		return err
	}); err != nil {
		return err
	}
	if err := r.cfg.Identity.RemoveWorkspace(ctx, wsp, d.Generation, codes); err != nil {
		return err
	}
	if err := r.empty(ctx, until, wsp, d.Generation, store.RemovalOrder); err != nil {
		return err
	}
	if err := r.cfg.Store.ClearWorkspace(ctx, wsp, d.Generation); err != nil {
		return err
	}
	if err := r.noneLeft(ctx, wsp, store.LogRemovalOrder); err != nil {
		return err
	}
	return r.note(ctx, wsp, d, store.RemovalNote{Step: store.StepRows}, EventRemoved, nil)
}

// log removes the audit log and what is left of the workspace with it.
func (r *Remover) log(ctx context.Context, until time.Time, wsp core.WorkspaceID, d store.Removal) error {
	if err := r.empty(ctx, until, wsp, d.Generation, store.LogRemovalOrder); err != nil {
		return err
	}
	if err := r.noneLeft(ctx, wsp, nil); err != nil {
		return err
	}
	if _, err := r.cfg.Identity.DropWorkspace(ctx, wsp, 0); err != nil {
		return err
	}
	return r.note(ctx, wsp, d, store.RemovalNote{Step: store.StepLog}, EventLogRemoved, nil)
}

// empty removes the workspace's rows of tables, which are in the order in which they can go.
func (r *Remover) empty(ctx context.Context, until time.Time, wsp core.WorkspaceID, gen int64, tables []string) error {
	for _, table := range tables {
		for {
			if time.Now().After(until) {
				return waits{time.Second}
			}
			n, err := r.cfg.Store.RemoveWorkspaceRows(ctx, wsp, gen, table, store.RemovalBatch)
			if err != nil {
				return fmt.Errorf("%s: %w", table, err)
			}
			if n == 0 {
				break
			}
		}
	}
	return nil
}

// noneLeft looks for itself whether a table other than those in but, and that of the marks, has a row of the workspace.
func (r *Remover) noneLeft(ctx context.Context, wsp core.WorkspaceID, but []string) error {
	left, err := r.cfg.Store.WorkspaceTablesLeft(ctx, wsp)
	if err != nil {
		return err
	}
	left = slices.DeleteFunc(left, func(t string) bool { return t == "workspace_fences" || slices.Contains(but, t) })
	if len(left) > 0 {
		return fmt.Errorf("rows are left in %v", left)
	}
	return nil
}

// note records the step together with its entry for the home workspace's log.
func (r *Remover) note(ctx context.Context, wsp core.WorkspaceID, d store.Removal, n store.RemovalNote, event string, fields map[string]any) error {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["workspace"] = string(wsp)
	raw, err := json.Marshal(core.AuditEntry{Workspace: r.cfg.Home, Time: time.Now().UTC(), Kind: core.AuditAdmin, Event: event, Fields: fields})
	if err != nil {
		return err
	}
	n.Home, n.Entry = r.cfg.Home, raw
	return r.cfg.Identity.NoteRemoval(ctx, wsp, d.Generation, n)
}
