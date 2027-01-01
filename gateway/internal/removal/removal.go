// Package removal deletes workspaces for good (docs/design/11-data-model-and-keys.md, Deletion and crypto-shredding).
//
// Begin and Restore are the only ways into a deletion and back. Round takes one that has begun from there to the last row. The
// record of the deletion on the identity side says which steps are done; the database checks each step for itself and refuses
// one that comes too early. So a round starts wherever the last one ended, in this process or another, and every step can be
// repeated. Two gateways that work on the same workspace only do the same thing twice.
package removal

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/tlog"
)

// Audit events, of kind admin, in the home workspace's log: the workspace's own goes with it.
const (
	EventDraftsLeft = "workspace.drafts_left" // workspace, items: drafts that couldn't be ended, so their services act on them
	// workspace, credentials: what store.Identity.NoteOutside found out; ended_at_service, not_ended_at_service and
	// service_ending_not_known: connections by result; service_access: counts and manual guidance by service; browser_profiles_left:
	// those at hosts that are gone for good, if any
	EventCredentials = "workspace.credentials_ended"
	EventSealed      = "workspace.sealed"      // workspace, asked_by, log_size, log_root: nothing is written there any more
	EventRemoved     = "workspace.removed"     // workspace: every row but its audit log's is gone, and its keys
	EventLogRemoved  = "workspace.log_removed" // workspace
	// workspace, by, problem (audit.ProblemWord), unsigned_from: an operator lets the deletion go on although its log can't be
	// signed, and no checkpoint vouches for the entries from that number on (audit.Log.UnsignedFrom). Its
	// EventSealed then has log_unsigned in place of log_size and log_root.
	EventLogGivenUp = "workspace.log_given_up"
)

// byJob is who the workspace's own side names for "nothing is left outside". The record on the identity side says what that means.
const byJob = "job"

const (
	// roundTime is how long a round begins with further deletions, and turnTime how long it works on one. Together they are
	// less than the time after which the round itself is ended (jobs.Job.Timeout).
	roundTime = 3 * time.Minute
	turnTime  = time.Minute
	// profilesTime is how long a round waits for the answers of a workspace's browser hosts, all at once. One that needs longer
	// to end its browsers isn't asked in vain: its answer is recorded when it comes.
	profilesTime = 5 * time.Second
	// failurePause is the longest pause of a deletion that keeps failing.
	failurePause = 5 * time.Minute
	// logAgain is how often the log is tried while only the grace period runs: what makes that fail can be outside the database,
	// such as the files of the pins, and then nothing else begins a round.
	logAgain = time.Hour
)

// Config configures a Remover. All but Log are required.
type Config struct {
	Home     core.WorkspaceID
	Store    *store.Store
	Identity *store.Identity
	Audit    *audit.Log
	Pins     *audit.FilePins
	Keys     *keys.Manager
	// EndStore orders the workspace's store in a broker pool removed with every credential in it, and says whether it has ended. It is
	// asked in every round until then, and only when nothing of the workspace needs a credential any more. Former stores must also
	// have confirmed removal or been settled before it says ended. It ends with ctx.
	EndStore func(ctx context.Context, wsp core.WorkspaceID) (ended bool, err error)
	// DeleteProfiles orders a browser host of the workspace to delete everything it has of it, and waits for its answer until ctx
	// ends, as browsers.Service.DeleteProfiles does. The confirmation is recorded in the database when it returns without an
	// error, and may be recorded later otherwise. It is asked at each host in every round until then.
	DeleteProfiles func(ctx context.Context, wsp core.WorkspaceID, host string, deletion int64) (profiles int, err error)
	// Withdraw cancels those of the approvals ids that still wait.
	Withdraw func(ctx context.Context, wsp core.WorkspaceID, ids []string) error
	// Wake makes Round run soon. Begin and Restore call it, for what is left to do.
	Wake func()
	// Drafts ends what kelso keeps at services with the workspace's stopped connections, and returns how much is still to be
	// ended. last: it is asked no more, so what can't be ended is given up and named.
	Drafts func(ctx context.Context, wsp core.WorkspaceID, last bool) (open int, err error)
	Log    *slog.Logger
}

// Remover deletes workspaces.
type Remover struct {
	cfg         Config
	round, turn time.Duration
	failed      map[core.WorkspaceID]*failure
	turns       int64                      // the turns so far
	behind      map[core.WorkspaceID]int64 // the number of each one's last turn, or of the last turn of all when it was first seen
	waiting     map[core.WorkspaceID]bool  // who was logged as waiting for a broker pool
	unsigned    map[core.WorkspaceID]bool  // whose log was said to be impossible to sign
	started     bool

	mu   sync.Mutex
	seen map[string]mark // what the last round knew of, by workspace
}

// mark is what tells an order from the one before it.
type mark struct {
	generation int64
	state      string
	rowsAfter  int64
}

func markOf(d store.Removal) mark { return mark{d.Generation, d.State, d.RowsAfter.UnixMicro()} }

// failure is a deletion that failed the last times in a row. It is left alone until its pause is over, and is still told of.
type failure struct {
	times int
	until time.Time
	err   error
}

// New checks cfg and returns a Remover.
func New(cfg Config) (*Remover, error) {
	if cfg.Home == "" || cfg.Store == nil || cfg.Identity == nil || cfg.Audit == nil || cfg.Pins == nil || cfg.Keys == nil ||
		cfg.EndStore == nil || cfg.DeleteProfiles == nil || cfg.Withdraw == nil || cfg.Drafts == nil || cfg.Wake == nil {
		return nil, errors.New("removal: all of the configuration but Log is required")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &Remover{cfg: cfg, round: roundTime, turn: turnTime, failed: map[core.WorkspaceID]*failure{}, behind: map[core.WorkspaceID]int64{}, waiting: map[core.WorkspaceID]bool{},
		unsigned: map[core.WorkspaceID]bool{}}, nil
}

// waits is how a deletion that can't go on by itself says when to look again; 0 is with the pauses of something overdue.
type waits struct{ in time.Duration }

func (w waits) Error() string { return fmt.Sprintf("removal: goes on in %v", w.in) }

// Round takes every deletion as far as it goes now, and returns how long until one goes on, as jobs.Job.Run does. It belongs
// to no single workspace: a workspace that is being deleted leaves the directory before its deletion has ended. One that
// fails or hangs doesn't hold up the others: each has a time of its own, one that had its turn goes behind the others, a new one begins at the end,
// and one that failed is left alone for a pause that grows. The error, a jobs.Partly, names the workspace and the step. A
// Remover runs one round at a time.
func (r *Remover) Round(ctx context.Context) (next time.Duration, err error) {
	began := time.Now()
	list, err := r.cfg.Identity.Removals(ctx)
	if err != nil {
		return 0, fmt.Errorf("removal: %w", err)
	}
	if !r.started {
		r.started = true
		for _, d := range list {
			if d.State == "closed" && d.FinalAt == nil && !d.RowsAfter.After(d.Now) {
				r.cfg.Log.WarnContext(ctx, "a pending workspace deletion is past its grace period and will continue; it cannot be restored",
					"workspace", d.WorkspaceID, "grace_ended", d.RowsAfter)
			}
		}
	}
	r.sees(list)
	r.order(list)
	overdue := false
	var errs []error
	sooner := func(in time.Duration) {
		if next == 0 || in < next {
			next = in
		}
	}
	for i, d := range list {
		wsp := core.WorkspaceID(d.WorkspaceID)
		if f := r.failed[wsp]; f != nil && time.Until(f.until) > 0 {
			sooner(time.Until(f.until))
			errs = append(errs, f.err)
			continue
		}
		if i > 0 && time.Since(began) >= r.round {
			overdue = true
			break
		}
		var w waits
		err := r.turnOf(ctx, d)
		r.turns++
		r.behind[wsp] = r.turns
		unconfirmed := errors.As(err, &w) && w.in <= 0
		if unconfirmed && !r.waiting[wsp] {
			r.cfg.Log.WarnContext(ctx, "a workspace's deletion waits until its broker pool says that the workspace's store is removed; if the pool never comes back, revoke it and settle the store (admin broker-pools)",
				"workspace", d.WorkspaceID)
		}
		if delete(r.waiting, wsp); unconfirmed {
			r.waiting[wsp] = true
		}
		switch {
		case err == nil && d.State == "open":
			r.cfg.Log.InfoContext(ctx, "workspace restored", "workspace", d.WorkspaceID)
		case err == nil:
			r.cfg.Log.InfoContext(ctx, "workspace deleted", "workspace", d.WorkspaceID)
		case unconfirmed:
			overdue = true
		case errors.As(err, &w):
			sooner(w.in)
		default:
			f := r.failed[wsp]
			if f == nil {
				f = &failure{}
				r.failed[wsp] = f
			}
			f.err = fmt.Errorf("removal: %s: %w", d.WorkspaceID, err)
			pause := min(time.Second<<min(f.times, 20), failurePause)
			f.times, f.until = f.times+1, time.Now().Add(pause)
			sooner(pause)
			errs = append(errs, f.err)
			continue
		}
		delete(r.failed, wsp)
	}
	if err := r.cfg.Pins.Sweep(ctx, r.cfg.Identity.Keyless); err != nil {
		return 0, errors.Join(append(errs, err)...)
	}
	if overdue && (next == 0 || next > time.Second) { // what is overdue is looked at sooner than what isn't due yet
		next = -1
	}
	if err := errors.Join(errs...); err != nil {
		return 0, &jobs.Partly{Next: next, Err: err}
	}
	return next, nil
}

// sees remembers what this round knows of, and forgets the failures of what isn't there any more or was ordered anew.
func (r *Remover) sees(list []store.Removal) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := map[string]mark{}
	for _, d := range list {
		now[d.WorkspaceID] = markOf(d)
	}
	maps.DeleteFunc(r.behind, func(wsp core.WorkspaceID, _ int64) bool { return now[string(wsp)] == mark{} })
	for _, d := range list {
		// Not at the front: as long as new ones came, no other would get a further turn.
		if _, known := r.behind[core.WorkspaceID(d.WorkspaceID)]; !known {
			r.behind[core.WorkspaceID(d.WorkspaceID)] = r.turns
		}
	}
	maps.DeleteFunc(r.failed, func(wsp core.WorkspaceID, _ *failure) bool { return now[string(wsp)] != r.seen[string(wsp)] })
	maps.DeleteFunc(r.unsigned, func(wsp core.WorkspaceID, _ bool) bool { return now[string(wsp)] != r.seen[string(wsp)] })
	r.seen = now
}

// Waiting returns the home workspace when there is an order that no round of this process knows of, as jobs.Job.Find does: a
// command in another process may have given it. It may run beside a round.
func (r *Remover) Waiting(ctx context.Context, _ []core.WorkspaceID) ([]core.WorkspaceID, error) {
	list, err := r.cfg.Identity.Removals(ctx)
	if err != nil {
		return nil, fmt.Errorf("removal: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.ContainsFunc(list, func(d store.Removal) bool { return r.seen[d.WorkspaceID] != markOf(d) }) {
		return []core.WorkspaceID{r.cfg.Home}, nil
	}
	return nil, nil
}

// order puts first who has waited longest for a turn. Otherwise many deletions that wait for something, each for a part of its
// turn, would use up every round, and those behind them would never get one.
func (r *Remover) order(list []store.Removal) {
	at := func(d store.Removal) int64 { return r.behind[core.WorkspaceID(d.WorkspaceID)] }
	slices.SortStableFunc(list, func(a, b store.Removal) int { return cmp.Compare(at(a), at(b)) })
}

// turnOf works on one deletion for as long as its turn lasts.
func (r *Remover) turnOf(ctx context.Context, d store.Removal) error {
	turn, cancel := context.WithTimeout(ctx, r.turn)
	defer cancel()
	until := time.Now().Add(r.turn * 3 / 4) // removing rows ends by itself, and is no failure
	err := r.remove(turn, until, d)
	if err != nil && turn.Err() != nil && ctx.Err() == nil {
		err = fmt.Errorf("its turn of %v ran out: %w", r.turn, err)
	}
	return err
}

// at names the step in which a deletion failed. One that only waits stays as it is.
func at(step string, err error) error {
	var w waits
	if err == nil || errors.As(err, &w) {
		return err
	}
	return fmt.Errorf("%s: %w", step, err)
}

// remove does what is left of one deletion, or of a restore. nil is that it has ended.
func (r *Remover) remove(ctx context.Context, until time.Time, d store.Removal) error {
	wsp, gen := core.WorkspaceID(d.WorkspaceID), d.Generation
	if d.State == "open" {
		return at("the restore", r.reopen(ctx, wsp, d))
	}
	grace := d.RowsAfter.Sub(d.Now)
	if !d.Stopped || d.FinalAt == nil {
		err := at("closing the workspace", r.closeAndStop(ctx, wsp, d))
		if grace > 0 {
			err = errors.Join(err, r.tryLog(ctx, wsp, d))
		}
		if err != nil {
			return err
		}
	}
	if grace > 0 {
		return waits{min(grace, logAgain)}
	}
	if d.OutsideAt == nil {
		if err := r.outside(ctx, wsp, d); err != nil {
			return err
		}
	}
	if d.LogKeptAt == nil {
		if err := r.seal(ctx, wsp, d); err != nil {
			return at("the seal", err)
		}
	}
	if d.KeysDestroyedAt == nil {
		if err := r.cfg.Keys.Shred(ctx, wsp); err != nil {
			return at("the keys", err)
		}
		if err := r.cfg.Keys.Destroy(ctx, wsp, 0); err != nil {
			return at("the keys", err)
		}
		if err := r.cfg.Identity.NoteRemoval(ctx, wsp, gen, store.RemovalNote{Step: store.StepKeys}); err != nil {
			return at("the keys", err)
		}
	}
	if d.RowsRemovedAt == nil {
		if err := r.rows(ctx, until, wsp, d); err != nil {
			return at("the rows", err)
		}
	}
	if in := d.LogAfter.Sub(d.Now); in > 0 {
		return waits{in}
	}
	return at("the audit log's rows", r.log(ctx, until, wsp, d))
}

// tryLog signs the audit log to its end during the grace period. A log for which that fails stops the deletion later on, when
// nothing can be taken back any more, so whoever runs the gateway hears of it while the workspace can still be restored.
func (r *Remover) tryLog(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	err := r.cfg.Audit.Finish(ctx, wsp)
	if err == nil || d.Unsigned && ctx.Err() == nil {
		delete(r.unsigned, wsp)
		return nil
	}
	if ctx.Err() == nil && !r.unsigned[wsp] {
		r.unsigned[wsp] = true
		r.cfg.Log.ErrorContext(ctx, "a workspace's deletion can't end, because its audit log can't be signed to its end; repair that, decide about the log (kelso-gateway admin audit-pin), or restore the workspace in time",
			"workspace", string(wsp), "restorable_until", d.RowsAfter.UTC().Format(time.RFC3339), "err", err.Error())
	}
	return unsigned(wsp, err)
}

// unsigned says that the log of wsp can't be signed to its end, and what an operator can do if that doesn't pass by itself.
func unsigned(wsp core.WorkspaceID, err error) error {
	if audit.ProblemWord(err) != "" {
		err = fmt.Errorf("%w; to decide about it: kelso-gateway admin audit-pin --workspace %s", err, wsp)
	}
	return at("signing the audit log to its end", err)
}

// outside makes the deletion final and has everything ended and removed that isn't in the database. Nothing is stopped at a
// broker or ended at a service before it is final: a restore gives the connections and the drafts back as they were, and no
// gateway can enable a connection that its broker was told to disable.
func (r *Remover) outside(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	if d.FinalAt == nil {
		// A log that can't be signed to its end stops the deletion before anything is ended that can't be given back.
		if err := r.cfg.Audit.Finish(ctx, wsp); err != nil && (!d.Unsigned || ctx.Err() != nil) {
			return unsigned(wsp, err)
		}
		if err := r.cfg.Identity.NoteRemoval(ctx, wsp, d.Generation, store.RemovalNote{Step: store.StepFinal}); err != nil {
			return at("making it final", err)
		}
	}
	if !d.Settled {
		if err := r.settle(ctx, wsp, d); err != nil {
			return at("its running calls", err)
		}
	}
	if !d.Drafts {
		if err := r.drafts(ctx, wsp, d); err != nil {
			return at("its drafts", err)
		}
	}
	if err := r.browsers(ctx, wsp, d); err != nil {
		return at("its browsers at providers", err)
	}
	// Before the store, so that neither a host nor a pool that stays away keeps the other's credentials.
	hosts := at("its browser workers", r.profiles(ctx, wsp, d))
	// Ending the authorizations at the services comes here (planned, 40 Revoking at the service).
	if has, err := r.cfg.Identity.HasPoolStore(ctx, wsp); err != nil {
		return errors.Join(hosts, at("its store in a broker pool", err))
	} else if has {
		if ended, err := r.cfg.EndStore(ctx, wsp); err != nil {
			return errors.Join(hosts, at("its store in a broker pool", err))
		} else if !ended {
			if hosts != nil {
				return errors.Join(hosts, errors.New("its broker pool hasn't said yet that the workspace's store is removed (admin broker-pools)"))
			}
			return waits{}
		}
	}
	if hosts != nil {
		return hosts
	}
	return at("what is left outside", r.nothingOutside(ctx, wsp, d))
}

// profiles orders every browser host of the workspace that hasn't confirmed it yet to delete the workspace's profiles. Neither time nor
// kelso can replace that word: only people know that a machine doesn't come back.
func (r *Remover) profiles(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	var left []store.RemovalBrowserHostsRow
	list := func(q *store.Queries) (err error) {
		left, err = q.RemovalBrowserHosts(ctx, string(wsp))
		return err
	}
	if err := r.closed(ctx, wsp, d, list); err != nil || len(left) == 0 {
		return err
	}
	said := make([]error, len(left))
	wait, cancel := context.WithTimeout(ctx, profilesTime)
	defer cancel()
	var all sync.WaitGroup
	for i, h := range left {
		if h.Status != "active" {
			continue // it isn't let in, so nobody can give it the order
		}
		all.Go(func() { _, said[i] = r.cfg.DeleteProfiles(wait, wsp, h.ID, d.Generation) })
	}
	all.Wait()
	asked := map[string]error{}
	for i, h := range left {
		asked[h.ID] = said[i]
	}
	if err := r.closed(ctx, wsp, d, list); err != nil || len(left) == 0 {
		return err
	}
	errs := make([]error, 0, len(left))
	for _, h := range left {
		why := "it is " + h.Status + ", so it isn't let in"
		if err := asked[h.ID]; err != nil {
			why = err.Error()
		}
		errs = append(errs, fmt.Errorf("%s hasn't confirmed that it deleted its %d profiles (%s); if it doesn't come back, say so: kelso-gateway admin browser-gone --workspace %s --worker %s",
			h.ID, h.Profiles, why, wsp, h.ID))
	}
	return errors.Join(errs...)
}

// nothingOutside records that the deletion waits for nothing outside the database any more, and what became of the credentials.
// What people have on machines of their own holds it up only where somebody can still do something about it: a broker of theirs
// takes no order to destroy (37 Destroying a credential), so the record says that nobody confirmed it.
func (r *Remover) nothingOutside(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	var left store.RemovalLeftOutsideRow
	services := []core.ServiceAccess{}
	var inventory []store.RemovalAccessInventoryRow
	var confirmed *time.Time
	if err := r.closed(ctx, wsp, d, func(q *store.Queries) (err error) {
		if left, err = q.RemovalLeftOutside(ctx, string(wsp)); err != nil {
			return err
		}
		inventory, err = q.RemovalAccessInventory(ctx, string(wsp))
		if err != nil {
			return err
		}
		rows, err := q.RemovalServiceAccess(ctx, string(wsp))
		if err != nil {
			return err
		}
		for _, row := range rows {
			access := core.ServiceAccess{Service: row.Service, NotEnded: row.NotEnded,
				Instructions: "Open the service security settings and revoke the credential."}
			if raw, err := manifests.Get(row.Service, 1); err == nil {
				var m manifest.Manifest
				if err := json.Unmarshal(raw.JSON, &m); err != nil {
					return err
				}
				if m.EndAccess != nil {
					access.Page, access.Instructions = m.EndAccess.Page, m.EndAccess.Instructions
				}
			}
			services = append(services, access)
		}
		last, err := q.RemovalHostsConfirmed(ctx, string(wsp))
		if len(last) > 0 {
			confirmed = last[0]
		}
		return err
	}); err != nil {
		return err
	}
	if left.Waiting > 0 {
		return fmt.Errorf("%d browser profiles are on hosts that haven't confirmed that they deleted them", left.Waiting)
	}
	// This side first: were it to fail after the record, no later round would come here again, and the seal needs it.
	if err := r.cfg.Store.OutsideRemoved(ctx, wsp, d.Generation, byJob); err != nil {
		return err
	}
	serviceJSON, err := json.Marshal(services)
	if err != nil {
		return err
	}
	return r.cfg.Identity.NoteOutside(ctx, wsp, d.Generation, left.Brokers || left.GivenUp > 0, confirmed, &store.OutsideServices{Summary: serviceJSON, Connections: inventory}, func(credentials string, snapshot json.RawMessage) (store.HomeEntry, error) {
		if err := json.Unmarshal(snapshot, &services); err != nil {
			return store.HomeEntry{}, err
		}
		var ended, notEnded, unknown int64
		for _, service := range services {
			ended += service.Ended
			notEnded += service.NotEnded
			unknown += service.NotKnown
		}
		fields := map[string]any{"credentials": credentials, "ended_at_service": ended, "not_ended_at_service": notEnded, "service_ending_not_known": unknown, "service_access": services}
		if left.GivenUp > 0 {
			fields["browser_profiles_left"] = left.GivenUp
		}
		return r.homeEntry(wsp, EventCredentials, fields)
	})
}

// seal ends all writing, first on the identity side, whose entries still go to the workspace's log, and then keeps in the
// record how the log can be verified without the workspace's keys.
func (r *Remover) seal(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	if err := r.cfg.Identity.SealRemoval(ctx, wsp, d.Generation); err != nil {
		if errors.Is(err, store.ErrOutsideChanged) {
			return waits{}
		}
		return err
	}
	if err := r.finishLog(ctx, wsp, d); err != nil {
		return err
	}
	// Once the seal is noted the workspace isn't listed any more, and nobody asks it about its members.
	if err := r.cfg.Identity.SettleAllUnreachable(ctx, r.cfg.Store, wsp); err != nil {
		return fmt.Errorf("its former members: %w", err)
	}
	end, err := r.cfg.Audit.End(ctx, wsp)
	without := err != nil && d.Unsigned && ctx.Err() == nil
	if without {
		end = audit.End{}
	} else if err != nil {
		return unsigned(wsp, err)
	}
	if end.Keys == nil {
		end.Keys = []tlog.KeyPin{}
	}
	pins, err := json.Marshal(end.Keys)
	if err != nil {
		return err
	}
	fields := map[string]any{"asked_by": d.AskedBy}
	if without {
		fields["log_unsigned"] = true
	} else {
		fields["log_size"] = end.Size
	}
	if end.Size > 0 {
		fields["log_root"] = hex.EncodeToString(end.Root[:])
	}
	return r.note(ctx, wsp, d, store.RemovalNote{Step: store.StepLogKept, Checkpoint: &end.Checkpoint, Keys: pins}, EventSealed, fields)
}

// finishLog signs the log to its end and seals the workspace, unless an earlier round did. Where an operator decided that the
// deletion goes on without, it still tries.
func (r *Remover) finishLog(ctx context.Context, wsp core.WorkspaceID, d store.Removal) error {
	err := r.cfg.Audit.Finish(ctx, wsp)
	if err != nil && !store.IsDeleting(err) && (!d.Unsigned || ctx.Err() != nil) { // IsDeleting: sealed already, its log was at its end then
		return unsigned(wsp, err)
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
	// This side counts the shortest time of the log from its own closing, which can be later than the record.
	var side store.FenceLogAfterRow
	if err := r.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		side, err = q.FenceLogAfter(ctx, string(wsp))
		return err
	}); err != nil {
		return err
	}
	if in := side.LogAfter.Sub(side.Now); in > 0 {
		return waits{in}
	}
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
	e, err := r.homeEntry(wsp, event, fields)
	if err != nil {
		return err
	}
	n.HomeEntry = e
	return r.cfg.Identity.NoteRemoval(ctx, wsp, d.Generation, n)
}
