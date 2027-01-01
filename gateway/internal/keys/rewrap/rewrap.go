// Package rewrap is the re-wrap job (ADR-0053): after a workspace key that wraps stored data keys (keys.KEKPurposes:
// data, event-queue, file-handle) is rotated, it moves every stored data key still wrapped under an older version
// onto the active one, and then retires the older versions, so a KEK version that may be compromised stops opening
// anything.
//
// A data key is unwrapped with the version it names and wrapped again under the active version with the same
// associated data (keys.Manager.RewrapDEKIn); the data key and the ciphertext it protects don't change. Rotating the
// secrets themselves is the owner's job at their source (docs/security/host-compromise.md).
//
// Each job is one key_rewrap_jobs row (workspace, purpose, target version) and runs in steps. A step is one
// transaction: it locks the job's row (FOR UPDATE SKIP LOCKED), moves one batch of one source's rows, each with a
// compare-and-set on the row's wrapped key and reference, and saves the job's progress. So:
//
//   - several gateway instances can run the job at once: a step that finds the row locked does nothing, and a row is
//     never moved twice;
//   - a crash mid-step rolls the batch back with its progress, and the next step repeats it; a crash between steps
//     resumes after the last saved row;
//   - every step is idempotent: a row already under the active version is left alone.
//
// When a pass over every source has moved everything, the job waits a grace period (writes in flight that read the
// previous active version before the rotation), counts again, and retires every retiring version below its target
// (keys.Manager.RetireKEKIn), in one transaction. A count that isn't zero starts another pass. A pass that moved
// nothing while rows still don't open makes the job stuck until an operator resumes it (keys rewrap run).
package rewrap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// Job states (key_rewrap_jobs.state).
const (
	StateRewrapping = "rewrapping" // passes over the sources are moving rows
	StateRewrapped  = "rewrapped"  // a pass found nothing left; waiting for the grace period, then the retirement
	StateRetired    = "retired"    // the older versions are disabled: done
	StateSuperseded = "superseded" // a newer rotation of the purpose has its own job, which retires these versions too
	StateStuck      = "stuck"      // a pass moved nothing and rows still don't open; keys rewrap run resumes it
)

// Defaults.
const (
	DefaultBatch = 200
	// DefaultGrace is how long a job waits between the pass that found nothing left and the retirement: a write that
	// read the previous active version just before the rotation (NewDEK, then the insert) lands within it, and the
	// count before the retirement finds it.
	DefaultGrace = 10 * time.Minute
	// maxPasses bounds the passes of one job: a source whose scan and count disagree would otherwise loop forever.
	maxPasses = 1000
)

// Item is one stored data key a Source returns.
type Item struct {
	ID      string       // the row's key in its source; a source scans in ID order
	Wrapped keys.Wrapped // the wrapped data key and the reference of the KEK version that wrapped it
	AAD     []byte       // the associated data it was wrapped with
	Raw     []byte       // source-specific: what Swap needs besides the wrapped key (a sealed blob)
}

// Source is one place a KEK purpose's wrapped data keys are stored: a table and its columns. The packages that own
// the rows implement it (they also own the associated data), and the gateway's wiring lists them.
type Source interface {
	// Name identifies the source in the job's progress (at most 64 characters, stable across releases).
	Name() string
	// Purpose is the KEK purpose its data keys are wrapped under.
	Purpose() keywrap.Purpose
	// Scan returns up to limit rows after the row after (in ID order; "" for the first) whose key reference is not
	// keep, the active version's reference.
	Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, now time.Time) ([]Item, error)
	// Swap replaces the row's wrapped data key and reference with to, only if they are still it's; false when another
	// writer changed the row first or it is gone.
	Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it Item, to keys.Wrapped) (bool, error)
	// Left counts the rows whose key reference is not keep.
	Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, now time.Time) (int64, error)
}

// Local is a wrapped data key kept outside the database by one gateway process (the audit pin: audit.FilePins). Only
// the process that owns it reseals it (Config.OwnsLocal); others only check it.
type Local interface {
	Name() string
	Purpose() keywrap.Purpose
	// Current reports whether the local copy is wrapped under keep, or absent. It changes nothing.
	Current(ctx context.Context, wsp core.WorkspaceID, keep string) (bool, error)
	// Reseal wraps it under the active version if it isn't already.
	Reseal(ctx context.Context, wsp core.WorkspaceID) error
}

// Config wires a Runner. Store and Keys are required.
type Config struct {
	Store   *store.Store
	Keys    *keys.Manager
	Sources []Source
	Local   []Local
	// OwnsLocal lets the runner reseal the Local copies (the serving gateway owns its audit pin). Without it, a job
	// whose local copy is under an older version waits in 'rewrapped' for the process that owns it.
	OwnsLocal bool
	Clock     core.Clock
	Batch     int           // rows per step (default DefaultBatch)
	Grace     time.Duration // default DefaultGrace; negative: none (tests)
	Runner    string        // this instance's name, recorded in the job's progress
	// OnRetire runs in the transaction that retires a job's older versions, with the versions it disabled: the
	// gateway appends the key.retired audit entry there, so the retirement and its entry commit together.
	OnRetire func(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, j Job, retired []keys.Key) error
	Log      *slog.Logger
}

// Runner runs re-wrap jobs. It is safe for concurrent use, and any number of Runners over one database may run the
// same jobs at once.
type Runner struct {
	cfg Config

	mu     sync.Mutex
	longer map[jobKey]int // how many times its share a job's first step in a Run gets, when more than once
}

// New returns a Runner.
func New(cfg Config) (*Runner, error) {
	if cfg.Store == nil || cfg.Keys == nil {
		return nil, errors.New("rewrap: Store and Keys are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Batch <= 0 {
		cfg.Batch = DefaultBatch
	}
	switch {
	case cfg.Grace == 0:
		cfg.Grace = DefaultGrace
	case cfg.Grace < 0:
		cfg.Grace = 0
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	names := map[string]bool{}
	for _, s := range cfg.Sources {
		if n := s.Name(); n == "" || len(n) > 64 || names[n] || !slices.Contains(keys.KEKPurposes, s.Purpose()) {
			return nil, fmt.Errorf("rewrap: source %q: empty, too long, listed twice or not under a KEK purpose", n)
		}
		names[s.Name()] = true
	}
	return &Runner{cfg: cfg, longer: map[jobKey]int{}}, nil
}

// Job is a re-wrap job's state and progress.
type Job struct {
	Workspace       core.WorkspaceID
	Purpose         keywrap.Purpose
	ToVersion       uint32
	State           string
	Source          string // the source being scanned ("" before the first)
	After           string // the last row scanned in it
	Pass            int
	Moved           int64  // rows moved, every pass
	PassMoved       int64  // rows moved in this pass
	Failed          int64  // rows that didn't open in this pass
	Remaining       *int64 // rows under older versions at the last count
	LastError       string
	RetiredVersions []uint32
	Runner          string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	RewrappedAt     *time.Time
	RetireAfter     *time.Time
	RetiredAt       *time.Time
}

// Live reports whether the job still has work to do.
func (j Job) Live() bool { return j.State == StateRewrapping || j.State == StateRewrapped }

func fromRow(r store.KeyRewrapJob) Job {
	j := Job{Workspace: core.WorkspaceID(r.WorkspaceID), Purpose: keywrap.Purpose(r.Purpose), ToVersion: uint32(max(r.ToVersion, 0)),
		State: r.State, Source: r.Source, After: r.AfterKey, Pass: int(r.Pass), Moved: r.Moved, PassMoved: r.PassMoved,
		Failed: r.Failed, Remaining: r.Remaining, LastError: r.LastError, Runner: r.Runner, CreatedAt: r.CreatedAt,
		UpdatedAt: r.UpdatedAt, RewrappedAt: r.RewrappedAt, RetireAfter: r.RetireAfter, RetiredAt: r.RetiredAt}
	for _, v := range r.RetiredVersions {
		j.RetiredVersions = append(j.RetiredVersions, uint32(max(v, 0)))
	}
	return j
}

func (r *Runner) save(ctx context.Context, q *store.Queries, j Job) error {
	vs := make([]int32, 0, len(j.RetiredVersions))
	for _, v := range j.RetiredVersions {
		vs = append(vs, int32(min(v, 1<<31-1)))
	}
	j.LastError = truncate(j.LastError, 300)
	return q.RewrapJobSave(ctx, store.RewrapJobSaveParams{State: j.State, Source: j.Source, AfterKey: truncate(j.After, 256),
		Pass: int32(min(j.Pass, 1<<31-1)), Moved: j.Moved, PassMoved: j.PassMoved, Failed: j.Failed, Remaining: j.Remaining, //nolint:gosec // clamped
		LastError: j.LastError, RetiredVersions: vs, Runner: truncate(r.cfg.Runner, 128), UpdatedAt: r.now(),
		RewrappedAt: j.RewrappedAt, RetireAfter: j.RetireAfter, RetiredAt: j.RetiredAt, WorkspaceID: string(j.Workspace),
		Purpose: string(j.Purpose), ToVersion: int32(min(j.ToVersion, 1<<31-1))})
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

func (r *Runner) now() time.Time { return r.cfg.Clock.Now().UTC().Truncate(time.Microsecond) }

func (r *Runner) tx(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
	return r.cfg.Store.WithWorkspace(ctx, ids.WorkspaceID(wsp), fn)
}

// Jobs lists a workspace's jobs, by purpose and target version.
func Jobs(ctx context.Context, st *store.Store, wsp core.WorkspaceID) ([]Job, error) {
	var out []Job
	err := st.WithWorkspace(ctx, ids.WorkspaceID(wsp), func(q *store.Queries) error {
		rows, err := q.RewrapJobList(ctx, string(wsp))
		if err != nil {
			return err
		}
		for _, row := range rows {
			out = append(out, fromRow(row))
		}
		return nil
	})
	return out, err
}

// Start rotates a KEK purpose of the workspace (keys.Manager.RotateKEK) and records the re-wrap job for the new
// version. The job runs in the serving gateway's sweep, or with keys rewrap run.
func Start(ctx context.Context, st *store.Store, km *keys.Manager, wsp core.WorkspaceID, p keywrap.Purpose, now time.Time) (keys.Key, error) {
	k, err := km.RotateKEK(ctx, ids.WorkspaceID(wsp), p)
	if err != nil {
		return keys.Key{}, err
	}
	err = st.WithWorkspace(ctx, ids.WorkspaceID(wsp), func(q *store.Queries) error {
		_, err := q.RewrapJobCreate(ctx, string(wsp), string(p), int32(min(k.Version, 1<<31-1)), now.UTC())
		return err
	})
	return k, err
}

// Ensure gives every KEK purpose that has retiring versions a job for its active version, and supersedes the live
// jobs of older targets (the newer job retires their versions too). A rotation made without Start (keys.Manager.
// Rotate) is picked up here. It returns the workspace's jobs.
func (r *Runner) Ensure(ctx context.Context, wsp core.WorkspaceID) ([]Job, error) {
	now := r.now()
	err := r.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.RewrapJobList(ctx, string(wsp))
		if err != nil {
			return err
		}
		for _, p := range keys.KEKPurposes {
			ks, err := q.ListWorkspaceKeys(ctx, string(wsp), string(p))
			if err != nil {
				return err
			}
			var activeV int32
			retiring := false
			for _, k := range ks {
				switch keys.Status(k.Status) {
				case keys.StatusActive:
					activeV = k.Version
				case keys.StatusRetiring:
					retiring = true
				}
			}
			if activeV == 0 {
				continue
			}
			have := false
			for _, row := range rows {
				if row.Purpose != string(p) {
					continue
				}
				if row.ToVersion == activeV {
					have = true
				}
				if row.ToVersion < activeV && (row.State == StateRewrapping || row.State == StateRewrapped || row.State == StateStuck) {
					j := fromRow(row)
					j.State, j.LastError = StateSuperseded, fmt.Sprintf("version %d is active; its job retires these versions too", activeV)
					if err := r.save(ctx, q, j); err != nil {
						return err
					}
				}
			}
			if retiring && !have {
				if _, err := q.RewrapJobCreate(ctx, string(wsp), string(p), activeV, now); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rewrap: ensure jobs: %w", err)
	}
	return Jobs(ctx, r.cfg.Store, wsp)
}

// Run ensures the workspace's jobs and steps them until none has work left that it can do now, ctx ends or budget
// has passed (0: no limit). It returns the jobs as they are then. A job whose step fails, or takes more than the time it gets,
// gets no other step in this Run and keeps none of the others.
//
// Each job's first step in a Run gets at least its share of the budget, so that a slow job never takes the turn of the others.
// Cut there, it has failed, the error names it, and its first step in the next Run gets longer: a step isn't done in parts, so
// one that needs more than the share would never end. A later step has only what is left of the budget, and is left to the next
// Run when that is too little: no failure.
func (r *Runner) Run(ctx context.Context, wsp core.WorkspaceID, budget time.Duration) ([]Job, error) {
	start := time.Now()
	jobs, err := r.Ensure(ctx, wsp)
	if err != nil {
		return nil, err
	}
	errs := []error{r.resealLocals(ctx, wsp, jobs)}
	rests := map[keywrap.Purpose]bool{}
	for first := true; ; first = false {
		worked := false
		jobs = slices.DeleteFunc(jobs, func(j Job) bool { return !j.Live() || rests[j.Purpose] })
		for n, j := range jobs {
			part, cancel := ctx, func() {}
			if d, ok := r.stepTime(ctx, j, start, budget, len(jobs), n, first); ok {
				if d <= 0 {
					break
				}
				part, cancel = context.WithTimeout(ctx, d)
			}
			w, err := r.Step(part, j)
			cut := err != nil && part.Err() != nil
			cancel()
			if err != nil {
				rests[j.Purpose] = true
				if cut && first {
					r.giveMore(j)
				}
				if !cut || first || ctx.Err() != nil {
					errs = append(errs, err)
				}
			}
			worked = worked || w
		}
		if !worked || ctx.Err() != nil || (budget > 0 && time.Since(start) > budget) {
			break
		}
		if jobs, err = Jobs(ctx, r.cfg.Store, wsp); err != nil {
			return nil, errors.Join(append(errs, err)...)
		}
	}
	jobs, err = Jobs(ctx, r.cfg.Store, wsp)
	for _, j := range jobs {
		if !j.Live() {
			r.forget(j)
		}
	}
	return jobs, errors.Join(append(errs, err)...)
}

// stepTime is how long the step of the nth of count jobs may take; ok is false when nothing limits it.
func (r *Runner) stepTime(ctx context.Context, j Job, start time.Time, budget time.Duration, count, n int, first bool) (d time.Duration, ok bool) {
	rest := time.Duration(count - n)
	end, ends := ctx.Deadline()
	most := time.Until(end) / rest // of ctx's time, which a longer first step must leave to the others too
	if budget <= 0 {
		return most, ends
	}
	d = time.Until(start.Add(budget)) / rest
	if first {
		d = max(d, budget/time.Duration(count)*time.Duration(r.times(j)))
	}
	if ends {
		d = min(d, most)
	}
	return d, true
}

// A first step that is cut gets moreTimes as long in the next Run, up to mostTimes its share.
const (
	moreTimes = 4
	mostTimes = 16
)

// jobKey is a job over the Runs of one Runner.
type jobKey struct {
	workspace core.WorkspaceID
	purpose   keywrap.Purpose
	version   uint32
}

func (j Job) key() jobKey { return jobKey{j.Workspace, j.Purpose, j.ToVersion} }

func (r *Runner) times(j Job) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return max(r.longer[j.key()], 1)
}

func (r *Runner) giveMore(j Job) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.longer[j.key()] = min(max(r.longer[j.key()], 1)*moreTimes, mostTimes)
}

func (r *Runner) forget(j Job) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.longer, j.key())
}

// resealLocals reseals the Local copies of every purpose with a live job, when the runner owns them. It runs on every
// Run, whatever the steps do: with several gateway instances, another one may hold the job's row for every step, and
// each instance's own copy must still move before the job retires the version under it.
func (r *Runner) resealLocals(ctx context.Context, wsp core.WorkspaceID, jobs []Job) error {
	if !r.cfg.OwnsLocal {
		return nil
	}
	var errs []error
	for _, j := range jobs {
		if !j.Live() {
			continue
		}
		for _, l := range r.cfg.Local {
			if l.Purpose() != j.Purpose {
				continue
			}
			if err := l.Reseal(ctx, wsp); err != nil {
				errs = append(errs, fmt.Errorf("reseal %s: %w", l.Name(), err)) // the job retires nothing before it is done
			}
		}
	}
	return errors.Join(errs...)
}

func (r *Runner) sources(p keywrap.Purpose) []Source {
	var out []Source
	for _, s := range r.cfg.Sources {
		if s.Purpose() == p {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b Source) int { return strings.Compare(a.Name(), b.Name()) })
	return out
}

// Step does one unit of a job's work in one transaction: a batch of one source, the end of a pass, or the
// retirement. It reports whether it did any; false when there is nothing to do now or another runner holds the job.
func (r *Runner) Step(ctx context.Context, job Job) (worked bool, err error) {
	wsp, p := job.Workspace, job.Purpose
	var retired []keys.Key
	var done Job
	err = r.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.RewrapJobLock(ctx, string(wsp), string(p), int32(min(job.ToVersion, 1<<31-1)))
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil // another runner holds it, or it's gone
		}
		j := fromRow(rows[0])
		if !j.Live() {
			return nil
		}
		active, err := r.cfg.Keys.CurrentIn(ctx, q, ids.WorkspaceID(wsp), p)
		if err != nil {
			return err
		}
		if active.Version != j.ToVersion {
			// A newer rotation: its job (Ensure) retires these versions too. An older active version can't happen
			// (versions only rise), but a job must never retire the active key's predecessors for a key that isn't active.
			j.State, j.LastError = StateSuperseded, fmt.Sprintf("version %d is active; its job retires these versions too", active.Version)
			worked = true
			return r.save(ctx, q, j)
		}
		keep := keys.FormatRef(active.Ref)
		switch j.State {
		case StateRewrapping:
			worked = true
			if err := r.batch(ctx, q, &j, keep); err != nil {
				return err
			}
		case StateRewrapped:
			now := r.now()
			if j.RetireAfter != nil && now.Before(*j.RetireAfter) {
				return nil
			}
			left, err := r.left(ctx, q, wsp, p, keep, now)
			if err != nil {
				return err
			}
			j.Remaining = &left
			worked = true
			if left > 0 {
				// Rows written under an older version after the last pass: one more pass.
				r.newPass(&j)
				j.State, j.RewrappedAt, j.RetireAfter = StateRewrapping, nil, nil
				return r.save(ctx, q, j)
			}
			if name, ok, err := r.localsCurrent(store.Join(ctx, q), wsp, p, keep); err != nil {
				return err
			} else if !ok {
				j.LastError = "waiting for the serving gateway to reseal " + name
				worked = false
				return r.save(ctx, q, j)
			}
			if retired, err = r.cfg.Keys.RetireKEKIn(ctx, q, ids.WorkspaceID(wsp), p, j.ToVersion); err != nil {
				return err
			}
			at := now
			j.State, j.RetiredAt, j.LastError = StateRetired, &at, ""
			for _, k := range retired {
				j.RetiredVersions = append(j.RetiredVersions, k.Version)
			}
			if r.cfg.OnRetire != nil {
				if err := r.cfg.OnRetire(ctx, q, wsp, j, retired); err != nil {
					return err
				}
			}
			done = j
		default:
			return nil
		}
		return r.save(ctx, q, j)
	})
	if err != nil {
		return false, fmt.Errorf("rewrap: %s v%d: %w", p, job.ToVersion, err)
	}
	if done.State == StateRetired {
		r.cfg.Log.Info("key versions retired", "purpose", string(p), "active", done.ToVersion, "retired", fmt.Sprint(done.RetiredVersions),
			"moved", done.Moved)
	}
	return worked, nil
}

func (r *Runner) newPass(j *Job) {
	j.Pass++
	j.Source, j.After, j.PassMoved, j.Failed = "", "", 0, 0
}

// batch moves one batch of the job's current source, or ends the pass when every source is done.
func (r *Runner) batch(ctx context.Context, q *store.Queries, j *Job, keep string) error {
	wsp, p := j.Workspace, j.Purpose
	srcs := r.sources(p)
	idx := slices.IndexFunc(srcs, func(s Source) bool { return s.Name() == j.Source })
	if j.Source == "" {
		idx = 0
	}
	now := r.now()
	if idx >= 0 && idx < len(srcs) {
		s := srcs[idx]
		j.Source = s.Name()
		items, err := s.Scan(ctx, q, wsp, keep, j.After, r.cfg.Batch, now)
		if err != nil {
			return fmt.Errorf("scan %s: %w", s.Name(), err)
		}
		for _, it := range items {
			j.After = it.ID
			out, moved, err := r.cfg.Keys.RewrapDEKIn(ctx, q, ids.WorkspaceID(wsp), p, it.Wrapped, it.AAD)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// A row that doesn't open (a version already disabled, a damaged row) stays where it is; the count at
				// the end of the pass keeps the job from retiring anything while it is there.
				j.Failed++
				j.LastError = fmt.Sprintf("%s %s: %v", s.Name(), it.ID, err)
				continue
			}
			if !moved {
				continue
			}
			ok, err := s.Swap(ctx, q, wsp, it, out)
			if err != nil {
				return fmt.Errorf("swap %s %s: %w", s.Name(), it.ID, err)
			}
			if ok {
				j.Moved++
				j.PassMoved++
			}
		}
		if len(items) == r.cfg.Batch {
			return nil // more of this source
		}
		if idx+1 < len(srcs) {
			j.Source, j.After = srcs[idx+1].Name(), ""
			return nil
		}
	}
	// The pass is over: count what is left under older versions, in every source.
	left, err := r.left(ctx, q, wsp, p, keep, now)
	if err != nil {
		return err
	}
	j.Remaining = &left
	switch {
	case left == 0:
		if r.cfg.OwnsLocal {
			for _, l := range r.cfg.Local {
				if l.Purpose() != p {
					continue
				}
				if err := l.Reseal(store.Join(ctx, q), wsp); err != nil {
					return fmt.Errorf("reseal %s: %w", l.Name(), err)
				}
			}
		}
		at, after := now, now.Add(r.cfg.Grace)
		j.State, j.RewrappedAt, j.RetireAfter = StateRewrapped, &at, &after
		if j.Failed == 0 {
			j.LastError = ""
		}
	case j.PassMoved == 0 && j.Failed > 0:
		j.State = StateStuck
		j.LastError = fmt.Sprintf("%d rows don't open under their key version (last: %s); fix or delete them, then keys rewrap run",
			j.Failed, j.LastError)
	case j.Pass >= maxPasses:
		j.State = StateStuck
		j.LastError = fmt.Sprintf("%d passes and %d rows still left", j.Pass, left)
	default:
		r.newPass(j)
	}
	return nil
}

func (r *Runner) left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, p keywrap.Purpose, keep string, now time.Time) (int64, error) {
	var n int64
	for _, s := range r.sources(p) {
		c, err := s.Left(ctx, q, wsp, keep, now)
		if err != nil {
			return 0, fmt.Errorf("count %s: %w", s.Name(), err)
		}
		n += c
	}
	return n, nil
}

// localsCurrent reports whether every Local copy of the purpose is under keep; when not, the first that isn't.
func (r *Runner) localsCurrent(ctx context.Context, wsp core.WorkspaceID, p keywrap.Purpose, keep string) (string, bool, error) {
	for _, l := range r.cfg.Local {
		if l.Purpose() != p {
			continue
		}
		if r.cfg.OwnsLocal {
			if err := l.Reseal(ctx, wsp); err != nil {
				return "", false, fmt.Errorf("reseal %s: %w", l.Name(), err)
			}
		}
		ok, err := l.Current(ctx, wsp, keep)
		if err != nil {
			return "", false, fmt.Errorf("check %s: %w", l.Name(), err)
		}
		if !ok {
			return l.Name(), false, nil
		}
	}
	return "", true, nil
}

// Resume puts the workspace's stuck jobs back to work from a new pass; it returns how many.
func Resume(ctx context.Context, st *store.Store, wsp core.WorkspaceID, now time.Time) (int64, error) {
	var n int64
	err := st.WithWorkspace(ctx, ids.WorkspaceID(wsp), func(q *store.Queries) error {
		var err error
		n, err = q.RewrapJobResume(ctx, now.UTC(), string(wsp))
		return err
	})
	return n, err
}

// Left counts, per source, the stored data keys of the workspace not yet under the purpose's active version (keys
// rewrap status).
func Left(ctx context.Context, st *store.Store, km *keys.Manager, srcs []Source, wsp core.WorkspaceID, p keywrap.Purpose, now time.Time) (map[string]int64, error) {
	out := map[string]int64{}
	err := st.WithWorkspace(ctx, ids.WorkspaceID(wsp), func(q *store.Queries) error {
		active, err := km.CurrentIn(ctx, q, ids.WorkspaceID(wsp), p)
		if err != nil {
			return err
		}
		keep := keys.FormatRef(active.Ref)
		for _, s := range srcs {
			if s.Purpose() != p {
				continue
			}
			n, err := s.Left(ctx, q, wsp, keep, now)
			if err != nil {
				return err
			}
			out[s.Name()] = n
		}
		return nil
	})
	return out, err
}
