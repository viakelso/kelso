package system

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// Readiness check names (16 Observability, /readyz). A check's name and whether it is ok are all the response
// shows; why one fails goes to the gateway's log only (ReadinessConfig.OnChange).
const (
	CheckDatabase  = "database"  // Postgres answers
	CheckKeys      = "keys"      // the key backend holds a current key of every purpose the gateway uses
	CheckSequencer = "sequencer" // the audit sequencer keeps up: no entry waits longer than MaxLag
	// CheckOutbox: no entry of the identity side's audit outbox for the workspace is stuck (ReadinessConfig.Outbox).
	// Advisory (httpapi.Config.AdvisoryChecks): shown failing, the gateway stays ready. A stuck passkey.registered
	// keeps its passkey out of sign-in; the remedy is in 16 Operations, Audit outbox.
	CheckOutbox = "audit_outbox"
	// CheckLosses: no audit entry was lost that the log doesn't say so of yet (ReadinessConfig.Losses). Advisory too.
	CheckLosses = "audit_losses"
	// CheckJobs: no background job keeps failing for a workspace (ReadinessConfig.Jobs). Advisory too.
	CheckJobs = "background_work"
)

// Readiness defaults.
const (
	DefaultReadyTimeout = 2 * time.Second
	DefaultReadyReuse   = time.Second
	DefaultMaxLag       = 30 * time.Second
)

// Pinger is the database side of readiness (store.Store).
type Pinger interface {
	Ping(ctx context.Context) error
}

// KeyBackend is the key backend side of readiness (keywrap.KeyWrapper): Current answers without using a key.
type KeyBackend interface {
	Current(ctx context.Context, workspace keywrap.WorkspaceID, purpose keywrap.Purpose) (keywrap.KeyRef, error)
}

// SequencerLag reports how long the oldest unsequenced audit entry of a workspace has waited; zero when none waits.
type SequencerLag func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error)

// StoreSequencerLag reads the lag from the database (store.Queries.AuditSequencerLag), by the database's clock.
func StoreSequencerLag(tx Tx) SequencerLag {
	return func(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
		var secs float64
		err := tx(ctx, wsp, func(q *store.Queries) error {
			var err error
			secs, err = q.AuditSequencerLag(ctx, string(wsp))
			return err
		})
		if err != nil {
			return 0, err
		}
		return secondsToDuration(secs), nil
	}
}

// secondsToDuration converts a lag in seconds; a negative value (the database clock stepped back) is no lag, and a
// value beyond time.Duration's range or not a number is the largest duration.
func secondsToDuration(secs float64) time.Duration {
	switch {
	case math.IsNaN(secs) || secs >= float64(math.MaxInt64)/float64(time.Second):
		return time.Duration(math.MaxInt64)
	case secs <= 0:
		return 0
	}
	return time.Duration(secs * float64(time.Second))
}

// ReadinessConfig wires a Readiness. Database, Keys and Sequencer are required.
type ReadinessConfig struct {
	Workspace core.WorkspaceID // the gateway's workspace (it serves one)
	Database  Pinger
	Keys      KeyBackend
	Sequencer SequencerLag
	// Outbox, when set, is the audit_outbox check (authn.Service.OutboxHealth): an error when an entry is stuck.
	Outbox func(ctx context.Context) error
	// Losses, when set, is the audit_losses check (audit.Log.LossHealth).
	Losses func(ctx context.Context) error
	// Jobs, when set, is the background_work check (jobs.Runner.Health).
	Jobs func(ctx context.Context) error
	// Purposes are the workspace key purposes the keys check asks the backend for (default keys.Purposes). The
	// deployment's identity key (keywrap.PurposeGatewayIdentity under keywrap.WorkspaceDeployment) is always asked for.
	Purposes []keywrap.Purpose
	// MaxLag is how long an audit entry may wait for the sequencer before the check fails (default 30 s; the
	// sequencer ticks every 50 ms).
	MaxLag time.Duration
	// Timeout bounds one evaluation of all checks, which run concurrently (default 2 s). A check that hasn't
	// answered by then fails.
	Timeout time.Duration
	// Reuse is how long an evaluation answers later probes (default 1 s): /readyz is unauthenticated, so a flood of
	// probes costs at most one evaluation per Reuse, and concurrent probes share one. Negative: every probe evaluates
	// (tests).
	Reuse time.Duration
	// Clock times Reuse (default the system clock).
	Clock core.Clock
	// OnChange receives every change of a check's state, with the reason when it fails: for the gateway's log. The
	// reason is a fixed text or a SQLSTATE, never a message from the database or the key backend.
	OnChange func(check string, failing error)
}

// Readiness evaluates the gateway's readiness checks (16 Observability): its Check is httpapi.Config.Ready. It is
// safe for concurrent use.
type Readiness struct {
	cfg ReadinessConfig

	mu      sync.Mutex // held during an evaluation: concurrent probes wait for it and reuse its result
	at      time.Time
	last    map[string]error
	evalled bool
	state   map[string]bool // the last reported state per check (true: failing), for OnChange
}

// NewReadiness returns a Readiness.
func NewReadiness(cfg ReadinessConfig) (*Readiness, error) {
	if cfg.Database == nil || cfg.Keys == nil || cfg.Sequencer == nil {
		return nil, errors.New("system: readiness needs Database, Keys and Sequencer")
	}
	if cfg.Workspace == "" {
		return nil, errors.New("system: readiness needs the Workspace")
	}
	return newReadiness(cfg), nil
}

// StoreReadiness is the gateway's readiness over its store and key backend, logging every change of a check to log
// (serve's wiring; only outbox, losses and jobs may be nil): Postgres, the keys of the workspace and the gateway identity, the audit
// sequencer's lag read from the store, the audit outbox (outbox, when set) lost entries (losses, when set) and the background work (jobs, when set).
func StoreReadiness(wsp core.WorkspaceID, st *store.Store, kw KeyBackend, outbox, losses, jobs func(context.Context) error, log *slog.Logger) *Readiness {
	return newReadiness(ReadinessConfig{Workspace: wsp, Database: st, Keys: kw, Sequencer: StoreSequencerLag(st.WithWorkspace),
		Outbox: outbox, Losses: losses, Jobs: jobs,
		OnChange: func(check string, failing error) {
			advisory := check == CheckOutbox || check == CheckLosses || check == CheckJobs // shown failing, the gateway stays ready (httpapi.Config.AdvisoryChecks)
			switch {
			case failing != nil && advisory:
				log.Warn("advisory check failing", "check", check, "reason", failing.Error())
			case failing != nil:
				log.Warn("not ready", "check", check, "reason", failing.Error())
			case advisory:
				log.Info("advisory check ok again", "check", check)
			default:
				log.Info("ready again", "check", check)
			}
		}})
}

func newReadiness(cfg ReadinessConfig) *Readiness {
	if cfg.Purposes == nil {
		cfg.Purposes = keys.Purposes
	}
	if cfg.MaxLag <= 0 {
		cfg.MaxLag = DefaultMaxLag
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultReadyTimeout
	}
	if cfg.Reuse < 0 {
		cfg.Reuse = 0
	} else if cfg.Reuse == 0 {
		cfg.Reuse = DefaultReadyReuse
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.OnChange == nil {
		cfg.OnChange = func(string, error) {}
	}
	return &Readiness{cfg: cfg, state: map[string]bool{}}
}

// Check runs the checks, or returns the result of an evaluation less than Reuse old. A nil error means the check
// is ok. The map is the caller's.
//
// The evaluation is detached from ctx (it is bounded by Timeout instead): a probe that gives up doesn't fail the
// checks for the probes that share its result.
func (r *Readiness) Check(ctx context.Context) map[string]error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.cfg.Clock.Now()
	if !r.evalled || now.Sub(r.at) >= r.cfg.Reuse || now.Before(r.at) {
		r.last = r.evaluate(context.WithoutCancel(ctx))
		r.at, r.evalled = r.cfg.Clock.Now(), true
		r.report(r.last)
	}
	return maps.Clone(r.last)
}

// evaluate runs every check concurrently under one deadline. A check that ignores the deadline is reported failing
// and left to finish on its own; every port used here honours its context.
func (r *Readiness) evaluate(ctx context.Context) map[string]error {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	checks := map[string]func(context.Context) error{
		CheckDatabase:  r.database,
		CheckKeys:      r.keys,
		CheckSequencer: r.sequencer,
	}
	if r.cfg.Outbox != nil {
		checks[CheckOutbox] = r.cfg.Outbox
	}
	if r.cfg.Losses != nil {
		checks[CheckLosses] = r.cfg.Losses
	}
	if r.cfg.Jobs != nil {
		checks[CheckJobs] = r.cfg.Jobs
	}
	type result struct {
		name string
		err  error
	}
	done := make(chan result, len(checks)) // buffered: a check that answers after the deadline doesn't block
	for name, fn := range checks {
		go func() { done <- result{name, fn(ctx)} }()
	}
	out := make(map[string]error, len(checks))
	for name := range checks {
		out[name] = errTimeout
	}
	for range checks {
		select {
		case res := <-done:
			out[res.name] = res.err
		case <-ctx.Done():
			return out
		}
	}
	return out
}

// Failure reasons. They are what OnChange sees; the response never carries them.
var (
	errTimeout     = errors.New("no answer within the readiness timeout")
	errUnreachable = errors.New("database unreachable or authentication failed")
)

// errLag fails the sequencer check.
type errLag struct{ lag, max time.Duration }

func (e errLag) Error() string {
	return fmt.Sprintf("an audit entry has waited %s for the sequencer (more than %s)", e.lag.Truncate(time.Second), e.max)
}

// database pings Postgres. The error is reduced to a SQLSTATE or a fixed text: a driver message may name hosts
// and roles.
func (r *Readiness) database(ctx context.Context) error {
	return redact(r.cfg.Database.Ping(ctx))
}

// keys asks the backend for the current key of every purpose the workspace uses and for the gateway identity key.
func (r *Readiness) keys(ctx context.Context) error {
	ask := func(wsp keywrap.WorkspaceID, p keywrap.Purpose) error {
		if _, err := r.cfg.Keys.Current(ctx, wsp, p); err != nil {
			return fmt.Errorf("no current %s key: %w", p, keyReason(err))
		}
		return nil
	}
	if err := ask(keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity); err != nil {
		return err
	}
	for _, p := range r.cfg.Purposes {
		if err := ask(keywrap.WorkspaceID(r.cfg.Workspace), p); err != nil {
			return err
		}
	}
	return nil
}

// keyReason keeps the key backend's sentinel errors and replaces any other message with a fixed text.
func keyReason(err error) error {
	for _, known := range []error{keywrap.ErrNotFound, keywrap.ErrDisabled, context.DeadlineExceeded, context.Canceled} {
		if errors.Is(err, known) {
			return known
		}
	}
	return errors.New("key backend error")
}

// sequencer fails when an audit entry has waited longer than MaxLag.
func (r *Readiness) sequencer(ctx context.Context) error {
	lag, err := r.cfg.Sequencer(ctx, r.cfg.Workspace)
	if err != nil {
		return redact(err)
	}
	if lag > r.cfg.MaxLag {
		return errLag{lag, r.cfg.MaxLag}
	}
	return nil
}

// sqlState is the method a Postgres server error has (pgconn.PgError); this package doesn't import the driver.
type sqlState interface {
	error
	SQLState() string
}

// redact reduces a database error to its SQLSTATE, a deadline, or a fixed text.
func redact(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return errTimeout
	}
	if pg, ok := errors.AsType[sqlState](err); ok && validSQLState(pg.SQLState()) {
		return fmt.Errorf("postgres error SQLSTATE %s", pg.SQLState())
	}
	return errUnreachable
}

// validSQLState accepts the five upper-case letters and digits of a SQLSTATE, so nothing else reaches a log.
func validSQLState(s string) bool {
	if len(s) != 5 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

// report calls OnChange for each check whose state changed since the last evaluation (the first evaluation reports
// only failures).
func (r *Readiness) report(res map[string]error) {
	for name, err := range res {
		failing := err != nil
		prev, seen := r.state[name]
		r.state[name] = failing
		if (seen && prev != failing) || (!seen && failing) {
			r.cfg.OnChange(name, err)
		}
	}
}
