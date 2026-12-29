package events

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

const (
	// reevalPage is how many watches one transaction of a re-evaluation reads.
	reevalPage = 200
	// EnforceInterval is the default interval of Watches.Run: a policy activation, a token revocation, a lost
	// membership or a disabled connection pauses the watches it concerns within one interval (23 Watches).
	EnforceInterval = 15 * time.Second
	// maxEvalFailures is how many consecutive internal failures of a watch's re-evaluation pause it (fail closed).
	maxEvalFailures = 3
	// SourceFailingGrace is how long a source may fail before the watches on it pause (reason source_failing).
	SourceFailingGrace = 24 * time.Hour
)

// Reevaluate implements core.WatchService: pv is the hash of the policy version just activated (zero: none is
// active). Every active watch, and every watch paused by policy, whose stored policy version isn't pv is evaluated
// again for its owner (the principal it was created or last resumed with) under pv. An active watch that no
// longer gets allow is paused (reason policy, watch.paused); one paused by policy that gets allow again resumes
// (watch.resumed), on the source of its key. A watch whose connection or op is no longer visible to its owner, or
// whose owner can't be rebuilt, counts as not allowed. It returns how many watches it paused.
//
// The stored version, not a scan, says what is left to do: a watch created or changed while an activation's scan
// runs keeps the version it was evaluated under, so the next run (Run, every EnforceInterval) evaluates it.
func (s *Watches) Reevaluate(ctx context.Context, wsp core.WorkspaceID, pv [32]byte) (int, error) {
	var hash []byte
	if pv != ([32]byte{}) {
		hash = pv[:]
	}
	return s.reevaluate(ctx, wsp, hash)
}

func (s *Watches) reevaluate(ctx context.Context, wsp core.WorkspaceID, hash []byte) (int, error) {
	paused := 0
	after := ""
	var errs []error
	for {
		var rows []store.Watch
		if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
			rows, err = q.WatchesForReevaluation(ctx, string(wsp), after, hash, reevalPage)
			return err
		}); err != nil {
			return paused, err
		}
		for _, r := range rows {
			if !s.mayTry(r.ID) {
				continue
			}
			n, err := s.reevaluateOne(ctx, wsp, r, hash)
			paused += n
			if err != nil {
				errs = append(errs, err)
			}
		}
		if len(rows) < reevalPage {
			break
		}
		after = rows[len(rows)-1].ID
	}
	if paused > 0 {
		s.syncSources(ctx, wsp)
	}
	return paused, errors.Join(errs...)
}

// mayTry reports whether a watch whose re-evaluation failed may be tried again (exponential backoff).
func (s *Watches) mayTry(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.failures[id]
	return !ok || !s.cfg.Clock.Now().Before(f.next)
}

// failed records an internal failure of a watch's re-evaluation and returns how many there were in a row.
func (s *Watches) failed(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.failures[id]
	f.n++
	f.next = s.cfg.Clock.Now().Add(EnforceInterval << min(f.n, 6))
	s.failures[id] = f
	return f.n
}

func (s *Watches) succeeded(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.failures, id)
}

// ownerPrincipal is the principal a watch acts for outside a request.
func ownerPrincipal(r store.Watch) (core.Principal, error) {
	var p core.Principal
	if err := json.Unmarshal(r.Principal, &p); err != nil || p.Workspace == "" || string(p.Workspace) != r.WorkspaceID ||
		p.ID == "" || len(p.Chain.IDs) == 0 || string(p.Chain.IDs[0]) != r.RootPrincipalID {
		return core.Principal{}, kelso.New(problem.Internal, "watch principal")
	}
	return p, nil
}

// reevaluateOne evaluates one watch under hash and applies the outcome. A watch whose owner can't be rebuilt is
// paused at once; one whose evaluation fails internally maxEvalFailures times in a row is paused too (fail
// closed), and is otherwise tried again later with backoff.
func (s *Watches) reevaluateOne(ctx context.Context, wsp core.WorkspaceID, r store.Watch, hash []byte) (int, error) {
	p, err := ownerPrincipal(r)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "watch paused: its owner can't be rebuilt", "watch", r.ID)
		return s.apply(ctx, wsp, r, hash, false, plan{}, core.Principal{}, false)
	}
	allowed, pl, err := s.allowedFor(ctx, p, r, hash)
	if err != nil {
		if s.failed(r.ID) < maxEvalFailures {
			return 0, err
		}
		// Fail closed, and keep trying with backoff: the version isn't recorded, so a later run that can evaluate
		// it resumes it on allow.
		s.cfg.Log.WarnContext(ctx, "watch paused: its evaluation keeps failing", "watch", r.ID, "err", err.Error())
		return s.apply(ctx, wsp, r, hash, false, plan{}, p, true)
	}
	s.succeeded(r.ID)
	return s.apply(ctx, wsp, r, hash, allowed, pl, p, false)
}

// apply records a re-evaluation's outcome for a watch: pause, resume, and the decision and version it was made
// under (not with retry: an internal failure's pause is evaluated again later). A watch that changed since it was
// read is left alone: whatever changed it stored the version it was evaluated under, and a run that finds that
// version stale evaluates it again.
func (s *Watches) apply(ctx context.Context, wsp core.WorkspaceID, r store.Watch, hash []byte, allowed bool, pl plan,
	p core.Principal, retry bool) (int, error) {
	active := r.Status == string(core.WatchActive)
	var row store.Watch
	changed := ""
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.WatchGetForUpdate(ctx, string(wsp), r.ID)
		if err != nil || len(rows) == 0 || !rows[0].UpdatedAt.Equal(r.UpdatedAt) {
			return err
		}
		row = rows[0]
		evaluated := func() error {
			if retry {
				return nil
			}
			return q.WatchSetEvaluated(ctx, store.WatchSetEvaluatedParams{PolicyDecision: decisionJSON(pl.decision),
				PolicyVersion: hash, Now: s.cfg.Clock.Now(), WorkspaceID: string(wsp), ID: r.ID})
		}
		switch {
		case active && !allowed:
			changed = "watch.paused"
			if err := s.pause(ctx, q, wsp, row, core.PausePolicy, ""); err != nil {
				return err
			}
			return evaluated()
		case !active && allowed && row.SubscriptionID != nil:
			if err := subscriptionOwned(ctx, q, wsp, core.SubscriptionID(*row.SubscriptionID), ownerOf(p)); err != nil {
				return evaluated()
			}
			pl.version = hash
			if err := s.resume(ctx, q, wsp, row, p, pl); err != nil {
				if kelso.CodeOf(err) == problem.LimitExceeded {
					return evaluated() // stays paused: resuming would break a limit
				}
				return err
			}
			changed = "watch.resumed"
			return nil
		}
		return evaluated()
	})
	if err != nil {
		return 0, err
	}
	switch changed {
	case "watch.paused":
		s.notify(ctx, wsp, row, changed, core.PausePolicy)
		return 1, nil
	case "watch.resumed":
		s.notify(ctx, wsp, row, changed, "")
		s.syncSources(ctx, wsp)
	}
	return 0, nil
}

// allowedFor evaluates a stored watch for p under hash. Errors that mean the owner can no longer see the connection
// or the op, or describe the arguments, are a refusal; only internal failures are errors.
func (s *Watches) allowedFor(ctx context.Context, p core.Principal, r store.Watch, hash []byte) (bool, plan, error) {
	con, err := s.cfg.Catalog.Connection(ctx, p, r.ConnectionID)
	if err != nil {
		return false, plan{}, internalOnly(err)
	}
	k, err := s.kindOf(ctx, p.Workspace, con, r.Kind)
	if err != nil {
		return false, plan{}, internalOnly(err)
	}
	pl := plan{con: con, kind: k, args: r.Args, version: hash}
	if pl.events, pl.capS, pl.maxLatS, err = watchCap(k, r.Events, int(r.MaxLatencyS), true); err != nil {
		return false, plan{}, nil
	}
	args, err := decodeArgs(r.Args)
	if err != nil {
		return false, plan{}, nil
	}
	if _, pl.argsCBOR, err = canonicalArgs(args); err != nil {
		return false, plan{}, nil
	}
	if pl.decision, err = s.evaluate(ctx, p, con, k, r.Args, hash); err != nil {
		return false, plan{}, internalOnly(err)
	}
	return pl.decision.Outcome == core.OutcomeAllow, pl, nil
}

// internalOnly keeps internal errors and drops the others (a refusal of the evaluation).
func internalOnly(err error) error {
	if c := kelso.CodeOf(err); c != "" && c != problem.Internal {
		return nil
	}
	return err
}

// Enforce pauses what the owner's standing no longer allows, outside policy: watches on a disabled or removed
// connection (reason connection), watches whose owner's token family is revoked, gone or past its absolute end
// (reason revoked; an idle expiry doesn't pause: a new login of the same owner reads the same queue), watches
// whose root user is no longer an active member or whose family lost the events:watch scope (reason membership),
// and watches on a source that has been failing for SourceFailingGrace (reason source_failing). It returns how
// many it paused.
func (s *Watches) Enforce(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	type pauseSet struct {
		ids    []string
		reason core.WatchPauseReason
	}
	var sets []pauseSet
	if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		con, err := q.WatchesOnInactiveConnections(ctx, string(wsp))
		if err != nil {
			return err
		}
		rev, err := q.WatchesOfRevokedFamilies(ctx, string(wsp), s.cfg.Clock.Now())
		if err != nil {
			return err
		}
		mem, err := q.WatchesOfLostStanding(ctx, string(wsp))
		if err != nil {
			return err
		}
		fail, err := q.WatchesOnFailingSources(ctx, string(wsp), s.cfg.Clock.Now().Add(-SourceFailingGrace))
		if err != nil {
			return err
		}
		sets = []pauseSet{{con, core.PauseConnection}, {rev, core.PauseRevoked}, {mem, core.PauseMembership},
			{fail, core.PauseSourceFailing}}
		return nil
	}); err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, set := range sets {
		for _, id := range set.ids {
			var row store.Watch
			done := false
			err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
				rows, err := q.WatchGetForUpdate(ctx, string(wsp), id)
				if err != nil || len(rows) == 0 || rows[0].Status != string(core.WatchActive) {
					return err
				}
				row, done = rows[0], true
				return s.pause(ctx, q, wsp, row, set.reason, "")
			})
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if done {
				n++
				s.notify(ctx, wsp, row, "watch.paused", set.reason)
			}
		}
	}
	if n > 0 {
		s.syncSources(ctx, wsp)
	}
	return n, errors.Join(errs...)
}

// Run keeps one workspace's watches in line until ctx ends (the gateway runs it for every workspace): at start and every
// interval (EnforceInterval when zero) it evaluates every watch whose stored policy version isn't the active one, and
// runs Enforce. Policy activations, token revocations, membership and connection changes don't call the watch service;
// this loop is how they reach the watches, within one interval.
func (s *Watches) Run(ctx context.Context, wsp core.WorkspaceID, interval time.Duration) {
	if interval <= 0 {
		interval = EnforceInterval
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		s.tick(ctx, wsp)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// tick is one round of Run.
func (s *Watches) tick(ctx context.Context, wsp core.WorkspaceID) {
	hash, err := s.activeHash(ctx, wsp)
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "watch policy check", "err", err.Error())
		}
		return
	}
	if _, err := s.reevaluate(ctx, wsp, hash); err != nil && ctx.Err() == nil {
		s.cfg.Log.WarnContext(ctx, "watch re-evaluation", "err", err.Error())
	}
	if _, err := s.Enforce(ctx, wsp); err != nil && ctx.Err() == nil {
		s.cfg.Log.WarnContext(ctx, "watch enforcement", "err", err.Error())
	}
}
