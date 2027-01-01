package events

import (
	"bytes"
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
// active). Every active watch, and every watch paused by policy, that was last decided under another version or, where an
// app manages the workspace, under another ceiling is evaluated again for its owner (the principal it was created or last
// resumed with) under the present ones. An active watch that no
// longer gets allow is paused (reason policy, watch.paused); one paused by policy that gets allow again resumes
// (watch.resumed), on the source of its key. An active one that reads by a source for the other use, where the service has a rule about
// agents, is evaluated too, and gets its own (toUse), and so is one that waits for room (reason no_room).
// A watch whose connection or op is no longer visible to its owner, or
// whose owner can't be rebuilt, counts as not allowed. In a workspace that may not be used none resumes, and the paused
// ones stay to be evaluated. It returns how many watches it paused.
//
// The stored version, not a scan, says what is left to do: a watch created or changed while an activation's scan
// runs keeps the version it was evaluated under, so the next Round evaluates it.
func (s *Watches) Reevaluate(ctx context.Context, wsp core.WorkspaceID, pv [32]byte) (int, error) {
	var hash []byte
	if pv != ([32]byte{}) {
		hash = pv[:]
	}
	n, _, err := s.reevaluate(ctx, wsp, hash, hash)
	return n, err
}

// terms are what a watch is decided under now: the active policy version (nil: none), the ceiling of the managing app (nil:
// none) with the number of its narrowings, and what the watch keeps of both (decidedUnder).
type terms struct {
	hash       []byte
	ceiling    *core.AppCeiling
	narrowings int64
	under      []byte
}

// termsOf reads the ceiling. began is from before that: a ceiling lowered in between then refuses the grants of the evaluation.
func (s *Watches) termsOf(ctx context.Context, wsp core.WorkspaceID, hash, version []byte, began core.Begun) (terms, error) {
	c, err := s.cfg.Ceiling(ctx, wsp)
	if err != nil { // a watch isn't judged without it, neither to pause nor to resume
		return terms{}, err
	}
	under, err := decidedUnder(version, c)
	return terms{hash, c, began.Narrowings, under}, err
}

func (s *Watches) present(ctx context.Context, wsp core.WorkspaceID) (terms, error) {
	began, _, err := s.cfg.InUse.Now(ctx, wsp)
	if err != nil {
		return terms{}, err
	}
	hash, version, err := s.activeHash(ctx, wsp)
	if err != nil {
		return terms{}, err
	}
	return s.termsOf(ctx, wsp, hash, version, began)
}

// reevaluate also returns how long until a watch whose evaluation failed may be tried again, 0 when none waits.
func (s *Watches) reevaluate(ctx context.Context, wsp core.WorkspaceID, hash, version []byte) (paused int, wait time.Duration, err error) {
	after := ""
	began, may, merr := s.cfg.InUse.Now(ctx, wsp)
	errs := []error{merr}
	now, err := s.termsOf(ctx, wsp, hash, version, began)
	if err != nil {
		return 0, 0, errors.Join(merr, err)
	}
	for {
		var rows []store.Watch
		if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
			rows, err = q.WatchesForReevaluation(ctx, store.WatchesForReevaluationParams{WorkspaceID: string(wsp), After: after,
				Resume: may, Epoch: began.Stops, Hash: now.under, Ruled: s.cfg.Kinds.ruled(), Lim: reevalPage})
			return err
		}); err != nil {
			return paused, 0, err
		}
		for _, r := range rows {
			if left := s.mayTryIn(r.ID); left > 0 {
				if wait == 0 || left < wait {
					wait = left
				}
				continue
			}
			n, err := s.reevaluateOne(ctx, wsp, r, now)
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
	return paused, wait, errors.Join(errs...)
}

// mayTryIn returns how long until a watch whose re-evaluation failed may be tried again (exponential backoff), 0 or less
// when it may now.
func (s *Watches) mayTryIn(id string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.failures[id]
	if !ok {
		return 0
	}
	return f.next.Sub(s.cfg.Clock.Now())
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

// ownerOfRow reads what snapshot wrote.
func ownerOfRow(b json.RawMessage) (core.Principal, error) {
	var k keptOwner
	err := json.Unmarshal(b, &k)
	k.Principal.WithoutAgent = k.WithoutAgent
	return k.Principal, err
}

// ownerPrincipal is the principal a watch acts for outside a request.
func ownerPrincipal(r store.Watch) (core.Principal, error) {
	p, err := ownerOfRow(r.Principal)
	if err != nil || p.Workspace == "" || string(p.Workspace) != r.WorkspaceID ||
		p.ID == "" || len(p.Chain.IDs) == 0 || string(p.Chain.IDs[0]) != r.RootPrincipalID {
		return core.Principal{}, kelso.New(problem.Internal, "watch principal")
	}
	p.ManagedEpoch = r.ManagedEpoch
	return p, nil
}

// reevaluateOne evaluates one watch under now and applies the outcome. A watch whose owner can't be rebuilt is
// paused at once; one whose evaluation fails internally maxEvalFailures times in a row is paused too (fail
// closed), and is otherwise tried again later with backoff.
func (s *Watches) reevaluateOne(ctx context.Context, wsp core.WorkspaceID, r store.Watch, now terms) (int, error) {
	p, err := ownerPrincipal(r)
	p.Ceiling, p.ManagedNarrowings = now.ceiling, now.narrowings
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "watch paused: its owner can't be rebuilt", "watch", r.ID)
		return s.apply(ctx, wsp, r, now.under, false, plan{}, core.Principal{}, false)
	}
	allowed, pl, err := s.allowedFor(ctx, p, r, now.hash)
	if err != nil {
		if s.failed(r.ID) < maxEvalFailures {
			return 0, err
		}
		// Fail closed, and keep trying with backoff: the version isn't recorded, so a later run that can evaluate
		// it resumes it on allow.
		s.cfg.Log.WarnContext(ctx, "watch paused: its evaluation keeps failing", "watch", r.ID, "err", err.Error())
		return s.apply(ctx, wsp, r, now.under, false, plan{}, p, true)
	}
	s.succeeded(r.ID)
	return s.apply(ctx, wsp, r, now.under, allowed, pl, p, false)
}

// apply records a re-evaluation's outcome for a watch: pause, resume, and the decision and what it was made
// under (not with retry: an internal failure's pause is evaluated again later). A watch that changed since it was
// read is left alone: whatever changed it stored what it was evaluated under, and a run that finds that
// stale evaluates it again.
func (s *Watches) apply(ctx context.Context, wsp core.WorkspaceID, r store.Watch, under []byte, allowed bool, pl plan,
	p core.Principal, retry bool) (int, error) {
	active := r.Status == string(core.WatchActive)
	var row store.Watch
	waits := !active && r.PausedReason != nil && *r.PausedReason == string(core.PauseNoRoom)
	agent := p.Use() != core.UseWithoutAgent
	holds := pl.rule != nil && !s.cfg.Clock.Now().Before(pl.rule.Since())
	changed, reason := "", core.PausePolicy
	noRoom := false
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
				PolicyVersion: under, Now: s.cfg.Clock.Now(), WorkspaceID: string(wsp), ID: r.ID})
		}
		switch {
		case active && !allowed, waits && pl.decision.Outcome != "" && !allowed, waits && allowed && agent && holds:
			if allowed {
				reason = core.PauseProviderRule
			}
			changed = "watch.paused"
			if err := s.pause(ctx, q, wsp, row, reason, ""); err != nil {
				return err
			}
			return evaluated()
		case waits && !allowed:
			return nil // not by the policy, a disabled connection for example: the next round looks again
		case !active && allowed:
			if err := subscriptionOwned(ctx, q, wsp, core.SubscriptionID(row.SubscriptionID), ownerOf(p)); err != nil {
				return evaluated()
			}
			pl.under = under
			if err := s.resume(ctx, q, wsp, row, p, pl, "", false); err != nil {
				if kelso.CodeOf(err) == problem.LimitExceeded {
					if waits {
						return nil // the next round tries again
					}
					return evaluated() // stays paused: resuming would break a limit
				}
				return err
			}
			changed = "watch.resumed"
			return nil
		case active:
			moved, err := s.toUse(ctx, q, p, pl, row)
			if err != nil {
				noRoom = kelso.CodeOf(err) == problem.LimitExceeded
				return err
			}
			if moved {
				changed = "source"
			}
		}
		return evaluated()
	})
	if noRoom {
		if agent {
			if holds || !pl.ownUse { // it may not read at all any more, or the agents' source has no place for it yet
				reason = core.PauseNoRoom
				if holds {
					reason = core.PauseProviderRule
				}
				return s.pauseAll(ctx, wsp, []string{r.ID}, reason, false, func(now store.Watch) bool {
					return now.UpdatedAt.Equal(r.UpdatedAt)
				})
			}
		} else if holds {
			// The agents' watches on its source get nothing any more and must not keep this one from reading.
			if n, err := s.pauseAgentsOn(ctx, wsp, r.SourceID); n > 0 || err != nil {
				if err != nil {
					return n, err
				}
				m, err := s.apply(ctx, wsp, r, under, allowed, pl, p, retry)
				return n + m, err
			}
		}
		// It goes on sharing, and the next round tries again.
		pl.ownUse = false
		return s.apply(ctx, wsp, r, under, allowed, pl, p, retry)
	}
	if errors.Is(err, errByReset) {
		return 0, nil // its agent got a new key meanwhile: it waits for the person
	}
	if err != nil {
		return 0, err
	}
	switch changed {
	case "watch.paused":
		s.notify(ctx, wsp, row, changed, reason)
		return 1, nil
	case "watch.resumed":
		s.takeUp(ctx, wsp)
		s.notify(ctx, wsp, row, changed, "")
		s.syncSources(ctx, wsp)
	case "source":
		s.takeUp(ctx, wsp)
		s.syncSources(ctx, wsp)
	}
	return 0, nil
}

// toUse gives the active watch row a source for the use of its owner p, if its source is for the other (05 The use of a caller),
// and reports whether it did. The source itself changes where it can, and polls on from where it is. One that also feeds a watch
// of the other use stays, and this watch gets one of its own, which begins now. Without a rule of the service about agents, without
// room or while the broker can't be told, it stays; but a source that an agent's watch reads by counts as an agent's.
func (s *Watches) toUse(ctx context.Context, q *store.Queries, p core.Principal, pl plan, row store.Watch) (bool, error) {
	without := p.Use() == core.UseWithoutAgent
	if without && !pl.ownUse {
		return false, nil
	}
	pl.strict = true
	rows, err := q.SourceGet(ctx, row.WorkspaceID, row.SourceID)
	if err != nil || len(rows) == 0 || rows[0].WithoutAgent == without {
		return false, err
	}
	// The subscription is locked before the source, as everywhere.
	if _, err := q.SubGetForUpdate(ctx, row.WorkspaceID, row.SubscriptionID); err != nil {
		return false, err
	}
	if err := q.SourceLockConnection(ctx, row.WorkspaceID, row.ConnectionID); err != nil {
		return false, err
	}
	now, to := s.cfg.Clock.Now(), row.SourceID
	n, err := q.SourceSetUse(ctx, without, now, row.WorkspaceID, row.SourceID)
	if err == nil && n == 0 && !pl.ownUse {
		n, err = q.SourceForAgents(ctx, now, row.WorkspaceID, row.SourceID)
	}
	if err != nil {
		return false, err
	}
	if n == 0 {
		src, err := s.source(ctx, q, p, pl, core.WatchID(row.ID))
		if err != nil {
			return false, err
		}
		to = string(src.ID)
		if err := q.WatchSetSource(ctx, to, now, row.WorkspaceID, row.ID); err != nil {
			return false, err
		}
		if err := q.EventsToNewSource(ctx, to, row.WorkspaceID, row.SubscriptionID, row.SourceID); err != nil {
			return false, err
		}
		if err := s.cfg.Sources.Release(ctx, q, p.Workspace, core.SourceID(row.SourceID)); err != nil {
			return false, err
		}
	}
	return true, s.audit(ctx, q, p.Workspace, EventWatchUpdated, now, map[string]any{"watch": row.ID, "reason": "use_changed",
		"use": string(p.Use()), "source": to, "chain": row.Chain, "client": row.Client})
}

// allowedFor evaluates a stored watch for p under hash. Errors that mean the owner can no longer see the connection
// or the op, or describe the arguments, are a refusal; only internal failures are errors. Without events:watch, for the
// owner or under the ceiling, none is allowed; the watch resumes when it is given back.
func (s *Watches) allowedFor(ctx context.Context, p core.Principal, r store.Watch, hash []byte) (bool, plan, error) {
	if mayOwn(p) != nil || p.Ceiling != nil && !p.Ceiling.AllowsScope(core.ScopeEventsWatch) {
		return false, plan{}, nil
	}
	con, err := s.cfg.Catalog.Connection(ctx, p, r.ConnectionID)
	if err != nil {
		return false, plan{}, internalOnly(err)
	}
	k, err := s.kindOf(ctx, p.Workspace, con, r.Kind)
	if err != nil {
		return false, plan{}, internalOnly(err)
	}
	pl := plan{con: con, kind: k, args: r.Args}
	s.setUse(ctx, p, &pl)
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

// internalOnly keeps internal errors and drops a refusal of the evaluation. A refusal of the live check, also one that couldn't
// be made, says nothing about the policy and is kept too: the next round asks again, or finds the stop (Enforce).
func internalOnly(err error) error {
	var ke *kelso.Error
	if !errors.As(err, &ke) {
		return err
	}
	switch ke.Code {
	case problem.Internal, problem.CheckUnavailable, problem.AppStopped, problem.WorkspaceSuspended, problem.WorkspaceDeleting:
		return err
	case problem.Conflict:
		if ke.Detail == core.StoppedSince || ke.Detail == core.NarrowedSince {
			return err
		}
	}
	return nil
}

// Enforce pauses what the owner's standing no longer allows, outside policy: watches on a disabled or removed
// connection (reason connection), watches whose owner's token family is revoked, gone or past its absolute end
// (reason revoked; an idle expiry doesn't pause: a new login of the same owner reads the same queue), watches
// whose root lost its standing or its connection visibility, or whose family lost events:watch (reason membership),
// watches on a source that has been failing for SourceFailingGrace (reason source_failing, or provider_rule where that is why), watches made or last
// resumed before the workspace's last stop (reason stopped): those get nothing already, and without the pause nobody
// would see it; and every watch of a workspace that is being deleted (reason stopped): its connections stay active for a
// restore, and only without a watch the broker is told to end its polls and streams. It returns how many it paused.
func (s *Watches) Enforce(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	return s.enforce(ctx, wsp, true)
}

func (s *Watches) enforce(ctx context.Context, wsp core.WorkspaceID, visibility bool) (int, error) {
	type pauseSet struct {
		ids    []string
		reason core.WatchPauseReason
		before bool // only those from before the last stop
		closed bool // only while the workspace is closed
	}
	var sets []pauseSet
	now, _, merr := s.cfg.InUse.Now(ctx, wsp) // the numbers hold also while the workspace may not be used
	if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		con, err := q.WatchesOnInactiveConnections(ctx, string(wsp))
		if err != nil {
			return err
		}
		// Those that somebody or the policy had paused before: the person has to see that they wait for them, too.
		if err := q.WatchesPausedBeforeAReset(ctx, string(wsp)); err != nil {
			return err
		}
		rev, err := q.WatchesOfRevokedFamilies(ctx, string(wsp))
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
		closed, err := q.WatchesOfClosedWorkspace(ctx, string(wsp))
		if err != nil {
			return err
		}
		var over, reset, failing, ruled []string
		for _, r := range fail {
			if r.ByRule {
				ruled = append(ruled, r.ID)
			} else {
				failing = append(failing, r.ID)
			}
		}
		for _, r := range rev {
			if r.ByReset {
				reset = append(reset, r.ID)
			} else {
				over = append(over, r.ID)
			}
		}
		// The reset first: with another reason the agent could resume what the old key had made.
		sets = []pauseSet{{ids: reset, reason: core.PauseReset}, {ids: con, reason: core.PauseConnection}, {ids: closed, reason: core.PauseStopped, closed: true},
			{ids: over, reason: core.PauseRevoked}, {ids: mem, reason: core.PauseMembership}, {ids: failing, reason: core.PauseSourceFailing},
			{ids: ruled, reason: core.PauseProviderRule}}
		if merr == nil {
			old, err := q.WatchesFromBeforeAStop(ctx, string(wsp), now.Stops)
			if err != nil {
				return err
			}
			sets = append(sets, pauseSet{ids: old, reason: core.PauseStopped, before: true})
		}
		return nil
	}); err != nil {
		return 0, err
	}
	n := 0
	errs := []error{merr}
	for _, set := range sets {
		// Else it was resumed meanwhile, after a stop or a restore.
		paused, err := s.pauseAll(ctx, wsp, set.ids, set.reason, set.closed, func(row store.Watch) bool {
			return !set.before || row.ManagedEpoch < now.Stops
		})
		n += paused
		errs = append(errs, err)
	}
	if visibility {
		paused, err := s.enforceVisibility(ctx, wsp)
		n += paused
		errs = append(errs, err)
	}
	return n, errors.Join(errs...)
}

// pauseAll pauses the watches ids that are active and still what they were found for, and returns how many. closed: only
// while the workspace is.
func (s *Watches) pauseAll(ctx context.Context, wsp core.WorkspaceID, ids []string, reason core.WatchPauseReason, closed bool,
	still func(store.Watch) bool) (int, error) {
	n := 0
	var errs []error
	for _, id := range ids {
		var row store.Watch
		done := false
		err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			if closed {
				if err := q.FenceHold(ctx, string(wsp)); err != nil {
					return err
				}
				if is, err := q.FenceClosed(ctx, string(wsp)); err != nil || !is {
					return err
				}
			}
			rows, err := q.WatchGetForUpdate(ctx, string(wsp), id)
			if err != nil || len(rows) == 0 || rows[0].Status != string(core.WatchActive) || !still(rows[0]) {
				return err
			}
			row, done = rows[0], true
			return s.pause(ctx, q, wsp, row, reason, "")
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if done {
			n++
			s.notify(ctx, wsp, row, "watch.paused", reason)
		}
	}
	if n > 0 {
		s.syncSources(ctx, wsp)
	}
	return n, errors.Join(errs...)
}

// pauseAgentsOn pauses the agents' watches on a source because of the service's rule.
func (s *Watches) pauseAgentsOn(ctx context.Context, wsp core.WorkspaceID, source string) (int, error) {
	agents := func(r store.Watch) bool {
		p, err := ownerOfRow(r.Principal)
		return r.SourceID == source && (err != nil || p.Use() != core.UseWithoutAgent)
	}
	var ids []string
	if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.WatchesOfSource(ctx, string(wsp), source)
		for _, r := range rows {
			if agents(r) {
				ids = append(ids, r.ID)
			}
		}
		return err
	}); err != nil {
		return 0, err
	}
	return s.pauseAll(ctx, wsp, ids, core.PauseProviderRule, false, agents)
}

// pauseOf pauses the watches of an owner whose access isn't there any more.
func (s *Watches) pauseOf(ctx context.Context, wsp core.WorkspaceID, owner json.RawMessage) error {
	var ids []string
	reason := core.PauseRevoked
	if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		if ids, err = q.WatchesOfOwner(ctx, string(wsp), owner); err != nil || len(ids) == 0 {
			return err
		}
		reset, err := q.WatchFromBeforeAReset(ctx, string(wsp), ids[0])
		if reset {
			reason = core.PauseReset
		}
		return err
	}); err != nil {
		return err
	}
	_, err := s.pauseAll(ctx, wsp, ids, reason, false, func(row store.Watch) bool { return bytes.Equal(row.Principal, owner) })
	return err
}

// Round keeps one workspace's watches in line: it runs Enforce, and evaluates every watch that was decided
// under another policy version or ceiling than the present one. Enforce comes first, because for a watch from before a stop the evaluation would blame the policy, and
// again after it, because a policy may have taken up a watch that something else keeps paused. Before all, watches of an ended
// access go to another one of the same owner, and those whose access may do something else now are marked for evaluation. It
// returns how long until a watch whose evaluation failed is tried again, 0 when none waits. Policy activations, token
// revocations, membership and connection changes don't call the watch service: the gateway's background work runs Round
// within EnforceInterval of each.
func (s *Watches) Round(ctx context.Context, wsp core.WorkspaceID) (time.Duration, error) {
	var rerr error
	if _, may, _ := s.cfg.InUse.Now(ctx, wsp); may { // else nobody may do anything, for now (Enforce says why it can't tell)
		rerr = errors.Join(s.handOver(ctx, wsp), s.followAccesses(ctx, wsp))
	}
	_, eerr := s.Enforce(ctx, wsp)
	eerr = errors.Join(rerr, eerr)
	hash, version, err := s.activeHash(ctx, wsp)
	if err != nil {
		return 0, errors.Join(eerr, err)
	}
	_, wait, err := s.reevaluate(ctx, wsp, hash, version)
	_, again := s.enforce(ctx, wsp, false)
	return wait, errors.Join(eerr, err, again, s.takeUpNow(ctx, wsp))
}

// handOver gives the watches of an ended access to the one that read their subscription last, if that one still lives: two
// machines with the CLI, two servers of an app (05 The live check). It changes only whose watch it is; the evaluation of the
// same round decides it for the new owner. Without such an access Enforce pauses them, until one reads the subscription.
func (s *Watches) handOver(ctx context.Context, wsp core.WorkspaceID) error {
	var rows []store.WatchesToHandOverRow
	if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		rows, err = q.WatchesToHandOver(ctx, string(wsp))
		return err
	}); err != nil {
		return err
	}
	owners := map[string]*core.Principal{}
	var errs []error
	for _, r := range rows {
		p, asked := owners[r.Family]
		if !asked {
			now, err := s.cfg.Standing(ctx, wsp, core.FamilyID(r.Family))
			if err == nil && mayOwn(now) == nil {
				p = &now
			}
			errs = append(errs, unanswered(err))
			owners[r.Family] = p
		}
		if p == nil {
			continue
		}
		if was, err := ownerOfRow(r.Principal); err != nil || ownerOf(was) != ownerOf(*p) {
			continue // Enforce pauses it
		}
		if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			now := s.cfg.Clock.Now()
			n, err := q.WatchHandOver(ctx, store.WatchHandOverParams{Principal: snapshot(*p), ManagedEpoch: p.ManagedEpoch, Now: now,
				WorkspaceID: string(wsp), ID: r.ID, Was: r.Principal})
			if err != nil || n == 0 {
				return err
			}
			return s.audit(ctx, q, wsp, EventWatchUpdated, now, map[string]any{"watch": r.ID, "reason": "access_ended",
				"chain": chainStrings(p.Chain), "client": ownerOf(*p).Client})
		}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// unanswered is the error of a Standing that doesn't say how the access stands. A workspace that was stopped meanwhile leaves
// nothing to do now, and is no fault of the round: readiness counts those.
func unanswered(err error) error {
	switch kelso.CodeOf(err) {
	case problem.AppStopped, problem.WorkspaceSuspended, problem.WorkspaceDeleting:
		return nil
	}
	return internalOnly(err)
}

// followAccesses gives each watch the rights and the use that its access has now, instead of those with which it was made, and pauses those
// of an access that isn't there any more, whatever ended it. One that has just ended by the clock is left for the round
// after it is recorded, which can hand its watches over; and Enforce finds a person who isn't active.
func (s *Watches) followAccesses(ctx context.Context, wsp core.WorkspaceID) error {
	var owners []json.RawMessage
	if err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		owners, err = q.WatchOwners(ctx, string(wsp))
		return err
	}); err != nil {
		return err
	}
	var errs []error
	for _, o := range owners {
		was, err := ownerOfRow(o)
		if err != nil {
			continue // its evaluation pauses it
		}
		now, err := s.cfg.Standing(ctx, wsp, was.Family)
		if kelso.CodeOf(err) == problem.Unauthenticated {
			errs = append(errs, s.pauseOf(ctx, wsp, o))
			continue
		}
		if err != nil {
			errs = append(errs, unanswered(err))
			continue
		}
		next := was
		next.Level, next.Roles, next.Scopes, next.Constraints = now.Level, now.Roles, now.Scopes, now.Constraints
		next.WithoutAgent = now.WithoutAgent
		if bytes.Equal(snapshot(next), snapshot(was)) {
			continue
		}
		errs = append(errs, s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			return q.WatchOwnerChanged(ctx, snapshot(next), s.cfg.Clock.Now(), string(wsp), o)
		}))
	}
	return errors.Join(errs...)
}
