package browsers

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Starting browsers at a provider (38 Starting without an answer). A start is stored first and sent once. One without a clear
// answer may still be carried out later, so it is never sent again, and it holds the profile until its browser turns up, or
// until it is freed. No request is made inside a transaction.

const (
	callTime = 30 * time.Second // for one request to a provider
	// claimTime is how long a gateway has for a run that it has taken. It is longer than its requests.
	claimTime = 2 * time.Minute
	makeTime  = 5 * time.Minute  // after which a profile that isn't finished won't be
	checkTime = 30 * time.Second // between two checks of a session's access
	// notSentPause is between two starts of which the first was never sent.
	notSentPause = time.Minute
	firstLook    = 5 * time.Second // for a start without an answer; then twice as long each time, up to longestPause
	longestPause = 5 * time.Minute
	// lateStart is how much later than its time limit an unclear start frees the profile. No provider promises how late it
	// carries out a request, so this is an assumption.
	lateStart  = time.Hour
	runsAtOnce = 20
)

// The states of a run, as browser_runs keeps them.
const (
	runSending = "sending"
	runUnclear = "unclear"
	runRefused = "refused"
	runRunning = "running"
	runEnding  = "ending"
	runEnded   = "ended"
	runSaved   = "saved"
	runFreed   = "freed"
)

func (p *profile) atProvider() bool { return p.con.BrowserProviderID != nil }

func (p *profile) provider() Provider { return p.s.cfg.Providers[deref(p.row.Provider)] }

// holding is the run that has the profile, or may have it. nil for none.
func (p *profile) holding() (*store.BrowserRun, error) {
	rows, err := p.q.BrowserRunHolding(p.ctx, p.row.WorkspaceID, p.row.ConnectionID)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

func (s *Service) setRun(ctx context.Context, q *store.Queries, r *store.BrowserRun) error {
	return q.BrowserRunSet(ctx, store.BrowserRunSetParams{ExternalID: r.ExternalID, State: r.State, Holds: r.Holds, StartedAt: r.StartedAt,
		SearchedAt: r.SearchedAt, EndedAt: r.EndedAt, EndReason: r.EndReason, FreedBy: r.FreedBy, GoneBy: r.GoneBy, ListedAs: r.ListedAs,
		Tries: r.Tries, NextTry: r.NextTry,
		WorkspaceID: r.WorkspaceID, ID: r.ID})
}

func (s *Service) runOf(r *store.BrowserRun) Run {
	out := Run{Workspace: s.cfg.Workspace, Provider: core.ConnectionID(r.ProviderID), Namespace: namespaceOf(s.cfg.Workspace), ID: r.ID,
		Root: core.PrincipalID(r.Root), Session: deref(r.SessionID), External: deref(r.ExternalID)}
	if r.EndedAt != nil {
		out.Ended = *r.EndedAt
	}
	return out
}

// begin has the browser of the current session started once this transaction has committed.
func (p *profile) begin() {
	s, con := p.s, p.row.ConnectionID
	store.AfterCommit(p.ctx, func(ctx context.Context) {
		ctx = context.WithoutCancel(ctx)
		s.starts.Go(func() {
			if err := s.start(ctx, con); err != nil {
				s.cfg.Log.ErrorContext(ctx, "browser start", "connection", con, "err", err.Error())
			}
		})
	})
}

// start starts a browser for the session whose turn it is, unless there is one or may be one.
func (s *Service) start(ctx context.Context, con string) error {
	if err := s.searchedFor(ctx, con); err != nil {
		return err
	}
	// From before the attempt is stored. A gateway that was stopped in between, for however long, then sends nothing.
	call, cancel := context.WithTimeout(ctx, callTime)
	defer cancel()
	var run *store.BrowserRun
	var at Provider
	var ask Start
	if err := s.change(ctx, con, func(p *profile) (err error) {
		run, ask, err = p.attempt()
		at = p.provider()
		return err
	}); err != nil || run == nil {
		return err
	}
	b, err := Browser{}, ErrNotSent
	// Go's timers stand still while the machine is suspended, so the time of day has to agree.
	if call.Err() == nil && s.now().Sub(run.SentAt) < callTime {
		b, err = at.Start(call, s.runOf(run), ask)
	}
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "browser start", "run", run.ID, "err", err.Error())
	}
	done, cancel := context.WithTimeout(ctx, callTime)
	defer cancel()
	return s.changeRun(done, run.ID, func(p *profile, r *store.BrowserRun) error { return p.answered(r, b, err) })
}

// attempt stores a start that is about to be sent, nil if there is nothing to start.
func (p *profile) attempt() (*store.BrowserRun, Start, error) {
	b, at := p.cur, p.provider()
	if !p.atProvider() || at == nil || b == nil || b.State != stateWaiting {
		return nil, Start{}, nil
	}
	if held, err := p.holding(); err != nil || held != nil {
		return nil, Start{}, err
	}
	who, lost, err := p.allowed(b)
	if err != nil {
		return nil, Start{}, err
	}
	if p.waited(b) {
		lost = "waited_too_long"
	}
	if lost != "" {
		return nil, Start{}, p.end(b, lost)
	}
	if others, err := p.q.BrowserRunsInTheWay(p.ctx, p.row.ConnectionID, b.WorkspaceID); err != nil || len(others) > 0 {
		return nil, Start{}, err // Round asks again
	}
	ask := Start{Profile: deref(p.row.ProviderProfile), Limit: min(at.Longest(), time.Duration(b.LengthS)*time.Second+MaxUnused)}
	root := string(who.Root())
	if p.providerOwner != "" {
		root = p.providerOwner
	}
	p.row.Number++
	p.dirty = true
	next := p.now.Add(claimTime)
	run := &store.BrowserRun{WorkspaceID: b.WorkspaceID, ID: ids.New(ids.PrefixBrowserRun), ProviderID: deref(p.con.BrowserProviderID),
		ConnectionID: &b.ConnectionID, SessionID: &b.ID, Number: &p.row.Number, Root: root, State: runSending, Holds: true, SentAt: p.now, NextTry: &next}
	if ask.Limit > 0 {
		run.LimitS = new(int32(ask.Limit / time.Second)) //nolint:gosec // at most MaxLength and MaxUnused
	}
	return run, ask, p.insert(store.BrowserRunInsertParams{WorkspaceID: run.WorkspaceID, ID: run.ID, ProviderID: run.ProviderID,
		ConnectionID: run.ConnectionID, SessionID: run.SessionID, Number: run.Number, Root: run.Root, State: run.State, Holds: run.Holds,
		LimitS: run.LimitS, SentAt: run.SentAt, NextTry: next})
}

// changeRun is change for the profile of a run, which it reads again under the lock.
func (s *Service) changeRun(ctx context.Context, id string, fn func(p *profile, r *store.BrowserRun) error) error {
	return s.tx(ctx, func(q *store.Queries) error {
		cons, err := q.BrowserRunConnection(ctx, string(s.cfg.Workspace), id)
		if err != nil {
			return err
		}
		if len(cons) != 1 || cons[0] == nil {
			return notFound("browser run")
		}
		return s.changeRunIn(ctx, q, *cons[0], id, fn)
	})
}

func (s *Service) changeRunIn(ctx context.Context, q *store.Queries, con, id string, fn func(p *profile, r *store.BrowserRun) error) error {
	return s.changeIn(ctx, q, con, func(p *profile) error {
		rows, err := q.BrowserRunLock(p.ctx, string(s.cfg.Workspace), id)
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return notFound("browser run")
		}
		return fn(p, &rows[0])
	})
}

// answered stores what came of a start.
func (p *profile) answered(r *store.BrowserRun, b Browser, err error) error {
	switch {
	case externalRe.MatchString(b.ID): // also beside an error: there is one
		if b.Profile == "" { // an answer needn't repeat it
			b.Profile = deref(p.row.ProviderProfile)
		}
		return p.found(r, b)
	case r.State != runSending && r.State != runUnclear:
		return nil // settled since
	case errors.Is(err, ErrNotSent), errors.Is(err, ErrRefused): // also after another gateway has looked and found nothing
		r.State, r.Holds, r.NextTry = runRefused, false, nil
		if errors.Is(err, ErrNotSent) {
			r.NextTry = new(p.now.Add(notSentPause)) // wakes the job, which starts again
		}
		if err := p.s.setRun(p.ctx, p.q, r); err != nil {
			return err
		}
		if errors.Is(err, ErrRefused) && p.cur != nil && p.cur.ID == deref(r.SessionID) {
			return p.finish("browser_failed")
		}
		if p.cur != nil && p.cur.State == stateWaiting {
			return nil // it gets another start, but not at once
		}
		return p.released()
	case r.State == runUnclear:
		return nil // whoever looked has set when to look again
	}
	r.State, r.NextTry = runUnclear, new(p.now.Add(firstLook))
	return p.s.setRun(p.ctx, p.q, r)
}

// endBrowser goes on with the end of the current session. Its browser is asked to stop, if there is one. After a start
// without an answer there may be one later, so the session goes on ending until that is settled.
func (p *profile) endBrowser(reason string) error {
	r, err := p.holding()
	switch {
	case err != nil:
		return err
	case r == nil:
		return p.finish(reason)
	case r.State != runRunning:
		return nil
	}
	r.State, r.EndReason, r.Tries, r.NextTry = runEnding, &reason, 0, &p.now
	return p.s.setRun(p.ctx, p.q, r)
}

// found is called when the browser of a start is there, at once or late. It is used if its session still waits for it and it is in
// the right profile, and ended otherwise. After its profile was freed somebody else may have that, so it is only ended, without holding anything.
func (p *profile) found(r *store.BrowserRun, b Browser) error {
	freed := r.State == runFreed
	if r.ExternalID != nil || r.State != runSending && r.State != runUnclear && !freed {
		return nil
	}
	started := b.Started
	if started.IsZero() {
		started = p.now
	}
	r.ExternalID, r.StartedAt, r.Tries, r.EndReason = &b.ID, &started, 0, nil
	other, waits := b.Profile != deref(p.row.ProviderProfile), !freed && p.cur != nil && p.cur.ID == deref(r.SessionID) && p.cur.State == stateWaiting
	if waits && !other {
		r.State, r.NextTry = runRunning, new(p.now.Add(checkTime))
		if err := p.s.setRun(p.ctx, p.q, r); err != nil {
			return err
		}
		p.cur.State, p.cur.TurnAt = stateReady, &p.now
		end := p.now.Add(time.Duration(p.cur.LengthS)*time.Second + MaxUnused)
		if r.LimitS != nil {
			if hard := started.Add(time.Duration(*r.LimitS) * time.Second); hard.Before(end) {
				end = hard
			}
		}
		p.lease(end)
		return p.save(p.cur)
	}
	r.State, r.NextTry = runEnding, &p.now
	r.EndReason = new("not_wanted")
	if other {
		r.EndReason, r.ListedAs = new(endOther), optional(b.Profile)
	}
	if !r.Holds || other {
		if err := p.s.late(p.ctx, p.q, p, r); err != nil {
			return err
		}
	}
	if err := p.s.setRun(p.ctx, p.q, r); err != nil || !waits {
		return err
	}
	return p.end(p.cur, "browser_failed") // another start would only do the same
}

// released goes on after the profile has no browser any more, and won't get the one that was asked for.
func (p *profile) released() error {
	switch {
	case p.cur == nil:
		_, err := p.next()
		return err
	case p.cur.State == stateEnding:
		return p.finish("closed")
	case p.cur.State == stateWaiting:
		p.begin() // its turn goes on
	}
	return nil
}

// Round does what is due for browsers at providers: it checks those that run, ends those that nobody may have any more, looks
// for those whose start got no answer and for forgotten ones, and starts those that nothing was sent for. A provider that
// hangs holds up only its own runs, for callTime.
func (s *Service) Round(ctx context.Context) error {
	now := s.now()
	var due []store.BrowserRun
	var con []string
	if err := s.tx(ctx, func(q *store.Queries) (err error) {
		if due, err = q.BrowserRunsClaim(ctx, now.Add(claimTime), string(s.cfg.Workspace), now, runsAtOnce); err != nil {
			return err
		}
		con, err = q.BrowserProfilesToStart(ctx, string(s.cfg.Workspace), now.Add(-notSentPause))
		return err
	}); err != nil {
		return err
	}
	var wg sync.WaitGroup
	errs := make([]error, len(due)+len(con)+1)
	wg.Go(func() { errs[len(errs)-1] = s.searchAll(ctx) })
	for i := range due {
		wg.Go(func() { errs[i] = s.work(ctx, &due[i]) })
	}
	for i := range con {
		wg.Go(func() { errs[len(due)+i] = s.start(ctx, con[i]) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (s *Service) work(ctx context.Context, r *store.BrowserRun) error {
	switch r.State {
	case runSending, runUnclear:
		return s.look(ctx, r)
	case runRefused:
		return s.changeRun(ctx, r.ID, func(p *profile, r *store.BrowserRun) error {
			r.NextTry = nil // it only woke the round that starts again
			return s.setRun(p.ctx, p.q, r)
		})
	case runRunning:
		return s.changeRun(ctx, r.ID, (*profile).check)
	case runEnding:
		return s.endRun(ctx, r)
	case runEnded:
		return s.saveRun(ctx, r)
	}
	return nil
}

// look searches for the browser of a start that got no answer. Whoever sent it may have stopped before storing one.
func (s *Service) look(ctx context.Context, r *store.BrowserRun) error {
	if r.SessionID == nil && deref(r.EndReason) == endNoID {
		return s.lookForUnusable(ctx, r)
	}
	var at Provider
	var external string
	if err := s.changeRun(ctx, r.ID, func(p *profile, r *store.BrowserRun) error {
		at, external = p.provider(), deref(p.row.ProviderProfile)
		return nil
	}); err != nil {
		return err
	}
	begun := s.now()
	var list []Browser
	err := errors.New("browsers: no such provider")
	if at != nil {
		call, cancel := context.WithTimeout(ctx, callTime)
		defer cancel()
		ask := s.runOf(r)
		if r.SessionID == nil {
			ask.ID = "" // stands for starts that a restore has forgotten, whose marks nobody knows
		}
		list, err = at.Find(call, ask)
	}
	ours := s.own(list)
	mine := slices.IndexFunc(ours, func(b Browser) bool {
		if r.SessionID != nil {
			return b.Run == r.ID
		}
		return b.Profile == external || b.Profile == ""
	})
	if i := slices.IndexFunc(ours, func(b Browser) bool { return b.Run == r.ID && externalRe.MatchString(b.ID) }); i >= 0 {
		mine = i // rather than one that can't be used
	}
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "browser search", "run", r.ID, "err", err.Error())
	}
	return s.changeRun(ctx, r.ID, func(p *profile, r *store.BrowserRun) error {
		if r.State != runSending && r.State != runUnclear {
			return nil
		}
		if err == nil && mine >= 0 && r.SessionID != nil {
			if externalRe.MatchString(ours[mine].ID) {
				return p.found(r, ours[mine])
			}
			if err := p.unusable(r); err != nil {
				return err
			}
		}
		if r.State == runSending {
			r.State = runUnclear
		}
		r.Tries++
		r.NextTry = new(p.now.Add(pause(r.Tries)))
		if err != nil || mine >= 0 { // the search ends what is there first, if it can
			return s.setRun(p.ctx, p.q, r)
		}
		r.SearchedAt = &begun
		if ok, err := p.freesItself(r, begun); err != nil || !ok {
			return errors.Join(err, s.setRun(p.ctx, p.q, r))
		}
		return p.free(r, "")
	})
}

func pause(tries int32) time.Duration {
	return min(firstLook<<min(tries, 10), longestPause)
}

// freesItself says whether a search that began then, and found nothing, was late enough to give the profile back.
func (p *profile) freesItself(r *store.BrowserRun, searched time.Time) (bool, error) {
	if r.LimitS == nil {
		return false, nil // nothing to count from
	}
	choice, err := p.q.BrowserUnclearStart(p.ctx, p.row.WorkspaceID, p.row.ConnectionID)
	return choice == "free" && !searched.Before(r.SentAt.Add(time.Duration(*r.LimitS)*time.Second+lateStart)), err
}

// free gives the profile back although the browser of an unclear start may still turn up.
func (p *profile) free(r *store.BrowserRun, by core.PrincipalID) error {
	r.State, r.Holds, r.NextTry, r.FreedBy = runFreed, false, nil, optional(string(by))
	if err := p.s.setRun(p.ctx, p.q, r); err != nil {
		return err
	}
	f := map[string]any{"connection": p.row.ConnectionID, "run": r.ID, "session": deref(r.SessionID)}
	if by != "" {
		f["actor"] = string(by)
	}
	if err := p.s.audit(p.ctx, p.q, core.AuditConfig, EventProfileFreed, f); err != nil {
		return err
	}
	return p.released()
}

// Free gives a profile back at once after an unclear start. Its owner can, or for a shared one the workspace's owners and
// admins, who also can if a personal one was removed or its owner has left. They have been told that a browser that still turns
// up can replace newer sign-ins.
func (s *Service) Free(ctx context.Context, by core.Principal, ref string) error {
	return s.managed(ctx, by, ref, func(p *profile, r *store.BrowserRun) error {
		if r == nil || r.State != runUnclear {
			return kelso.New(problem.Conflict, "the browser profile isn't waiting for a start without an answer")
		}
		return p.free(r, by.ID)
	})
}

// managed is change for a person who decides about the profile, with the run that holds it.
func (s *Service) managed(ctx context.Context, by core.Principal, ref string, fn func(p *profile, r *store.BrowserRun) error) error {
	if err := s.here(by); err != nil {
		return err
	}
	row, err := s.decidedBy(ctx, by, ref)
	if err != nil {
		return err
	}
	return s.change(ctx, row.Connection.ID, func(p *profile) error {
		r, err := p.holding()
		if err != nil {
			return err
		}
		return fn(p, r)
	})
}

// decidedBy finds a profile whose browser by may give up. A removed one, by its id, or one whose owner has left would otherwise stay
// taken for ever. Freeing it gives no access to its sign-ins.
func (s *Service) decidedBy(ctx context.Context, by core.Principal, ref string) (row store.BrowserProfileConnectionRow, err error) {
	var gone bool
	if err := s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserProfileConnection(ctx, string(s.cfg.Workspace), ref)
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return notFound("browser profile")
		}
		row = rows[0]
		gone, err = s.abandoned(ctx, q, row.Connection)
		return err
	}); err != nil {
		return row, err
	}
	if gone && (administers(by) || manages(by, row.Connection)) {
		return row, nil
	}
	if row, err = s.profileFor(ctx, by, ref); err == nil && !manages(by, row.Connection) {
		err = kelso.New(problem.PolicyDenied, "only the profile's owner can do this, or an owner or admin for a shared one")
	}
	return row, err
}

// abandoned reports whether con was removed or its owner has left.
func (s *Service) abandoned(ctx context.Context, q *store.Queries, con store.Connection) (bool, error) {
	if con.Status == "removed" || con.OwnerUserID == nil {
		return con.Status == "removed", nil
	}
	n, err := q.BrowserProfileOwnerThere(ctx, string(s.cfg.Workspace), *con.OwnerUserID)
	return n == 0, err
}

func person(p core.Principal) bool { return p.Root() == p.ID && p.ID.Kind() == ids.KindUser }

func administers(p core.Principal) bool {
	return person(p) && (slices.Contains(p.Roles, store.RoleOwner) || slices.Contains(p.Roles, store.RoleAdmin))
}

// manages reports whether p is a person who decides about a profile or its provider.
func manages(p core.Principal, con store.Connection) bool {
	if con.OwnerUserID != nil {
		return person(p) && *con.OwnerUserID == string(p.ID)
	}
	return administers(p)
}
