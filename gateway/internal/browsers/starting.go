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
	runsAtOnce   = 20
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

// holding is the run that keeps the profile from everybody else. nil for none.
func (p *profile) holding() (*store.BrowserRun, error) {
	rows, err := p.q.BrowserRunHolding(p.ctx, p.row.WorkspaceID, p.row.ConnectionID)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

func (s *Service) setRun(ctx context.Context, q *store.Queries, r *store.BrowserRun) error {
	if r.Tries == 0 && r.FreedBy == nil {
		r.UncertainSince = nil
	}
	return q.BrowserRunSet(ctx, store.BrowserRunSetParams{ExternalID: r.ExternalID, State: r.State, Holds: r.Holds, StartedAt: r.StartedAt,
		SearchedAt: r.SearchedAt, EndedAt: r.EndedAt, EndReason: r.EndReason, FreedBy: r.FreedBy, Tries: r.Tries, NextTry: r.NextTry,
		UncertainSince: r.UncertainSince, WorkspaceID: r.WorkspaceID, ID: r.ID})
}

// judged has the gateway's signer ask, right before a run's request leaves, whether its session may still have the browser
// (05 The live check). A start that it refuses was never sent; the next attempt then ends the session, and says why.
func (s *Service) judged(ctx context.Context, run *store.BrowserRun) context.Context {
	state := run.State
	return core.WithJudge(ctx, core.Judge{May: func(ctx context.Context) error {
		return s.changeRun(ctx, run.ID, func(p *profile, r *store.BrowserRun) error {
			if r.State != state || p.cur == nil || p.cur.ID != deref(r.SessionID) || p.cur.State == stateEnding {
				return kelso.New(problem.Transient, "the browser session is over")
			}
			lost, err := p.lost(p.cur)
			if err == nil && lost != "" {
				err = kelso.New(problem.Transient, "the browser session ends: "+lost)
			}
			return err
		})
	}})
}

func (s *Service) runOf(r *store.BrowserRun) Run {
	out := Run{Workspace: s.cfg.Workspace, Provider: core.ConnectionID(r.ProviderID), Namespace: namespaceOf(s.cfg.Workspace), ID: r.ID,
		Root: core.PrincipalID(r.Root), Session: deref(r.SessionID), External: deref(r.ExternalID), Reason: deref(r.EndReason), Sent: r.SentAt}
	if r.EndedAt != nil {
		out.Ended = *r.EndedAt
	}
	return out
}

// begin has the browser of the current session started once this transaction has committed.
func (p *profile) begin() {
	if p.closed {
		return // Round ends the session
	}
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
		b, err = at.Start(s.judged(call, run), s.runOf(run), ask)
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
	run.OverAt = overAt(at, p.now, ask.Limit)
	_, err = p.q.BrowserRunInsert(p.ctx, store.BrowserRunInsertParams{WorkspaceID: run.WorkspaceID, ID: run.ID, ProviderID: run.ProviderID,
		ConnectionID: run.ConnectionID, SessionID: run.SessionID, Number: run.Number, Root: run.Root, State: run.State, Holds: run.Holds,
		LimitS: run.LimitS, OverAt: run.OverAt, SentAt: run.SentAt, NextTry: next})
	return run, ask, err
}

// overAt is when no browser of a start sent at sent can run any more, by what the provider itself guarantees. nil if it
// guarantees too little: then only its word or a person settles the start, and no time of kelso's own.
func overAt(at Provider, sent time.Time, limit time.Duration) *time.Time {
	if at == nil || limit <= 0 || at.StartsWithin() <= 0 {
		return nil
	}
	return new(sent.Add(callTime + at.StartsWithin() + limit + limitGrace))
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

// found is called when the browser of a start is there, at once or late. It is used if its session still waits for it and it is
// in the right profile, and ended otherwise. After its profile was freed somebody else may have that, so it is only ended, without holding anything.
func (p *profile) found(r *store.BrowserRun, b Browser) error {
	freed := r.State == runFreed
	if r.ExternalID != nil || r.State != runSending && r.State != runUnclear && !freed {
		return nil
	}
	started := b.Started
	if started.IsZero() {
		started = p.now
	}
	r.ExternalID, r.StartedAt, r.Tries = &b.ID, &started, 0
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
		r.EndReason = new(endOther)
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

// released goes on after a browser doesn't keep the profile any more, unless another one does.
func (p *profile) released() error {
	if other, err := p.holding(); err != nil || other != nil {
		return err
	}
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
	var at Provider
	if err := s.changeRun(ctx, r.ID, func(p *profile, r *store.BrowserRun) error {
		at = p.provider()
		return nil
	}); err != nil {
		return err
	}
	begun := s.now()
	var mine *Browser
	runs := false // also one that can't be used, because of its id
	var err error
	if at != nil && at.KeepsMark() && r.SessionID != nil { // without a session it stands for starts whose marks nobody knows
		call, cancel := context.WithTimeout(ctx, callTime)
		defer cancel()
		var list []Browser
		if list, err = at.Find(call, s.runOf(r)); err != nil {
			s.cfg.Log.WarnContext(ctx, "browser search", "run", r.ID, "err", err.Error())
		}
		for i, b := range list {
			if err != nil || b.Namespace != namespaceOf(s.cfg.Workspace) || b.Run != r.ID {
				continue
			}
			runs = true
			if externalRe.MatchString(b.ID) {
				mine = &list[i]
			}
		}
	}
	return s.changeRun(ctx, r.ID, func(p *profile, r *store.BrowserRun) error {
		if r.State != runSending && r.State != runUnclear {
			return nil
		}
		if mine != nil {
			return p.found(r, *mine)
		}
		if r.State == runSending {
			r.State = runUnclear
		}
		if err == nil {
			r.SearchedAt = &begun
		}
		if err := s.again(p.ctx, p.q, r); err != nil || runs || r.OverAt == nil || p.now.Before(*r.OverAt) {
			return err
		}
		if choice, err := p.q.BrowserUnclearStart(p.ctx, p.row.WorkspaceID, p.row.ConnectionID); err != nil || choice != "free" {
			return err
		}
		return p.free(r, "")
	})
}

func pause(tries int32) time.Duration {
	return min(firstLook<<min(tries, 10), longestPause)
}

// free gives the profile back: by itself after a start that is certainly over, or because a person says so. If one that is
// known may still run or save, its end is still asked for.
func (p *profile) free(r *store.BrowserRun, by core.PrincipalID) error {
	r.Holds, r.FreedBy = false, optional(string(by))
	if r.UncertainSince == nil {
		r.UncertainSince = &p.now
	}
	if r.State == runUnclear {
		r.State, r.NextTry = runFreed, nil
	}
	if err := p.s.setRun(p.ctx, p.q, r); err != nil {
		return err
	}
	f := map[string]any{"connection": p.row.ConnectionID, "run": r.ID, "session": deref(r.SessionID), "state": r.State}
	if by != "" {
		f["actor"] = string(by)
	}
	if err := p.s.audit(p.ctx, p.q, core.AuditConfig, EventProfileFreed, f); err != nil {
		return err
	}
	return p.released()
}

// FreeRisk is what a person reads before they free a profile.
const FreeRisk = "The old browser may still be running. If it is, two browsers write to the profile, and the profile may lose its state or mix it up."

// Free gives a profile back at once although nobody can tell whether its last browser still runs or saves. Its owner can, or for
// a shared one the workspace's owners and admins, who also can if a personal one was removed or its owner has left. Whoever
// serves it shows FreeRisk first. run is the browser that they were shown (Uncertain): said twice, it changes nothing more, and
// never the browser of the next session.
func (s *Service) Free(ctx context.Context, by core.Principal, ref, run string) error {
	return s.managed(ctx, by, ref, func(p *profile) error {
		r, err := p.run(run)
		switch {
		case err != nil:
			return err
		case r.FreedBy != nil || r.State == runFreed || r.State == runRefused || r.State == runSaved:
			return nil
		case r.State != runUnclear && r.State != runEnding && r.State != runEnded:
			return kelso.New(problem.Conflict, "the browser profile isn't waiting for a start or an end without an answer")
		}
		return p.free(r, by.ID)
	})
}

// run is one browser of this profile, whether it keeps the profile or not.
func (p *profile) run(id string) (*store.BrowserRun, error) {
	rows, err := p.q.BrowserRunLock(p.ctx, p.row.WorkspaceID, id)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 || deref(rows[0].ConnectionID) != p.row.ConnectionID {
		return nil, notFound("browser run")
	}
	return &rows[0], nil
}

// Uncertain is a browser of a profile of which nobody can tell what it does.
type Uncertain struct {
	// Run is what Free and SayEnded take. Empty for a browser on kelso's own worker: nobody can release its profile, because a new
	// browser would have to wait for the same worker.
	Run string `json:"run"`
	// ReleasedBy is who has freed the profile from it. Empty for the one that keeps the profile from everybody.
	ReleasedBy core.PrincipalID `json:"released_by,omitempty"`
	Since      time.Time        `json:"since"`
	Reason     string           `json:"reason"`
	// Until is when it is over by itself, nil if only the provider's word or a person says so.
	Until *time.Time `json:"until,omitempty"`
}

// uncertain is nil while the provider has answered lately, or the profile's worker can still give its word in time.
func (p *profile) uncertain() (*Uncertain, error) {
	if p.uncertainHere() {
		return &Uncertain{Since: *p.row.UncertainSince, Reason: "its worker hasn't confirmed that no browser of it is left"}, nil
	}
	r, err := p.holding()
	if err != nil || r == nil || r.UncertainSince == nil || r.Tries < unconfirmedAfter {
		return nil, err
	}
	return p.describe(r)
}

func (p *profile) describe(r *store.BrowserRun) (*Uncertain, error) {
	u := &Uncertain{Run: r.ID, ReleasedBy: core.PrincipalID(deref(r.FreedBy)), Since: *r.UncertainSince}
	switch r.State {
	case runEnding:
		u.Reason = "the provider hasn't confirmed that its last browser has ended"
	case runEnded:
		u.Reason = "the provider hasn't confirmed that the profile is saved"
	default:
		u.Reason = "a start got no clear answer, so its browser may run or still come"
		if r.SessionID == nil {
			u.Reason = "the gateway was restored from a backup, and a browser that it doesn't know may run or still come"
		}
		choice, err := p.q.BrowserUnclearStart(p.ctx, p.row.WorkspaceID, p.row.ConnectionID)
		if err != nil {
			return nil, err
		}
		if choice == "free" || r.FreedBy != nil {
			u.Until = r.OverAt
		}
	}
	return u, nil
}

// uncertainText says the same to an agent, and who can release the profile. It is empty if nothing is uncertain.
func (p *profile) uncertainText() (string, error) {
	u, err := p.uncertain()
	if err != nil || u == nil {
		return "", err
	}
	since := "the browser profile is uncertain since " + u.Since.Format(time.RFC3339) + ": " + u.Reason
	if u.Run == "" {
		return since + "; nobody gets it until its worker is back and has said so", nil
	}
	who := "an owner or admin of the workspace"
	if p.con.OwnerUserID != nil {
		who = "the profile's owner"
	}
	return since + "; " + who + " can release it", nil
}

// Uncertain tells whoever may free a profile why it is kept, and which browsers it was freed from that may still
// come, run or save.
func (s *Service) Uncertain(ctx context.Context, by core.Principal, ref string) (out []Uncertain, err error) {
	err = s.managed(ctx, by, ref, func(p *profile) error {
		u, err := p.uncertain()
		if err != nil {
			return err
		}
		if u != nil {
			out = append(out, *u)
		}
		released, err := p.q.BrowserRunReleased(p.ctx, p.row.WorkspaceID, p.row.ConnectionID, p.now)
		if err != nil {
			return err
		}
		for i := range released {
			if u, err = p.describe(&released[i]); err != nil {
				return err
			}
			out = append(out, *u)
		}
		if p.con.OwnerUserID != nil && *p.con.OwnerUserID != string(by.ID) && (!p.atProvider() || len(out) == 0) {
			return notFound("browser profile")
		}
		return nil
	})
	return out, err
}

// managed is change for a person who decides about the profile.
func (s *Service) managed(ctx context.Context, by core.Principal, ref string, fn func(p *profile) error) error {
	if err := s.here(by); err != nil {
		return err
	}
	row, err := s.decidedBy(ctx, by, ref)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(q *store.Queries) error {
		users, err := q.UserHoldForReading(ctx, string(s.cfg.Workspace), string(by.ID))
		if err != nil {
			return err
		}
		if len(users) != 1 || users[0] != "active" {
			return kelso.New(problem.PolicyDenied, "profile management needs an active member")
		}
		roles, err := q.TeamGetUser(ctx, string(s.cfg.Workspace), string(by.ID))
		if err != nil {
			return err
		}
		if len(roles) != 1 {
			return notFound("browser profile")
		}
		fresh := by
		fresh.Roles = roles[0].Roles
		return s.changeIn(ctx, q, row.Connection.ID, func(p *profile) error {
			if !manages(fresh, p.con) {
				if !administers(fresh) {
					return kelso.New(problem.PolicyDenied, "only a current profile manager may do this")
				}
				if p.con.Status != "removed" {
					if p.con.OwnerUserID == nil {
						return kelso.New(problem.PolicyDenied, "only a current profile manager may do this")
					}
					n, err := p.q.BrowserProfileOwnerThere(p.ctx, p.row.WorkspaceID, *p.con.OwnerUserID)
					if err != nil {
						return err
					}
					if n != 0 {
						return notFound("browser profile")
					}
				}
			}
			return fn(p)
		})
	})
}

// decidedBy finds a profile whose browser by may give up. A removed one, by its id, or one whose owner has left would otherwise stay
// taken for ever. Freeing it gives no access to its sign-ins.
func (s *Service) decidedBy(ctx context.Context, by core.Principal, ref string) (row store.BrowserProfileConnectionRow, err error) {
	var left bool
	if err := s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserProfileConnection(ctx, string(s.cfg.Workspace), ref)
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return notFound("browser profile")
		}
		row = rows[0]
		if left = row.Connection.Status == "removed"; left || row.Connection.OwnerUserID == nil {
			return nil
		}
		n, err := q.BrowserProfileOwnerThere(ctx, string(s.cfg.Workspace), *row.Connection.OwnerUserID)
		left = n == 0
		return err
	}); err != nil {
		return row, err
	}
	if left && (administers(by) || manages(by, row.Connection)) {
		return row, nil
	}
	if row, err = s.profileFor(ctx, by, ref); err == nil && !manages(by, row.Connection) {
		err = kelso.New(problem.PolicyDenied, "only the profile's owner can do this, or an owner or admin for a shared one")
	}
	return row, err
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
