package browsers

import (
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Ending browsers at a provider (38 Ending). A browser has ended when the provider says so, or some time after the limit that
// it was started with. Until then nobody else gets its profile, whatever kelso's own clock says.

const (
	// limitGrace is how long after a browser's own time limit it counts as ended without the provider's word.
	limitGrace = 5 * time.Minute
	// unconfirmedAfter is how many unanswered tries it takes until the profile counts as uncertain.
	unconfirmedAfter = 5
)

var errNoAdapter = errors.New("browsers: nothing here speaks to this provider")

// adapter is the provider of a run.
func (s *Service) adapter(ctx context.Context, provider string) (at Provider, err error) {
	err = s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.ConnectionGet(ctx, string(s.cfg.Workspace), provider)
		if err == nil && len(rows) == 1 {
			at = s.cfg.Providers[rows[0].Connector]
		}
		return err
	})
	if err == nil && at == nil {
		err = errNoAdapter
	}
	return at, err
}

// anyRun is changeRun, also for a browser whose profile nobody knows. p is nil then.
func (s *Service) anyRun(ctx context.Context, r *store.BrowserRun, fn func(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun) error) error {
	return s.tx(ctx, func(q *store.Queries) error { return s.anyRunIn(ctx, q, r, fn) })
}

func (s *Service) anyRunIn(ctx context.Context, q *store.Queries, r *store.BrowserRun, fn func(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun) error) error {
	if r.ConnectionID != nil {
		return s.changeRunIn(ctx, q, *r.ConnectionID, r.ID, func(p *profile, r *store.BrowserRun) error { return fn(p.ctx, p.q, p, r) })
	}
	rows, err := q.BrowserRunLock(ctx, r.WorkspaceID, r.ID)
	if err != nil || len(rows) != 1 {
		return err
	}
	return fn(ctx, q, nil, &rows[0])
}

// check ends the session of a running browser if it may not go on.
func (p *profile) check(r *store.BrowserRun) error {
	if r.State != runRunning {
		return nil
	}
	if p.cur == nil || p.cur.ID != deref(r.SessionID) {
		r.State, r.EndReason, r.Tries, r.NextTry = runEnding, new("not_wanted"), 0, &p.now
		return p.s.setRun(p.ctx, p.q, r)
	}
	lost := p.over(0) // Sweep looks at the lease
	if lost == "" {
		var err error
		if lost, err = p.lost(p.cur); err != nil {
			return err // nobody could tell, so nothing changes, and it is asked again
		}
	}
	if lost != "" {
		return p.end(p.cur, lost)
	}
	r.NextTry = new(p.now.Add(checkTime))
	return p.s.setRun(p.ctx, p.q, r)
}

// endRun asks the provider to end a browser, and whether it has.
func (s *Service) endRun(ctx context.Context, r *store.BrowserRun) error {
	status := StatusUnknown
	at, err := s.adapter(ctx, r.ProviderID)
	if err == nil {
		ask := func(fn func(ctx context.Context) error) error {
			call, cancel := context.WithTimeout(ctx, callTime)
			defer cancel()
			return fn(call)
		}
		err = ask(func(ctx context.Context) error { return at.End(ctx, s.runOf(r)) })
		// Also after an error: it may have ended already.
		if serr := ask(func(ctx context.Context) (err error) { status, err = at.Status(ctx, s.runOf(r)); return err }); serr != nil {
			status, err = StatusUnknown, errors.Join(err, serr)
		}
	}
	return errors.Join(err, s.anyRun(ctx, r, func(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun) error {
		if r.State != runEnding {
			return nil
		}
		now := s.now()
		// The provider keeps its limit by itself. That counts only from a start that is known, and not against its word.
		overdue := status == StatusUnknown && r.StartedAt != nil && r.LimitS != nil && !now.Before(r.StartedAt.Add(time.Duration(*r.LimitS)*time.Second+limitGrace))
		if status != StatusEnded && status != StatusSaved && !overdue {
			return s.again(ctx, q, r)
		}
		r.State, r.EndedAt, r.Tries, r.NextTry = runEnded, &now, 0, new(now.Add(firstLook))
		if err := s.setRun(ctx, q, r); err != nil || status != StatusSaved {
			return err
		}
		return s.isSaved(ctx, q, p, r)
	}))
}

// again tries later, and says so in the log once it has taken long.
func (s *Service) again(ctx context.Context, q *store.Queries, r *store.BrowserRun) error {
	now := s.now()
	if r.UncertainSince == nil {
		r.UncertainSince = &now
	}
	r.Tries++
	r.NextTry = new(now.Add(pause(r.Tries)))
	if r.Tries == unconfirmedAfter {
		if err := s.audit(ctx, q, core.AuditConfig, EventUncertain, map[string]any{"connection": deref(r.ConnectionID), "provider": r.ProviderID,
			"run": r.ID, "session": deref(r.SessionID), "state": r.State}); err != nil {
			return err
		}
	}
	return s.setRun(ctx, q, r)
}

// saveRun asks whether the profile of a browser that has ended can be used again.
func (s *Service) saveRun(ctx context.Context, r *store.BrowserRun) error {
	status := StatusUnknown
	at, err := s.adapter(ctx, r.ProviderID)
	if err == nil {
		call, cancel := context.WithTimeout(ctx, callTime)
		defer cancel()
		if status, err = at.Status(call, s.runOf(r)); err != nil {
			status = StatusUnknown
		}
	}
	return errors.Join(err, s.anyRun(ctx, r, func(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun) error {
		switch {
		case r.State != runEnded:
			return nil
		case status == StatusSaved:
			return s.isSaved(ctx, q, p, r)
		case status == StatusRuns:
			return s.runsAfterAll(ctx, q, p, r)
		}
		return s.again(ctx, q, r)
	}))
}

// isSaved gives the profile to the next session. After a restore it isn't free yet: another start may have been lost.
// In a workspace that is being deleted an operator who said that the browser is gone has said so of that one too.
func (s *Service) isSaved(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun) error {
	held, kept := r.Holds, r.FreedBy == nil
	r.State, r.Holds, r.Tries, r.NextTry = runSaved, false, 0, nil
	if err := s.setRun(ctx, q, r); err != nil || p == nil || !kept {
		return err
	}
	if held && deref(r.EndReason) == endRestored && (!p.closed || r.GoneBy == nil) {
		return p.mayRun()
	}
	return p.released()
}

// runsAfterAll ends a browser again that was taken for ended. If its profile was given on, somebody else may have it.
func (s *Service) runsAfterAll(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun) error {
	if r.State == runSaved {
		r.EndReason = new(endRanOn)
		if err := s.late(ctx, q, p, r); err != nil {
			return err
		}
	}
	r.State, r.EndedAt, r.Tries, r.NextTry = runEnding, nil, 0, new(s.now())
	return s.setRun(ctx, q, r)
}

// SayEnded is a person's word that a browser of a profile has ended, after a look at the provider's own page. Whoever serves
// it asks for a fresh touch first: if it isn't true, two browsers run in the profile. run is the one that they looked at. The word
// counts for no other one, however late or often it comes.
func (s *Service) SayEnded(ctx context.Context, by core.Principal, ref, run string) error {
	return s.managed(ctx, by, ref, func(p *profile) error {
		r, err := p.run(run)
		switch {
		case err != nil:
			return err
		case r.State == runSaved:
			return nil
		case r.State != runRunning && r.State != runEnding && r.State != runEnded:
			return kelso.New(problem.Conflict, "nobody knows whether this browser ever started")
		}
		return p.s.saidEnded(p.ctx, p.q, p, r, string(by.ID))
	})
}

func (s *Service) saidEnded(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun, by string) error {
	if err := s.audit(ctx, q, core.AuditConfig, EventSaidEnded, map[string]any{"connection": deref(r.ConnectionID), "run": r.ID,
		"session": deref(r.SessionID), "actor": by}); err != nil {
		return err
	}
	if r.State == runRunning && p != nil && p.cur != nil && p.cur.ID == deref(r.SessionID) {
		if err := q.BrowserSessionEnding(ctx, "said_ended", p.cur.WorkspaceID, p.cur.ID); err != nil {
			return err
		}
		p.cur.State = stateEnding
	}
	if r.State != runEnded {
		r.State, r.EndedAt = runEnded, new(s.now())
		if err := s.setRun(ctx, q, r); err != nil {
			return err
		}
	}
	return s.isSaved(ctx, q, p, r)
}

// SayNeverCame is a person's word that nothing came of a start without a provider's guarantee that the profile was freed from,
// after a look at the provider's own page. Whoever serves it asks for a fresh confirmation of this run. It frees nothing. It is the
// same word as SayGone, so a deletion of the workspace doesn't wait for this start either. If the browser turns up, it is ended.
func (s *Service) SayNeverCame(ctx context.Context, by core.Principal, ref, run string) error {
	return s.managed(ctx, by, ref, func(p *profile) error {
		r, err := p.run(run)
		if err != nil || r.GoneBy != nil {
			return err
		}
		if n, err := p.q.BrowserRunNeverCame(p.ctx, string(by.ID), r.WorkspaceID, r.ID); err != nil {
			return err
		} else if n != 1 {
			return kelso.New(problem.Conflict, "only for a released start that nobody can tell the end of")
		}
		return p.s.audit(p.ctx, p.q, core.AuditConfig, EventSaidEnded, map[string]any{"connection": p.row.ConnectionID, "run": r.ID,
			"session": deref(r.SessionID), "actor": string(by.ID)})
	})
}

// SayGone is an operator's word that a browser is gone or will never come, for a workspace that is being deleted: its seal waits
// for each one, and nobody of the workspace may be left to say it. by names the operator.
func (s *Service) SayGone(ctx context.Context, run, by string) error {
	return s.tx(ctx, func(q *store.Queries) error {
		r, err := s.runWith(ctx, q, run)
		if err != nil {
			return err
		}
		return s.anyRunIn(ctx, q, r, func(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun) error {
			if n, err := q.BrowserRunGone(ctx, by, r.WorkspaceID, r.ID); err != nil {
				return err
			} else if n != 1 {
				return kelso.New(problem.Conflict, "the workspace isn't being deleted")
			}
			if r.GoneBy != nil { // said before, and no browser turned up since: that would have taken the word back
				return nil
			}
			r.GoneBy = &by
			switch r.State {
			case runRunning, runEnding, runEnded:
				return s.saidEnded(ctx, q, p, r, by)
			case runUnclear:
				if p != nil {
					return p.free(r, core.PrincipalID(by))
				}
			case runFreed:
				return s.audit(ctx, q, core.AuditConfig, EventSaidEnded, map[string]any{"connection": deref(r.ConnectionID), "run": r.ID,
					"session": deref(r.SessionID), "actor": by})
			}
			return kelso.New(problem.Conflict, "nothing is open about this browser, or its start is still being sent")
		})
	})
}

func (s *Service) runWith(ctx context.Context, q *store.Queries, id string) (*store.BrowserRun, error) {
	cons, err := q.BrowserRunConnection(ctx, string(s.cfg.Workspace), id)
	if err != nil {
		return nil, err
	}
	if len(cons) != 1 {
		return nil, notFound("browser run")
	}
	return &store.BrowserRun{WorkspaceID: string(s.cfg.Workspace), ID: id, ConnectionID: cons[0]}, nil
}

// Address asks the provider where the session's agent connects. The same address comes again each time, because an answer can
// get lost. It is stored nowhere, and no error or log has it.
func (s *Service) Address(ctx context.Context, by core.Principal, id string) (string, error) {
	var run *store.BrowserRun
	var at Provider
	lost := ""
	if err := s.of(ctx, by, id, func(p *profile, b *store.BrowserSession) (err error) {
		if run, err = p.agentRun(b); err != nil {
			return err
		}
		if lost = p.over(0); lost == "" {
			if lost, err = p.lost(b); err != nil {
				return err
			}
		}
		if lost != "" {
			return p.end(b, lost)
		}
		if at = p.provider(); at == nil {
			return asKelso(errNoAdapter)
		}
		return nil
	}); err != nil {
		return "", err
	}
	if lost != "" {
		return "", kelso.New(problem.PolicyDenied, "the browser session ends: "+lost)
	}
	call, cancel := context.WithTimeout(ctx, callTime)
	defer cancel()
	address, err := at.Address(s.judged(call, run), s.runOf(run))
	if err != nil || address == "" {
		return "", kelso.New(problem.Transient, "the provider gave no address; ask again") // its error could quote one
	}
	// The session may have ended while the provider answered.
	if err := s.of(ctx, by, id, func(p *profile, b *store.BrowserSession) error {
		if now, err := p.agentRun(b); err != nil {
			return err
		} else if now.ID != run.ID {
			return kelso.New(problem.Conflict, "the browser changed; ask again")
		}
		if lost = p.over(0); lost == "" {
			if lost, err = p.lost(b); err != nil {
				return err
			}
		}
		if lost != "" {
			return p.end(b, lost)
		}
		if b.State == stateReady {
			b.State, b.ActiveAt = stateActive, &p.now
			if err := p.save(b); err != nil {
				return err
			}
		}
		return p.s.audit(p.ctx, p.q, core.AuditConfig, EventAddressGiven, map[string]any{"session": b.ID, "connection": b.ConnectionID, "principal": string(by.ID)})
	}); err != nil {
		return "", err
	}
	if lost != "" {
		return "", kelso.New(problem.PolicyDenied, "the browser session ends: "+lost)
	}
	return address, nil
}

// agentRun is the running browser that the session's agent has.
func (p *profile) agentRun(b *store.BrowserSession) (*store.BrowserRun, error) {
	if p.atProvider() && p.cur != nil && p.cur.ID == b.ID && (b.State == stateReady || b.State == stateActive) {
		if r, err := p.holding(); err != nil {
			return nil, err
		} else if r != nil && r.State == runRunning && deref(r.SessionID) == b.ID {
			return r, nil
		}
	}
	return nil, kelso.New(problem.Conflict, "the agent doesn't have control of the browser")
}
