package browsers

import (
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// Finding forgotten browsers (38 Finding forgotten browsers). A gateway that was restored from a backup doesn't know what it
// has started since, and an unclear start may be carried out late. So it asks each provider for everything with its own mark.

const searchEvery = time.Hour

// endRestored is why a browser and its session end after a restore.
const endRestored = "gateway_restored"

// errOdd: a search like that shows that something of ours runs, but not what.
var errOdd = errors.New("browsers: the provider lists a browser of ours with another profile, or without a usable id")

// own leaves what this workspace started, whatever the provider was asked for, with an error if some of it has no usable id.
func (s *Service) own(list []Browser) (ours []Browser, odd error) {
	for _, b := range list {
		switch {
		case b.Namespace != namespaceOf(s.cfg.Workspace):
		case !externalRe.MatchString(b.ID):
			odd = errOdd
		default:
			ours = append(ours, b)
		}
	}
	return ours, odd
}

// searchedFor has the provider of a profile searched, unless this process has done so lately. Nothing is started before.
func (s *Service) searchedFor(ctx context.Context, con string) error {
	provider := ""
	if err := s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserProfileConnection(ctx, string(s.cfg.Workspace), con)
		if err == nil && len(rows) == 1 {
			provider = deref(rows[0].Connection.BrowserProviderID)
		}
		return err
	}); err != nil || provider == "" {
		return err
	}
	return s.search(ctx, provider)
}

func (s *Service) searchAll(ctx context.Context) error {
	if len(s.cfg.Providers) == 0 {
		return nil
	}
	var connectors, providers []string
	for c := range s.cfg.Providers {
		connectors = append(connectors, c)
	}
	if err := s.tx(ctx, func(q *store.Queries) (err error) {
		providers, err = q.BrowserProviders(ctx, string(s.cfg.Workspace), connectors)
		return err
	}); err != nil {
		return err
	}
	errs := make([]error, 0, len(providers))
	for _, id := range providers {
		errs = append(errs, s.search(ctx, id))
	}
	return errors.Join(errs...)
}

func (s *Service) search(ctx context.Context, provider string) error {
	s.mu.Lock()
	last, ok := s.searched[provider]
	s.mu.Unlock()
	begun := s.now()
	if ok && begun.Sub(last) < searchEvery {
		return nil
	}
	at, err := s.adapter(ctx, provider)
	if err != nil {
		return err
	}
	var person string
	if err := s.tx(ctx, func(q *store.Queries) (err error) {
		person, err = q.BrowserProviderPerson(ctx, string(s.cfg.Workspace), provider)
		return err
	}); err != nil {
		return err
	}
	call, cancel := context.WithTimeout(ctx, callTime)
	defer cancel()
	list, err := at.Find(call, Run{Workspace: s.cfg.Workspace, Provider: core.ConnectionID(provider), Namespace: namespaceOf(s.cfg.Workspace),
		Root: core.PrincipalID(person)})
	if err != nil {
		return err
	}
	ours, odd := s.own(list)
	for _, b := range ours {
		odd = errors.Join(odd, s.listed(ctx, provider, person, b, begun))
	}
	if odd != nil {
		return odd
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.searched[provider] = begun
	return nil
}

// listed compares a browser that ran after begun with the records.
func (s *Service) listed(ctx context.Context, provider, person string, b Browser, begun time.Time) error {
	return s.tx(ctx, func(q *store.Queries) error {
		known, err := q.BrowserRunKnown(ctx, string(s.cfg.Workspace), provider, b.ID, b.Run)
		if err != nil {
			return err
		}
		if len(known) > 0 {
			return s.anyRunIn(ctx, q, &known[0], func(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun) error {
				switch {
				case r.ExternalID == nil && p != nil && b.Profile != deref(p.row.ProviderProfile):
					return errOdd
				case r.ExternalID == nil && p != nil:
					return p.found(r, b)
				case (r.State == runEnded || r.State == runSaved) && r.EndedAt != nil && r.EndedAt.Before(begun):
					return s.runsAfterAll(ctx, q, r)
				}
				return nil
			})
		}
		cons, err := q.BrowserProfileAtProvider(ctx, string(s.cfg.Workspace), provider, b.Profile)
		if err != nil {
			return err
		}
		if len(cons) == 0 {
			return s.forgotten(ctx, q, nil, provider, person, b)
		}
		return s.changeIn(ctx, q, cons[0], func(p *profile) error { return s.forgotten(p.ctx, p.q, p, provider, person, b) })
	})
}

// forgotten stores a browser that no record names, and has it ended. It holds its profile if nothing else does.
func (s *Service) forgotten(ctx context.Context, q *store.Queries, p *profile, provider, person string, b Browser) error {
	now := s.now()
	r := &store.BrowserRun{WorkspaceID: string(s.cfg.Workspace), ID: ids.New(ids.PrefixBrowserRun), ProviderID: provider, Root: person,
		ExternalID: &b.ID, State: runEnding, SentAt: now, EndReason: new("forgotten")}
	if !b.Started.IsZero() {
		r.StartedAt = &b.Started
	}
	if p != nil {
		held, err := p.holding()
		if err != nil {
			return err
		}
		r.ConnectionID, r.Holds = &p.row.ConnectionID, held == nil
	}
	if err := q.BrowserRunInsert(ctx, store.BrowserRunInsertParams{WorkspaceID: r.WorkspaceID, ID: r.ID, ProviderID: r.ProviderID,
		ConnectionID: r.ConnectionID, Root: r.Root, State: r.State, Holds: r.Holds, SentAt: r.SentAt, NextTry: now, ExternalID: r.ExternalID,
		StartedAt: r.StartedAt, EndReason: r.EndReason}); err != nil {
		return err
	}
	return s.late(ctx, q, p, r)
}

// late says in the log that a browser turned up that nobody waited for. Whichever browser of a profile saves last replaces what
// another one saved.
func (s *Service) late(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun) error {
	return s.audit(ctx, q, core.AuditConfig, EventLateBrowser, map[string]any{"connection": deref(r.ConnectionID), "provider": r.ProviderID,
		"run": r.ID, "reason": deref(r.EndReason), "in_use": p != nil && p.cur != nil && p.cur.TurnAt != nil})
}

// Restored is called once after the database was restored from a backup, when every older gateway has stopped. Nobody knows which
// starts were lost, so every profile counts as one with an unclear start from now on, for the longest time that its provider
// has.
func (s *Service) Restored(ctx context.Context) error {
	var cons []string
	if err := s.tx(ctx, func(q *store.Queries) (err error) {
		cons, err = q.BrowserProfilesAtProviders(ctx, string(s.cfg.Workspace))
		return err
	}); err != nil {
		return err
	}
	for _, con := range cons {
		if err := s.change(ctx, con, (*profile).restored); err != nil {
			return err
		}
	}
	return nil
}

func (p *profile) restored() error {
	queue, err := p.q.BrowserSessionsQueued(p.ctx, p.row.WorkspaceID, p.row.ConnectionID)
	if err != nil {
		return err
	}
	if p.cur != nil {
		queue = append(queue, *p.cur)
	}
	for i := range queue { // their approvals may be used up
		if err := p.ended(&queue[i], endRestored); err != nil {
			return err
		}
	}
	p.cur, p.row.SessionID, p.row.LeaseEnd, p.dirty = nil, nil, nil, true
	r, err := p.holding()
	if err != nil {
		return err
	}
	if r == nil {
		return p.mayRun()
	}
	switch r.State {
	case runSending, runUnclear:
		if r.State == runSending { // a trigger allows one step at a time
			r.State = runUnclear
			if err := p.s.setRun(p.ctx, p.q, r); err != nil {
				return err
			}
		}
		r.State, r.Holds, r.NextTry = runFreed, false, nil
		if err := p.s.setRun(p.ctx, p.q, r); err != nil {
			return err
		}
		return p.mayRun()
	case runRunning:
		r.State, r.Tries, r.NextTry = runEnding, 0, &p.now
	}
	r.EndReason = new(endRestored) // this browser holds the profile until it is saved; isSaved goes on from there
	return p.s.setRun(p.ctx, p.q, r)
}

// mayRun holds the profile for a start that the backup doesn't know, as if it had been sent now.
func (p *profile) mayRun() error {
	provider := deref(p.con.BrowserProviderID)
	person, err := p.q.BrowserProviderPerson(p.ctx, p.row.WorkspaceID, provider)
	if err != nil {
		return err
	}
	in := store.BrowserRunInsertParams{WorkspaceID: p.row.WorkspaceID, ID: ids.New(ids.PrefixBrowserRun), ProviderID: provider,
		ConnectionID: &p.row.ConnectionID, Root: person, State: runUnclear, Holds: true, SentAt: p.now, NextTry: p.now.Add(firstLook)}
	if at := p.provider(); at != nil && at.Longest() > 0 {
		in.LimitS = new(int32(at.Longest() / time.Second)) //nolint:gosec // a provider's limit is hours or days
	}
	return p.q.BrowserRunInsert(p.ctx, in)
}
