package browsers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// Finding forgotten browsers (38 Finding forgotten browsers). A gateway that was restored from a backup doesn't know what it
// has started since, and an unclear start may be carried out late. So it asks each provider for everything with its own mark.

const searchEvery = time.Hour

// Why a browser ends, or a profile waits, beside the reasons of a session.
const (
	endRestored = "gateway_restored" // the session ends for it too
	// endOther: the provider lists the browser with another profile than the one it was started in, or with none.
	endOther = "other_profile"
	// endNoID: the provider lists the browser without a usable id, so nothing can end it from here.
	endNoID = "unusable_id"
	// endRanOn: the browser ran on after it was said to have ended.
	endRanOn = "ran_on"
)

// own leaves what this workspace started, whatever the provider was asked for.
func (s *Service) own(list []Browser) (ours []Browser) {
	for _, b := range list {
		if b.Namespace == namespaceOf(s.cfg.Workspace) {
			ours = append(ours, b)
		}
	}
	return ours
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
		providers, err = q.BrowserProviders(ctx, string(s.cfg.Workspace), connectors, s.now())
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
	var errs []error
	for _, b := range s.own(list) {
		errs = append(errs, s.listed(ctx, provider, person, b, begun))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.searched[provider] = begun
	return nil
}

// listed compares a browser that ran after begun with the records.
func (s *Service) listed(ctx context.Context, provider, person string, b Browser, begun time.Time) error {
	return s.tx(ctx, func(q *store.Queries) error {
		id := b.ID
		if !externalRe.MatchString(id) {
			id = ""
		}
		known, err := q.BrowserRunKnown(ctx, string(s.cfg.Workspace), b.Run, id, provider)
		if err != nil {
			return err
		}
		if len(known) > 0 {
			return s.anyRunIn(ctx, q, &known[0], func(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun) error {
				switch {
				case r.ExternalID == nil && p != nil && id == "":
					if r.State == runFreed && r.FreedBy == nil { // it holds nothing any more, so another record has to
						return s.forgotten(ctx, q, p, provider, person, b)
					}
					return p.unusable(r)
				case r.ExternalID == nil && p != nil:
					return p.found(r, b)
				case (r.State == runEnded || r.State == runSaved) && r.EndedAt != nil && r.EndedAt.Before(begun):
					return s.runsAfterAll(ctx, q, p, r)
				case r.State == runRunning && p != nil && b.Profile != "" && b.Profile != deref(p.row.ProviderProfile):
					return p.astray(r, b)
				}
				return nil
			})
		}
		cons, err := q.BrowserProfileAtProvider(ctx, string(s.cfg.Workspace), b.Profile, provider)
		if err != nil {
			return err
		}
		if len(cons) == 0 {
			return s.forgotten(ctx, q, nil, provider, person, b)
		}
		return s.changeIn(ctx, q, cons[0], func(p *profile) error { return s.forgotten(p.ctx, p.q, p, provider, person, b) })
	})
}

// astray ends a running browser that turns out to be in another profile too.
func (p *profile) astray(r *store.BrowserRun, b Browser) error {
	r.State, r.EndReason, r.ListedAs, r.Tries, r.NextTry = runEnding, new(endOther), &b.Profile, 0, &p.now
	if err := p.s.setRun(p.ctx, p.q, r); err != nil {
		return err
	}
	if err := p.s.late(p.ctx, p.q, p, r); err != nil || p.cur == nil || p.cur.ID != deref(r.SessionID) {
		return err
	}
	return p.end(p.cur, "browser_failed")
}

// unusable says once why the profile of a start stays taken: its browser is there, but can't be ended from here.
func (p *profile) unusable(r *store.BrowserRun) error {
	if deref(r.EndReason) == endNoID {
		return nil
	}
	r.EndReason = new(endNoID)
	if err := p.s.setRun(p.ctx, p.q, r); err != nil {
		return err
	}
	return p.s.late(p.ctx, p.q, p, r)
}

// unusableID is the id of the record of a forgotten browser whose own id can't be used. It is computed, so that each search
// finds the record again, with what a person has said about it.
func unusableID(b Browser) string {
	h := sha256.New()
	for _, s := range []string{b.Run, b.Profile, b.ID} {
		h.Write([]byte(hex.EncodeToString([]byte(s)) + "\n"))
	}
	return string(ids.PrefixBrowserRun) + hex.EncodeToString(h.Sum(nil)[:16])
}

// lookForUnusable gives a profile back when the provider no longer lists the browser that could only be watched.
func (s *Service) lookForUnusable(ctx context.Context, r *store.BrowserRun) error {
	at, err := s.adapter(ctx, r.ProviderID)
	there := false
	if err == nil {
		call, cancel := context.WithTimeout(ctx, callTime)
		defer cancel()
		ask := s.runOf(r)
		ask.ID = ""
		var list []Browser
		list, err = at.Find(call, ask)
		there = slices.ContainsFunc(s.own(list), func(b Browser) bool { return unusableID(b) == r.ID })
	}
	return errors.Join(err, s.anyRun(ctx, r, func(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun) error {
		if r.State != runUnclear {
			return nil
		}
		if err != nil || there {
			r.Tries++
			r.NextTry = new(s.now().Add(pause(r.Tries)))
			return s.setRun(ctx, q, r)
		}
		return s.giveBack(ctx, q, p, r, "")
	}))
}

// giveBack is free, also for a browser whose profile nobody knows.
func (s *Service) giveBack(ctx context.Context, q *store.Queries, p *profile, r *store.BrowserRun, by string) error {
	if p != nil {
		return p.free(r, core.PrincipalID(by))
	}
	r.State, r.NextTry, r.FreedBy = runFreed, nil, optional(by)
	return s.setRun(ctx, q, r)
}

// forgotten stores a browser that no record names, and has it ended. It holds its profile if nothing else does. Without a known
// profile it may be in any, so none at that account gets another browser until it is gone (BrowserRunsInTheWay). One without a
// usable id is only watched.
func (s *Service) forgotten(ctx context.Context, q *store.Queries, p *profile, provider, person string, b Browser) error {
	now := s.now()
	r := &store.BrowserRun{WorkspaceID: string(s.cfg.Workspace), ID: ids.New(ids.PrefixBrowserRun), ProviderID: provider, Root: person,
		ExternalID: &b.ID, State: runEnding, SentAt: now, EndReason: new("forgotten")}
	if !b.Started.IsZero() {
		r.StartedAt = &b.Started
	}
	if !externalRe.MatchString(b.ID) {
		r.ID, r.ExternalID, r.State, r.EndReason = unusableID(b), nil, runUnclear, new(endNoID)
	}
	if p != nil {
		held, err := p.holding()
		if err != nil {
			return err
		}
		r.ConnectionID, r.Holds = &p.row.ConnectionID, held == nil
	}
	if n, err := q.BrowserRunInsert(ctx, store.BrowserRunInsertParams{WorkspaceID: r.WorkspaceID, ID: r.ID, ProviderID: r.ProviderID,
		ConnectionID: r.ConnectionID, Root: r.Root, State: r.State, Holds: r.Holds, SentAt: r.SentAt, NextTry: now, ExternalID: r.ExternalID,
		StartedAt: r.StartedAt, EndReason: r.EndReason}); err != nil || n == 0 {
		return err // 0: known already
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
	return p.insert(in)
}

// insert stores a start.
func (p *profile) insert(in store.BrowserRunInsertParams) error {
	n, err := p.q.BrowserRunInsert(p.ctx, in)
	if err == nil && n != 1 {
		err = errors.New("browsers: the start wasn't stored") // so it must not be sent
	}
	return err
}
