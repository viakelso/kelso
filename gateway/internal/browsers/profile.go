package browsers

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
)

// profile is one profile under its lock.
type profile struct {
	s   *Service
	ctx context.Context // joined to q's transaction
	q   *store.Queries
	now time.Time

	row store.BrowserProfile
	con store.Connection
	// holderOK: its browser host or provider is on. providerOwner is whose the provider is, "" for a shared one.
	holderOK bool
	off      string // what keeps it from being opened (offText), or ""
	// hostGone: somebody said that its browser host doesn't come back. That is final.
	hostGone      bool
	providerOwner string
	// hostConnection is the number of the host's newest connection, to whichever gateway.
	hostConnection int64
	closed         bool                  // the workspace is being deleted
	cur            *store.BrowserSession // the session that has the profile

	dirty bool // row has to be stored
	tell  bool // the host has to hear the wanted state
}

// change runs fn on a profile under its lock, in a transaction of its own, and then tells the host.
func (s *Service) change(ctx context.Context, con string, fn func(p *profile) error) error {
	return s.tx(ctx, func(q *store.Queries) error { return s.changeIn(ctx, q, con, fn) })
}

// changeIn is change in q's transaction. The host hears of it once that has committed.
func (s *Service) changeIn(ctx context.Context, q *store.Queries, con string, fn func(p *profile) error) error {
	rows, err := q.BrowserProfileLock(ctx, string(s.cfg.Workspace), con)
	if err != nil {
		return err
	}
	if len(rows) != 1 {
		return notFound("browser profile")
	}
	p := &profile{s: s, ctx: store.Join(ctx, q), q: q, now: s.now(), row: rows[0]}
	cons, err := q.BrowserProfileConnection(ctx, string(s.cfg.Workspace), con)
	if err != nil {
		return err
	}
	if len(cons) != 1 || cons[0].Connection.ID != con {
		return notFound("browser profile")
	}
	p.con, p.off = cons[0].Connection, offText(cons[0].Connection, cons[0].HolderStatus)
	p.holderOK = cons[0].HolderStatus == "active"
	p.hostGone = p.con.BrowserHostID != nil && cons[0].HolderStatus == "gone"
	p.hostConnection, p.providerOwner, p.closed = cons[0].HostConnection, deref(cons[0].ProviderOwner), cons[0].Closed
	if id := deref(p.row.SessionID); id != "" {
		if p.cur, err = p.session(id); err != nil {
			return err
		}
	}
	leased := p.row.LeaseEnd != nil
	if err := fn(p); err != nil {
		return err
	}
	if p.dirty {
		if err := q.BrowserProfileSet(ctx, store.BrowserProfileSetParams{Number: p.row.Number, Want: p.row.Want, SessionID: p.row.SessionID,
			LeaseEnd: p.row.LeaseEnd, UncertainSince: p.row.UncertainSince, WorkspaceID: string(s.cfg.Workspace), ConnectionID: con}); err != nil {
			return err
		}
	}
	if !leased && p.row.LeaseEnd != nil && s.cfg.Leased != nil {
		store.AfterCommit(p.ctx, func(context.Context) { s.cfg.Leased() })
	}
	if p.tell {
		host := deref(p.con.BrowserHostID)
		number := uint64(p.row.Number) //nolint:gosec // never negative: a CHECK
		store.AfterCommit(p.ctx, func(ctx context.Context) {
			s.line(host).endBelow(con, number)
			s.push(ctx, host, con)
		})
	}
	return nil
}

func (p *profile) session(id string) (*store.BrowserSession, error) {
	rows, err := p.q.BrowserSessionGet(p.ctx, p.row.WorkspaceID, id)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 || rows[0].ConnectionID != p.row.ConnectionID {
		return nil, notFound("browser session")
	}
	return &rows[0], nil
}

// want sets a new wanted state: the current session under a viewer's control, or under its agent's for "".
func (p *profile) want(viewer string) error {
	run := &v1.Running{SessionId: p.cur.ID, Hosts: p.row.Hosts, StartUrl: p.cur.StartUrl, MaxFileBytes: p.row.MaxFileBytes,
		Control: &v1.Running_Agent{Agent: &v1.Agent{}}}
	previous, err := runningOf(p.row)
	if err != nil {
		return err
	}
	if previous != nil && previous.GetSessionId() == p.cur.ID {
		// A control change keeps this session's immutable settings; profile changes apply to the next session.
		run.Hosts, run.MaxFileBytes, run.StartUrl, run.EmptyProfile = previous.Hosts, previous.MaxFileBytes, previous.StartUrl, previous.EmptyProfile
	}
	if viewer != "" {
		run.Control = &v1.Running_ViewerId{ViewerId: viewer}
	}
	j, err := protojson.Marshal(run)
	if err != nil {
		return fmt.Errorf("browsers: wanted state: %w", err)
	}
	p.row.Number++
	p.row.Want, p.dirty, p.tell = j, true, true
	return nil
}

// wantNone sets a new wanted state without a browser.
func (p *profile) wantNone() {
	p.row.Number++
	p.row.Want, p.dirty, p.tell = nil, true, true
}

func (p *profile) lease(end time.Time) {
	p.row.LeaseEnd, p.dirty = &end, true
}

// running is the wanted Running, nil for none.
func (p *profile) running() (*v1.Running, error) { return runningOf(p.row) }

func runningOf(row store.BrowserProfile) (*v1.Running, error) {
	if len(row.Want) == 0 {
		return nil, nil
	}
	run := &v1.Running{}
	if err := protojson.Unmarshal(row.Want, run); err != nil {
		return nil, kelso.New(problem.Internal, "browsers: stored wanted state") // the cause would quote the start address
	}
	return run, nil
}

// next gives the free profile to the first in the queue who may still have it. It reports whether there is one.
func (p *profile) next() (bool, error) {
	if p.uncertainHere() {
		return false, nil
	}
	if p.atProvider() {
		if held, err := p.holding(); err != nil || held != nil {
			return false, err // by a browser without a session that anybody remembers
		}
	}
	queue, err := p.q.BrowserSessionsQueued(p.ctx, p.row.WorkspaceID, p.row.ConnectionID)
	if err != nil {
		return false, err
	}
	for i := range queue {
		b := &queue[i]
		lost, err := "", error(nil)
		if p.waited(b) {
			lost = "waited_too_long"
		} else if lost, err = p.lost(b); err != nil {
			return false, err
		}
		if lost == "" {
			p.cur, p.row.SessionID = b, &b.ID
			if p.atProvider() {
				p.dirty = true
				p.begin()
				return true, nil
			}
			return true, p.want("")
		}
		if err := p.ended(b, lost); err != nil {
			return false, err
		}
	}
	return false, nil
}

func (p *profile) waited(b *store.BrowserSession) bool {
	return b.State == stateWaiting && b.QueuedAt != nil && p.now.Sub(*b.QueuedAt) >= MaxWait
}

// end ends a session. If it has the profile, its browser is asked to stop, and it has ended once that is certain.
func (p *profile) end(b *store.BrowserSession, reason string) error {
	if err := p.endPersonViewers(b); err != nil {
		return err
	}
	switch {
	case b.State == stateEnding || b.State == stateEnded:
		return nil
	case p.cur == nil || p.cur.ID != b.ID:
		return p.ended(b, reason)
	}
	if err := p.q.BrowserSessionEnding(p.ctx, reason, b.WorkspaceID, b.ID); err != nil {
		return err
	}
	p.cur.State = stateEnding
	if p.atProvider() {
		return p.endBrowser(reason)
	}
	if p.row.LeaseEnd == nil {
		p.lease(p.now.Add(Lease)) // for the host's word
	}
	p.wantNone()
	return nil
}

// uncertainHere reports whether nobody can tell if a browser of the profile runs on its worker. Nobody gets the profile then.
func (p *profile) uncertainHere() bool { return p.row.UncertainSince != nil }

// unsure keeps the profile from everybody until its host has said that no browser runs. No time does that.
func (p *profile) unsure() error {
	p.row.LeaseEnd, p.dirty = nil, true
	if p.uncertainHere() {
		return nil
	}
	p.row.UncertainSince = &p.now
	return p.s.audit(p.ctx, p.q, core.AuditConfig, EventUncertain, map[string]any{"connection": p.row.ConnectionID, "host": deref(p.con.BrowserHostID),
		"session": deref(p.row.SessionID)})
}

// stop is for a host that has something else than this gateway knows of. It ends the current session with a state above
// the host's number. The host may run a browser that this gateway, restored from a backup, doesn't remember.
func (p *profile) stop(above int64, reason string) error {
	p.row.Number = max(p.row.Number, above)
	if err := p.unsure(); err != nil {
		return err
	}
	if p.cur == nil || p.cur.State == stateEnding {
		p.wantNone()
		return nil
	}
	return p.end(p.cur, reason)
}

// finish is called when the profile's browser is certainly gone, that of the current session or one nobody knows of.
func (p *profile) finish(reason string) error {
	if p.cur != nil {
		if err := p.ended(p.cur, reason); err != nil {
			return err
		}
	}
	p.cur, p.row.SessionID, p.row.LeaseEnd, p.row.UncertainSince, p.dirty = nil, nil, nil, nil, true
	if found, err := p.next(); found || err != nil {
		return err
	}
	if p.row.Want != nil {
		p.wantNone()
	}
	return nil
}

func (p *profile) ended(b *store.BrowserSession, reason string) error {
	if err := p.endPersonViewers(b); err != nil {
		return err
	}
	if err := p.q.BrowserSessionEnded(p.ctx, reason, p.now, b.WorkspaceID, b.ID); err != nil {
		return err
	}
	if b.State == stateAsked {
		return nil // nobody had it
	}
	if b.EndReason != nil {
		reason = *b.EndReason
	}
	b.State = stateEnded
	return p.s.audit(p.ctx, p.q, core.AuditConfig, EventSessionEnded, map[string]any{"session": b.ID, "connection": b.ConnectionID, "reason": reason})
}

// lost says why a session may not go on, "" if it may. An error means that nobody could tell.
//
// It asks inside the transaction that holds the profile's lock, so it sees every revocation that has committed by then,
// also one from while this renewal waited for the lock.
func (p *profile) lost(b *store.BrowserSession) (string, error) {
	_, lost, err := p.allowed(b)
	return lost, err
}

// allowed is lost, with who has the session.
func (p *profile) allowed(b *store.BrowserSession) (who core.Principal, lost string, err error) {
	switch {
	case p.closed:
		return who, "workspace_closed", nil
	case p.con.Status != "active":
		return who, "profile_off", nil
	case !p.holderOK && p.atProvider():
		return who, "provider_off", nil
	case !p.holderOK:
		return who, "host_off", nil
	}
	if b.PersonID != nil {
		return p.personAllowed(b)
	}
	d := p.s.descriptor(p.con, b.Purpose, b.StartUrl, int(b.LengthS))
	if who, err = p.s.cfg.Tokens.CheckLineage(p.ctx, p.s.cfg.Workspace, core.FamilyID(deref(b.FamilyID)), d); err != nil {
		if c := kelso.CodeOf(err); c == problem.Internal || c == problem.Transient {
			return who, "", err
		}
		return who, "access_ended", nil
	}
	if string(who.Session) != deref(b.WorkSessionID) {
		return who, "access_ended", nil
	}
	x, err := p.s.decide(p.ctx, who, d, true)
	if err != nil {
		return who, "", err
	}
	if x.Outcome == core.OutcomeDeny {
		return who, "policy", nil // an ask is about opening
	}
	return who, "", nil
}

// descriptor is the opening of a profile as policy sees it, without who asks.
func (s *Service) descriptor(con store.Connection, purpose, startURL string, length int) core.Descriptor {
	op := core.OpBrowserOpen()
	return core.Descriptor{Workspace: s.cfg.Workspace, Connection: routing.ConnectionOf(con, nil).Ref, Tier: core.TierOp, Action: core.ActionCall,
		Op: &op, Args: map[string]any{"purpose": purpose, "start_url": startURL, "length_s": length}, Targets: map[string][]string{}, Now: s.now()}
}

// decide asks the policy about d for who. Somebody who can't see the profile gets a deny. A policy that can't be read is an
// error here, not a deny, so that it doesn't end anybody's session.
//
// Opening taints the work session itself. Once it is opened, that taint doesn't count: a rule against tainted sessions would
// end what it has just let in.
func (s *Service) decide(ctx context.Context, who core.Principal, d core.Descriptor, opened bool) (core.Decision, error) {
	ok, err := s.cfg.Members.Visible(ctx, who, d.Connection.ID)
	if err != nil {
		return core.Decision{}, err
	}
	if !ok {
		return core.Decision{Outcome: core.OutcomeDeny}, nil
	}
	d.Principal, d.Session = who, core.SessionRef{ID: who.Session, Taint: core.TaintNone}
	if who.Session != "" {
		if d.Session.Taint, err = s.cfg.Taints.Current(ctx, s.cfg.Workspace, who.Session); err != nil {
			return core.Decision{}, err
		}
		if opened && d.Session.Taint == core.TaintBase {
			d.Session.Taint = core.TaintNone
		}
	}
	x, err := s.cfg.Policy.Explain(ctx, d, core.DecisionContext{})
	return x.Decision, err
}
