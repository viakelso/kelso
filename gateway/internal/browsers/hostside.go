package browsers

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// What a browser host says. Everything here takes the host from its connection, and changes nothing for a profile of
// another one.

// from is who says something: a host, on its connection with this number. The number rises with every connection of the
// host, also over several gateways on one database, so a gateway can tell that a connection has been replaced on another.
type from struct {
	host   string
	number int64
}

var errReplaced = errors.New("browsers: the host has a newer connection")

// ofHost is change for a profile of the host. Any other one is left alone. It returns errReplaced, and changes nothing, if
// the connection isn't the host's newest. It looks under the profile's lock: what a newer connection's Hello does to the
// profile comes either after this or is seen here.
func (s *Service) ofHost(ctx context.Context, f from, con string, fn func(p *profile) error) error {
	return s.tx(ctx, func(q *store.Queries) error {
		cons, err := q.BrowserProfileConnection(ctx, string(s.cfg.Workspace), con)
		if err != nil || len(cons) != 1 || cons[0].Connection.ID != con || deref(cons[0].Connection.BrowserHostID) != f.host {
			return err
		}
		return s.changeIn(ctx, q, con, func(p *profile) error {
			if p.hostConnection != f.number {
				return errReplaced
			}
			return fn(p)
		})
	})
}

// connected gives a new connection of host its number, which ends every older one: errNotLetIn if the host isn't active
// any more.
func (s *Service) connected(ctx context.Context, host string) (f from, err error) {
	f.host = host
	var numbers []int64
	if err := s.tx(ctx, func(q *store.Queries) (err error) {
		numbers, err = q.BrowserHostConnected(ctx, string(s.cfg.Workspace), host)
		return err
	}); err != nil {
		return f, err
	}
	if len(numbers) != 1 {
		return f, errNotLetIn
	}
	f.number = numbers[0]
	return f, nil
}

// hello compares what the host has with what is wanted, and sends it everything that is wanted.
func (s *Service) hello(ctx context.Context, f from, h *v1.Hello) error {
	has := map[string]*v1.ProfileState{}
	for _, p := range h.GetProfiles() {
		has[p.GetProfileId()] = p
	}
	var cons []string
	if err := s.tx(ctx, func(q *store.Queries) (err error) {
		cons, err = q.BrowserProfilesOfHost(ctx, string(s.cfg.Workspace), f.host)
		return err
	}); err != nil {
		return err
	}
	for _, con := range cons {
		if err := s.ofHost(ctx, f, con, func(p *profile) error {
			p.tell = true
			return p.compare(has[con])
		}); err != nil {
			return err
		}
	}
	return nil
}

// compare acts on what a Hello says about the profile, nil for nothing. Only "none" says that a browser is gone.
func (p *profile) compare(st *v1.ProfileState) error {
	number, ok := numberOf(st.GetNumber())
	if !ok || number > p.row.Number {
		return p.behind(number)
	}
	none, over := st.GetPresence() == v1.Presence_PRESENCE_NONE, p.uncertainHere()
	if p.cur != nil {
		over = over || p.cur.State == stateEnding
		// It had a browser that the host doesn't name now. The host may have lost it before it could say that it ran.
		if !over && st.GetSessionId() != p.cur.ID && (p.cur.TurnAt != nil || number == p.row.Number && p.row.Want != nil && st.GetSessionId() == "") {
			if !none {
				if err := p.end(p.cur, "browser_gone"); err != nil {
					return err
				}
				return p.unsure()
			}
			over = true
		}
	}
	if over && none {
		return p.finish("browser_gone")
	}
	return nil
}

// numberOf is a number of the host as the database keeps it.
func numberOf(n uint64) (int64, bool) {
	if n >= math.MaxInt64/2 {
		return 0, false
	}
	return int64(n), true
}

// behind is for a gateway that was restored from a backup. Those that wait end too: their approvals may be used up.
func (p *profile) behind(number int64) error {
	queue, err := p.q.BrowserSessionsQueued(p.ctx, p.row.WorkspaceID, p.row.ConnectionID)
	if err != nil {
		return err
	}
	for i := range queue {
		if err := p.ended(&queue[i], "gateway_restored"); err != nil {
			return err
		}
	}
	return p.stop(number, "gateway_restored")
}

// reached is the host's word that the profile is in the wanted state, or can't be.
func (s *Service) reached(ctx context.Context, f from, r *v1.Reached) error {
	return s.ofHost(ctx, f, r.GetProfileId(), func(p *profile) error {
		if number, ok := numberOf(r.GetNumber()); !ok || number != p.row.Number {
			return nil
		}
		if p.row.DeletionRequestedAt != nil {
			if p.row.DeletedAt != nil {
				return nil
			}
			if !r.GetDataDeleted() && r.GetFailure() != v1.Failure_FAILURE_DELETE {
				return nil
			}
			confirmed := r.GetDataDeleted() && r.GetFailure() == v1.Failure_FAILURE_UNSPECIFIED
			if err := p.q.BrowserProfileDeleted(p.ctx, confirmed, p.now, p.row.WorkspaceID, p.row.ConnectionID); err != nil {
				return err
			}
			if confirmed {
				if err := p.finish("profile_removed"); err != nil {
					return err
				}
				return s.audit(p.ctx, p.q, core.AuditConfig, "browser.profile_deleted", map[string]any{"connection": p.con.ID, "host": f.host})
			}
			return nil
		}
		if r.GetFailure() == v1.Failure_FAILURE_CONFLICT {
			return p.stop(p.row.Number, "conflict") // whatever ran, nothing goes on
		}
		if p.cur == nil && !p.uncertainHere() {
			return nil
		}
		run, err := p.running()
		if err != nil {
			return err
		}
		switch r.GetFailure() {
		case v1.Failure_FAILURE_UNSPECIFIED:
			if run == nil {
				if p.cur != nil && p.cur.PersonID != nil && r.GetSavedSessionId() == p.cur.ID {
					if err := p.q.BrowserPersonSessionSaved(p.ctx, p.now, p.row.WorkspaceID, p.cur.ID); err != nil {
						return err
					}
					if err := s.audit(p.ctx, p.q, core.AuditConfig, "browser.person_signed_in", map[string]any{"connection": p.con.ID, "actor": *p.cur.PersonID, "session": p.cur.ID}); err != nil {
						return err
					}
				}
				return p.finish("ended")
			}
			return p.runs(run)
		case v1.Failure_FAILURE_GONE:
			return p.finish("browser_gone")
		case v1.Failure_FAILURE_NO_SLOT:
			return p.finish("host_full")
		case v1.Failure_FAILURE_START:
			return p.finish("browser_failed")
		}
		return nil // says nothing about the browser
	})
}

// runs is called when the host has confirmed who has control.
func (p *profile) runs(run *v1.Running) error {
	b := p.cur
	if b.TurnAt == nil {
		b.TurnAt = &p.now
	}
	if p.row.LeaseEnd == nil {
		// A browser that never asks for a lease gets no way out, and nothing else would ever end its session.
		p.lease(p.now.Add(Lease))
	}
	if run.GetAgent() != nil {
		if b.PersonSince != nil {
			b.PersonMs += p.now.Sub(*b.PersonSince).Milliseconds()
			b.PersonSince = nil
		}
		b.State = stateReady
		if b.ActiveAt != nil {
			b.State = stateActive
		}
	} else {
		b.State = statePerson
		if b.PersonSince == nil {
			b.PersonSince = &p.now
		}
	}
	return p.save(b)
}

func (p *profile) save(b *store.BrowserSession) error {
	return p.q.BrowserSessionSet(p.ctx, store.BrowserSessionSetParams{State: b.State, TurnAt: b.TurnAt, ActiveAt: b.ActiveAt,
		PersonSince: b.PersonSince, PersonMs: b.PersonMs, WorkspaceID: b.WorkspaceID, ID: b.ID})
}

// renew reports whether a profile's browser may go on for Lease, after storing the end of that. On an error nobody could
// tell, and the host gets no answer: the lease it has goes on.
func (s *Service) renew(ctx context.Context, f from, r *v1.Renew) (ok bool, err error) {
	held := r.GetProfile()
	if held == nil {
		return s.renewViewer(ctx, f, r)
	}
	err = s.ofHost(ctx, f, held.GetProfileId(), func(p *profile) error {
		number, valid := numberOf(held.GetNumber())
		switch {
		case p.cur == nil || !valid || number != p.row.Number || p.row.Want == nil || p.cur.State == stateEnding:
			p.tell = true // it hasn't heard what is wanted, or this answer overtakes it
			return nil
		case p.row.LeaseEnd != nil && !p.now.Before(*p.row.LeaseEnd):
			return p.end(p.cur, "lease_ended") // this question was late, and is no word that the browser is gone
		}
		lost := p.over(r.GetIdle().AsDuration())
		if lost == "" {
			if lost, err = p.lost(p.cur); err != nil {
				return err
			}
		}
		if lost != "" {
			return p.end(p.cur, lost)
		}
		p.lease(p.now.Add(Lease))
		ok = true
		return nil
	})
	return ok && err == nil, err
}

// over says which limit of time the current session has reached, "" for none.
func (p *profile) over(idle time.Duration) string {
	b := p.cur
	if b.PersonID != nil {
		if !p.now.Before(b.CreatedAt.Add(time.Duration(b.LengthS) * time.Second)) {
			return "time_up"
		}
		return ""
	}
	if b.TurnAt == nil {
		return ""
	}
	switch {
	case p.now.Sub(*b.TurnAt) >= MaxLength:
		return "longest_session"
	case b.State == stateReady && p.now.Sub(*b.TurnAt) >= MaxUnused+personTime(b, p.now):
		return "not_used"
	case b.State != stateReady && idle >= MaxUnused:
		return "idle"
	case b.State == stateActive && p.now.Sub(*b.ActiveAt)-personTime(b, p.now) >= time.Duration(b.LengthS)*time.Second:
		return "time_up"
	}
	return ""
}

// personTime is how long people had control, which doesn't count as the agent's time.
func personTime(b *store.BrowserSession, now time.Time) time.Duration {
	d := time.Duration(b.PersonMs) * time.Millisecond
	if b.PersonSince != nil {
		d += now.Sub(*b.PersonSince)
	}
	return d
}

// events stores what the host reports with its audit entries, each once and in order, and returns the last one stored. It
// stops at one that it refuses, because a confirmation covers everything before it.
func (s *Service) events(ctx context.Context, f from, list []*v1.Event) (last uint64, err error) {
	err = s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserHostLock(ctx, string(s.cfg.Workspace), f.host)
		if err != nil || len(rows) != 1 {
			return err
		}
		if rows[0].Connection != f.number {
			return errReplaced
		}
		stored := rows[0].EventsStored
		for _, e := range list {
			n, ok := numberOf(e.GetSequence())
			if ok && n <= stored {
				continue
			}
			if ok {
				if ok, err = s.event(ctx, q, f.host, e, n-stored-1); err != nil {
					return err
				}
			}
			if !ok {
				s.cfg.Log.WarnContext(ctx, "a browser host's event is refused", "host", f.host)
				break
			}
			stored = n
		}
		last = uint64(stored) //nolint:gosec // never negative: a CHECK
		if stored == rows[0].EventsStored {
			return nil
		}
		return q.BrowserHostSetEvents(ctx, stored, string(s.cfg.Workspace), f.host)
	})
	return last, err
}

// unknownProfile is the note for a profile that the gateway has lost.
const unknownProfile = "profile"

// knows looks up what an event is about. It refuses a connection that isn't this host's, another profile's session, and an
// id that isn't kelso's, which could carry anything into the log. One that doesn't exist is unknown, not refused: a gateway restored
// from a backup has lost what came after it, and the host would repeat the event for ever, with every later one behind it.
func (s *Service) knows(ctx context.Context, q *store.Queries, host string, e *v1.Event) (unknown []string, ok bool, err error) {
	con, id := e.GetProfileId(), e.GetSessionId()
	if ids.Check(ids.PrefixConnection, con) != nil || id != "" && ids.Check(ids.PrefixBrowserSession, id) != nil {
		return nil, false, nil
	}
	hosts, err := q.BrowserConnectionHost(ctx, string(s.cfg.Workspace), con)
	switch {
	case err != nil:
		return nil, false, err
	case len(hosts) == 0:
		unknown = []string{unknownProfile}
	case deref(hosts[0]) != host:
		return nil, false, nil
	}
	if id == "" {
		return unknown, true, nil
	}
	rows, err := q.BrowserSessionGet(ctx, string(s.cfg.Workspace), id)
	switch {
	case err != nil:
		return nil, false, err
	case len(rows) > 0 && rows[0].ConnectionID != con:
		return nil, false, nil
	case len(rows) == 0 && len(unknown) == 0:
		unknown = []string{"session"}
	}
	return unknown, true, nil
}

// event stores one event, unless it refuses it.
func (s *Service) event(ctx context.Context, q *store.Queries, host string, e *v1.Event, missed int64) (ok bool, err error) {
	unknown, ok, err := s.knows(ctx, q, host, e)
	if err != nil || !ok {
		return false, err
	}
	f := map[string]any{"host": host, "connection": e.GetProfileId(), "sequence": e.GetSequence()}
	if e.GetSessionId() != "" {
		f["session"] = e.GetSessionId()
	}
	if e.GetTime().IsValid() {
		f["at"] = e.GetTime().AsTime().Format(time.RFC3339Nano)
	}
	if missed > 0 {
		f["missed"] = missed // confirmed before this gateway was restored from a backup
	}
	// Nobody knows whose a lost profile was, so its entry is shown to everybody who may read the log. It has nothing that
	// another member's personal profile would hide.
	lost := slices.Contains(unknown, unknownProfile)
	var name string
	switch x := e.GetEvent().(type) {
	case *v1.Event_AgentConnected:
		name = EventAgentConnected
		if len(unknown) > 0 {
			break
		}
		if err := s.changeIn(ctx, q, e.GetProfileId(), func(p *profile) error {
			if p.cur == nil || p.cur.ID != e.GetSessionId() || p.cur.ActiveAt != nil {
				return nil
			}
			p.cur.ActiveAt = &p.now
			if p.cur.State == stateReady {
				p.cur.State = stateActive
			}
			return p.save(p.cur)
		}); err != nil {
			return false, err
		}
	case *v1.Event_AgentDisconnected:
		name = EventAgentDisconnected
	case *v1.Event_FileMoved:
		name = EventFileMoved
		if lost {
			break
		}
		m := x.FileMoved
		f["upload"], f["size"], f["broken_off"] = m.GetDirection() == v1.FileMoved_DIRECTION_UPLOAD, m.GetSize(), m.GetBrokenOff()
		if len(m.GetSha256()) == 32 {
			f["sha256"] = hex.EncodeToString(m.GetSha256())
		}
		if o := originOf(m.GetOrigin()); o != "" {
			f["origin"] = o
		}
	case *v1.Event_ViewerGone:
		name = EventViewerGone
	default: // a newer host's
		name, unknown = EventUnknown, append(unknown, "event")
		f["unknown_fields"] = fieldsOf(e.ProtoReflect().GetUnknown())
	}
	if len(unknown) > 0 {
		f["unknown"] = unknown
	}
	return true, s.audit(ctx, q, core.AuditConfig, name, f)
}

// fieldsOf returns the numbers of the first few fields that this gateway doesn't know. The kind of an event is one of them:
// the host deletes the event once it is confirmed, so nothing else would say later what it was.
func fieldsOf(b []byte) (out []int32) {
	for len(b) > 0 && len(out) < 8 {
		num, _, n := protowire.ConsumeField(b)
		if n < 0 {
			break
		}
		out, b = append(out, int32(num)), b[n:]
	}
	return out
}

// originOf is the scheme, host and port of an address, "" for anything else. A host that sends more must not get a path
// or a password into the log.
func originOf(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || len(u.Host) > 300 || u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// Sweep ends what only time ends: the access of sessions whose lease has run out, those that have waited too long, and requests
// that nobody can approve any more. Time frees no profile: a machine that sleeps, or was taken over, stops nothing in time.
// Only the statement that its host doesn't come back does.
//
// A profile that fails or hangs holds up no other one: each has a time of its own, and a round begins behind the last one that was
// tried. The error names all that failed.
func (s *Service) Sweep(ctx context.Context) error {
	var due []string
	now := s.now()
	if err := s.tx(ctx, func(q *store.Queries) (err error) {
		if err = q.BrowserSessionsNotApproved(ctx, now, string(s.cfg.Workspace), nil); err != nil {
			return err
		}
		if err = q.BrowserSessionsForgetAsked(ctx, string(s.cfg.Workspace), now.Add(-askedFor)); err != nil {
			return err
		}
		due, err = q.BrowserProfilesDue(ctx, string(s.cfg.Workspace), now, now.Add(-MaxWait))
		return err
	}); err != nil {
		return err
	}
	slices.Sort(due) // as Go does, not by the database's collation
	s.mu.Lock()
	behind, found := slices.BinarySearch(due, s.swept)
	s.mu.Unlock()
	if found {
		behind++
	}
	var errs []error
	for _, con := range slices.Concat(due[behind:], due[:behind]) {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err()) // the rest is still due
			break
		}
		s.mu.Lock()
		s.swept = con
		s.mu.Unlock()
		if err := s.sweep(ctx, con); err != nil {
			errs = append(errs, fmt.Errorf("browser profile %s: %w", con, err))
		}
	}
	return errors.Join(errs...)
}

// sweep is Sweep for one profile.
func (s *Service) sweep(ctx context.Context, con string) error {
	ctx, cancel := context.WithTimeout(ctx, sweepTime)
	defer cancel()
	return s.change(ctx, con, func(p *profile) error {
		queue, err := p.q.BrowserSessionsQueued(p.ctx, p.row.WorkspaceID, con)
		if err != nil {
			return err
		}
		for i := range queue {
			if p.waited(&queue[i]) {
				if err := p.ended(&queue[i], "waited_too_long"); err != nil {
					return err
				}
			}
		}
		switch {
		case p.hostGone && (p.cur != nil || p.uncertainHere()):
			if p.cur == nil { // else the session's end tells it
				if err := p.s.audit(p.ctx, p.q, core.AuditConfig, EventProfileFreed, map[string]any{"connection": con,
					"host": deref(p.con.BrowserHostID)}); err != nil {
					return err
				}
			}
			return p.finish("host_gone") // nobody else will ever say so
		case p.cur == nil:
		case p.cur.PersonID != nil && p.cur.State != stateEnding && p.over(0) != "":
			return p.end(p.cur, p.over(0))
		case p.row.LeaseEnd != nil && !p.now.Before(*p.row.LeaseEnd):
			if p.atProvider() {
				return p.end(p.cur, "time_up") // a provider's browser doesn't stop because kelso's time is over
			}
			if err := p.end(p.cur, "lease_ended"); err != nil {
				return err
			}
			return p.unsure()
		case p.waited(p.cur):
			return p.end(p.cur, "waited_too_long") // its turn, but the host never answered
		}
		return nil
	})
}
