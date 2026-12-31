package tunnelhub

import (
	"context"
	"errors"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/brokerlocal"
)

const (
	// maxRecords is how many connections a session keeps a place for here. A place is free again once the broker has
	// answered or made the disabling (release), so only a broker with that many unanswered requests or refused disablings
	// fills them. It gets no more requests in this session; its next session starts empty.
	maxRecords = 4096
	// maxAskAgain is how often a session asks again for one connection's record because storing it failed.
	maxAskAgain = 3
	// disableTimeout is how long the broker may take to answer one disabling.
	disableTimeout = 30 * time.Second
)

// records is what a session has to settle with its broker about connection records (06 Change proposals, Lost outcomes):
// the records to ask for, and the disablings the broker didn't get. Two goroutines of the session work it off
// (askRecords, disableConnections), so a broker that doesn't read holds up neither the receive loop nor a caller, and
// however many reports it sends, a connection is in here once.
type records struct {
	mu       sync.Mutex
	cons     map[string]*recordState
	ask      map[string]bool // the connections to ask for now
	disable  map[string]bool // the connections to disable now
	asking   chan struct{}   // 1: ask has something
	stopping chan struct{}   // 1: disable has something
}

// sentDisabling is a disabling sent to the broker: which one of the gateway's (StateSink.Disabling), and the record.
type sentDisabling struct {
	stop   int64
	record string
}

type recordState struct {
	asked   string        // the reported digest whose record was asked for last, until it is stored
	open    bool          // asked for, and not answered
	again   int           // how often it was asked for again
	sent    sentDisabling // the last disabling sent, until the broker made it
	parked  bool          // to disable once a caller's change of the connection is through
	waiting bool          // to disable once the record is known, looked at again after a while
	waits   int           // how often that was put off
	// While disableConnections has the disabling in hand, callers can disable the connection too. If one of theirs is made,
	// its entry says that the broker did; otherwise the hub's is due once all of them are through.
	sending  bool
	callers  int
	byCaller bool
	due      bool
}

func newRecords() *records {
	return &records{cons: map[string]*recordState{}, ask: map[string]bool{}, disable: map[string]bool{},
		asking: make(chan struct{}, 1), stopping: make(chan struct{}, 1)}
}

// state returns the state of con, nil when the session tracks too many. Callers hold r.mu.
func (r *records) state(con string) *recordState {
	st := r.cons[con]
	if st == nil && len(r.cons) < maxRecords {
		st = &recordState{}
		r.cons[con] = st
	}
	return st
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// release gives con's place back when nothing is left to do or to remember. Callers hold r.mu.
func (r *records) release(con string) {
	st := r.cons[con]
	if st != nil && st.asked == "" && !st.open && st.sent == (sentDisabling{}) && !st.parked && !st.waiting && !st.sending && st.callers == 0 && !r.ask[con] && !r.disable[con] {
		delete(r.cons, con)
	}
}

// follow takes what a stored report or record leaves to do. A digest is asked for once, and a disabling sent once: a
// broker that doesn't answer, or refuses, gets no more of them for every report it sends. The record of a connection whose
// change a caller still waits for (awaited) isn't asked for: that caller has it and stores it with its entry.
func (r *records) follow(todo core.RecordFollowUp, awaited map[string]bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range todo.Unknown {
		con, d := o.GetId(), string(o.GetSha256())
		if awaited[con] {
			continue
		}
		if st := r.state(con); st != nil && st.asked != d {
			st.asked, st.again = d, 0
			r.ask[con] = true
			signal(r.asking)
		}
	}
	for _, con := range todo.Disable {
		if r.state(con) != nil {
			r.disable[con] = true
			signal(r.stopping)
		}
	}
}

// want asks for con's record whether or not it was asked for before: somebody tries to change the connection.
func (r *records) want(con string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state(con) != nil {
		r.ask[con] = true
		signal(r.asking)
	}
}

// nextAsk takes a connection to ask for; from here on its answer is expected.
func (r *records) nextAsk() (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for con := range r.ask {
		delete(r.ask, con)
		r.cons[con].open = true
		return con, true
	}
	return "", false
}

func (r *records) nextDisable() (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for con := range r.disable {
		delete(r.disable, con)
		st := r.cons[con]
		st.sending, st.byCaller = true, false // keeps the place, also if an answer is stored meanwhile
		return con, true
	}
	return "", false
}

// park keeps con's disabling back until unpark.
func (r *records) park(con string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.cons[con]
	st.parked, st.sending = true, false
}

func (r *records) unpark(con string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.cons[con]; st != nil && st.parked {
		st.parked = false
		r.disable[con] = true
		signal(r.stopping)
	}
}

// send reports whether obj, con's disabling, is to be sent: not again if the broker refused or didn't answer it. An empty
// obj says that there is nothing to disable any more.
func (r *records) send(con string, stop int64, obj []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.cons[con]
	st.waits = 0
	if d := (sentDisabling{stop, string(obj)}); len(obj) != 0 && st.sent != d {
		st.sent = d
		return true
	}
	st.sending = false
	if len(obj) == 0 {
		st.sent = sentDisabling{}
	}
	r.release(con)
	return false
}

// sent ends what nextDisable began. It reports whether the disabling the broker made is still to be audited.
func (r *records) sent(con string, made bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.cons[con]
	st.sending = false
	if made {
		st.sent = sentDisabling{}
	}
	st.due = made && st.callers > 0
	r.release(con)
	return made && !st.byCaller && !st.due
}

// gone ends what nextDisable began for a connection the broker doesn't have: there is no disabling to audit.
func (r *records) gone(con string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.cons[con]
	st.sending, st.due, st.sent = false, false, sentDisabling{}
	r.release(con)
}

// wait puts con's disabling off, whose record isn't known yet, and reports whether to look at it again (wake). After some
// times it is left to the next report.
func (r *records) wait(con string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.cons[con]
	st.sending = false
	if st.waits >= maxAskAgain {
		st.waits = 0
		r.release(con)
		return false
	}
	st.waits++
	st.waiting = true
	return true
}

func (r *records) wake(con string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.cons[con]
	if st == nil { // settled since by a report
		return
	}
	st.waiting = false
	r.disable[con] = true
	signal(r.stopping)
}

// callerDisables notes that a caller proposes to disable con, and reports whether the hub's own disabling is under way too;
// then callerDone follows.
func (r *records) callerDisables(con string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.cons[con]
	if st == nil || !st.sending {
		return false
	}
	st.callers++
	return true
}

// callerDone ends what callerDisables began. It reports whether the hub's disabling, which the broker made, is to be audited
// now: no caller's was made.
func (r *records) callerDone(con string, made bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.cons[con]
	st.callers--
	st.byCaller = st.byCaller || made
	if st.callers > 0 {
		return false
	}
	due := st.due && !st.byCaller
	st.due = false
	r.release(con)
	return due
}

// disables reports whether p disables a connection.
func disables(p *brokerv1.ChangeProposal) bool {
	if p.GetKind() != brokerv1.ChangeProposal_NARROW {
		return false
	}
	rec, err := brokerlocal.DecodeRecord(p.GetObject())
	return err == nil && rec.Status == brokerlocal.StatusDisabled
}

// answered reports whether con's record was asked for, and expects no further answer.
func (r *records) answered(con string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.cons[con]
	if st == nil || !st.open {
		return false
	}
	st.open = false
	return true
}

// stored forgets the request for con, whose answer is dealt with.
func (r *records) stored(con string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.cons[con]; st != nil {
		st.asked, st.again = "", 0
		r.release(con)
	}
}

// mayAskAgain counts one more request for con after a failure.
func (r *records) mayAskAgain(con string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.cons[con]
	if st == nil || st.again >= maxAskAgain {
		return false
	}
	st.again++
	return true
}

// askRecords sends the requests for records until the session ends.
func (s *session) askRecords(ctx context.Context) {
	for {
		con, ok := s.records.nextAsk()
		if !ok {
			select {
			case <-s.records.asking:
				continue
			case <-s.done:
				return
			case <-ctx.Done():
				return
			}
		}
		if s.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_RecordRequest{
			RecordRequest: &brokerv1.RecordRequest{ConnectionId: con}}}) != nil {
			return // the session ended; the next one's first report asks again
		}
	}
}

// onRecord stores the record a broker answered with, if this session asked for it.
func (s *session) onRecord(ctx context.Context, a *brokerv1.RecordAnswer) {
	con := a.GetConnectionId()
	if s.h.cfg.State == nil || !s.records.answered(con) {
		return
	}
	var todo core.RecordFollowUp
	var err error
	switch at := core.PlaceOf(s.run, a.GetRecordRevision()); {
	case len(a.GetObject()) != 0:
		todo, err = s.h.cfg.State.BrokerRecord(ctx, s.wsp, s.brk, con, a.GetObject(), at)
	case a.GetNoConnection():
		err = s.h.cfg.State.BrokerDisabled(ctx, s.wsp, s.brk, con, core.Disabled{Place: at, Deleted: true})
	default: // it can't send it, or it is from before no_connection
		s.records.stored(con)
		return
	}
	if err != nil {
		s.h.cfg.Log.WarnContext(ctx, "broker record", "workspace", string(s.wsp), "broker", string(s.brk), "err", err)
		if !errors.Is(err, core.ErrRecordRefused) && s.records.mayAskAgain(con) {
			time.AfterFunc(s.h.cfg.AskAgain, func() { s.records.want(con) })
		}
		return
	}
	s.records.follow(todo, nil)
	s.records.stored(con)
}

// parkedBehind keeps con's disabling back while a caller waits for a change of con, which may be the same disabling. It
// reports whether it did.
func (s *session) parkedBehind(con string) bool {
	s.mu.Lock()
	defer s.mu.Unlock() // held for park, so that the end of the caller's change (propose) comes after it
	for _, p := range s.changes {
		if p.con == con {
			s.records.park(con)
			return true
		}
	}
	return false
}

// disableConnections sends the disablings the broker didn't get, one at a time, until the session ends. Each is read again
// before it is sent: while it waited, the host may have changed the connection. The report with a disabling's outcome
// stores the record; one that was refused or not answered is sent again in the next session.
func (s *session) disableConnections(ctx context.Context) {
	for {
		con, ok := s.records.nextDisable()
		if !ok {
			select {
			case <-s.records.stopping:
				continue
			case <-s.done:
				return
			case <-ctx.Done():
				return
			}
		}
		if s.parkedBehind(con) {
			continue
		}
		p, stop, later, err := s.h.cfg.State.Disabling(ctx, s.wsp, s.brk, con)
		if err != nil { // the next report brings it again
			s.h.cfg.Log.WarnContext(ctx, "disable at the broker: read", "workspace", string(s.wsp), "broker", string(s.brk),
				"connection", con, "err", err)
			s.records.sent(con, false)
			continue
		}
		if later {
			if s.records.wait(con) {
				time.AfterFunc(s.h.cfg.AskAgain, func() { s.records.wake(con) })
			}
			continue
		}
		if !s.records.send(con, stop, p.GetObject()) {
			continue
		}
		p.ChangeId = ids.New(ids.PrefixChange)
		pctx, cancel := context.WithTimeout(ctx, disableTimeout)
		out, err := s.propose(pctx, p)
		cancel()
		if err == nil && out.NoConnection(con) {
			s.records.gone(con)
			s.brokerDisabled(ctx, con, core.Disabled{Place: out.Place(), Deleted: true})
			continue
		}
		made := err == nil && out.GetStatus() == brokerlocal.OutcomeApplied
		if !made {
			s.h.cfg.Log.WarnContext(ctx, "disable at the broker", "workspace", string(s.wsp), "broker", string(s.brk),
				"connection", con, "code", string(kelso.CodeOf(err)), "status", out.GetStatus(), "refusal", out.GetCode())
		}
		entry := s.records.sent(con, made)
		if made {
			s.brokerDisabled(ctx, con, core.Disabled{Stop: stop, Object: p.GetObject(), Place: out.Place(), Entry: entry})
		}
	}
}

// brokerDisabled records that the broker made the hub's disabling of con (StateSink.BrokerDisabled).
func (s *session) brokerDisabled(ctx context.Context, con string, d core.Disabled) {
	ctx, cancel := audit.Outlive(ctx)
	defer cancel()
	if err := s.h.cfg.State.BrokerDisabled(ctx, s.wsp, s.brk, con, d); err != nil {
		s.h.cfg.Log.ErrorContext(ctx, "record a disabling at the broker", "workspace", string(s.wsp), "broker", string(s.brk),
			"connection", con, "err", err)
	}
}
