package tunnelhub

import (
	"context"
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
	// maxRecords is how many connections a session keeps track of here. Reports of more wait for a later report.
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

type recordState struct {
	asked    string // the reported digest whose record was asked for last
	open     bool   // asked for, and not answered
	again    int    // how often it was asked for again
	proposal *brokerv1.ChangeProposal
	sent     string // the record of the last disabling sent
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

// follow takes what a stored report or record leaves to do. A digest is asked for once, and a disabling sent once: a
// broker that doesn't answer, or refuses, gets no more of them for every report it sends. A connection whose change a
// caller still waits for (awaited) is left to that caller, who has the record and stores it with its entry.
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
	for _, p := range todo.Disable {
		con := p.GetConnectionId()
		if awaited[con] {
			continue
		}
		if st := r.state(con); st != nil && st.sent != string(p.GetObject()) {
			st.proposal, st.sent = p, string(p.GetObject())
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

func (r *records) nextDisable() *brokerv1.ChangeProposal {
	r.mu.Lock()
	defer r.mu.Unlock()
	for con := range r.disable {
		delete(r.disable, con)
		return r.cons[con].proposal
	}
	return nil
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

// settled forgets the last disabling sent for con, which the broker made: a later one of the same record is sent again.
func (r *records) settled(con string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.cons[con]; st != nil && !r.disable[con] {
		st.sent = ""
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
	if s.h.cfg.State == nil || !s.records.answered(con) || len(a.GetObject()) == 0 {
		return
	}
	todo, err := s.h.cfg.State.BrokerRecord(ctx, s.wsp, s.brk, con, a.GetObject())
	if err != nil {
		s.h.cfg.Log.WarnContext(ctx, "broker record", "workspace", string(s.wsp), "broker", string(s.brk), "err", err)
		if s.records.mayAskAgain(con) {
			time.AfterFunc(s.h.cfg.AskAgain, func() { s.records.want(con) })
		}
		return
	}
	s.records.follow(todo, nil)
}

// disableConnections sends the disablings the broker didn't get, one at a time, until the session ends. The report with
// a disabling's outcome stores the record; one that was refused or not answered is sent again in the next session.
func (s *session) disableConnections(ctx context.Context) {
	for {
		p := s.records.nextDisable()
		if p == nil {
			select {
			case <-s.records.stopping:
				continue
			case <-s.done:
				return
			case <-ctx.Done():
				return
			}
		}
		p.ChangeId = ids.New(ids.PrefixChange)
		pctx, cancel := context.WithTimeout(ctx, disableTimeout)
		out, err := s.propose(pctx, p)
		cancel()
		if err != nil || out.GetStatus() != brokerlocal.OutcomeApplied {
			s.h.cfg.Log.WarnContext(ctx, "disable at the broker", "workspace", string(s.wsp), "broker", string(s.brk),
				"connection", p.GetConnectionId(), "code", string(kelso.CodeOf(err)), "status", out.GetStatus(), "refusal", out.GetCode())
			continue
		}
		s.records.settled(p.GetConnectionId())
		wctx, cancel := audit.Outlive(ctx)
		if err := s.h.cfg.State.BrokerDisabled(wctx, s.wsp, s.brk, p.GetConnectionId()); err != nil {
			s.h.cfg.Log.ErrorContext(ctx, "audit a disabling at the broker", "workspace", string(s.wsp), "broker", string(s.brk),
				"connection", p.GetConnectionId(), "err", err)
		}
		cancel()
	}
}
