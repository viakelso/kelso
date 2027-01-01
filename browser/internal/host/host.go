// Package host is the core of kelso-browserd: it runs the browsers that the gateway wants, for as long as the gateway
// lets them (38 Between the gateway and the browser host, Leases). It decides nothing about people or agents.
//
// A number, its content and its session are on the disk before anything is done with them. A browser starts with the
// first answer about its lease and never without one, and only after the profile's browser before it is certainly gone.
package host

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/cdp"
	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/browser/internal/journal"
	"viakelso.com/kelso/browser/internal/memory"
	"viakelso.com/kelso/pkg/clock"
)

// quickest is the shortest time between two questions about one lease, also after a very short grant. So the questions
// of one lease are bounded however short a grant the gateway gives (window).
const quickest = time.Second

// Config is what a Host needs. All of it is required, except Limits.
type Config struct {
	Version string
	// Backend has ended every browser of an earlier process: nothing continues after a restart.
	Backend backend.Backend
	Memory  *memory.Memory
	Journal *journal.Journal
	// Slots is how many browsers may run at once.
	Slots int
	// Now is deadline.Now. Leases count on it, because it goes on while the machine sleeps and nobody can set it.
	Now   func() time.Duration
	Clock clock.Clock
	Log   *slog.Logger
	// Limits are what this worker's HTTP/2 receiver keeps for streams, which Hello names (38 Streams). Nil: the defaults.
	Limits *v1.Limits
	// Viewers is how many viewers a profile may have at once; 0: DefaultViewers.
	Viewers int
	// Rate is the most pictures a second for a viewer, at most MaxRate; 0: DefaultRate.
	Rate uint32
}

// Host is safe for concurrent use.
type Host struct {
	cfg  Config
	ctx  context.Context // ends with Close
	end  context.CancelFunc
	work sync.WaitGroup

	stuck context.Context // ends when the memory takes no change any more, with memory.ErrStuck
	jam   context.CancelCauseFunc

	turn   sync.Mutex // held while a frame is handled, also while the disk is written. Taken before mu
	ending sync.Mutex // held while the profiles of the workspace are deleted (deleteProfiles). Taken before mu
	// frozen guards deleting. A change of the memory or the journal holds it for reading while it is written (write),
	// never together with mu, so that a lease ends on time while the disk is slow.
	frozen   sync.RWMutex
	deleting bool       // from the start of deleteProfiles to its answer: nothing is written, or a record would be left
	cleared  func()     // for tests: called by deleteProfiles once the memory is cleared; nil: nothing
	order    sync.Mutex // held from numbering an event until it is on its way, so that none overtakes another. Before mu

	mu       sync.Mutex // never held while anything is waited for: a lease must end on time whatever hangs
	profiles map[string]*profile
	conn     *conn // the newest connection; nil: none
	question uint64
	held     []*v1.Want                         // what wants a session while the gateway hasn't confirmed the memory yet, in its order
	reported time.Duration                      // when the gateway was last asked for that
	stopping bool                               // Stop was called: nothing starts any more
	closing  int                                // the end of the workspace is under way: nothing starts meanwhile
	limits   *v1.Limits                         // the gateway's, from its Settings; nil: none yet
	journal  func(*journal.Session) cdp.Journal // for tests; nil: the session's journal itself
	viewers  map[string]*viewer
}

// profile is what is wanted for a profile, and what there is.
type profile struct {
	id      string
	want    *v1.Want
	failure v1.Failure // why it can't be reached
	run     *run       // the browser that runs, starts or ends
	next    *run       // waits until run is gone
	owed    bool       // the gateway waits for the answer to want
	refused uint64     // a later number that couldn't be kept, and that the gateway waits for; 0: none
	busy    bool       // settle is at work
}

// run is the one browser of a session, from the moment it is wanted until it is certainly gone.
type run struct {
	profile, session string
	over             bool // it has to end

	began, used, asked time.Duration
	questions          []question    // about its lease and for the number of now, the oldest first
	until              time.Duration // the end of the lease; 0: no answer yet
	granted            time.Duration // the length of the last lease given
	browser            backend.Browser
	lines              *journal.Session
	moved              time.Duration        // the end that the browser knows
	token              [sha256.Size]byte    // the hash of the agent's token; zero: none
	streams            map[*stream]struct{} // a stream's id is its connection's, so two can have one id
	cdp                int                  // CDP streams among them
	view               view                 // its viewers at Neko
	control            []string             // the viewers that Neko may give control to
	untidy             bool                 // Neko isn't as wanted: settleView is to be tried again
	tidied             time.Duration        // when settleView last began
	tidying            bool                 // a tick's settleView is at work
	stale              int                  // len(view.stale), for h.mu
}

// question is a question about a lease that waits for its answer.
type question struct {
	id uint64
	at time.Duration
}

// over reports whether no answer could give the browser any time now.
func (q question) over(now, lease time.Duration) bool { return now-q.at >= lease }

// forget drops the questions whose answer couldn't give any time now. The caller holds h.mu.
func (h *Host) forget(qs []question) []question {
	now, lease := h.cfg.Now(), h.lease()
	return slices.DeleteFunc(qs, func(q question) bool { return q.over(now, lease) })
}

// lease is how long a lease lasts on the present connection: as its Settings say, or the default until they come. The
// caller holds h.mu.
func (h *Host) lease() time.Duration {
	if h.conn != nil && h.conn.lease > 0 {
		return h.conn.lease
	}
	return deadline.Default
}

// every is how often the host asks about a lease: after a third of it, or of the last one given if that was shorter. So
// one question may get lost, and the answer to the next one still comes in time. The caller holds h.mu.
func (h *Host) every(granted time.Duration) time.Duration {
	l := h.lease()
	if granted > 0 && granted < l {
		l = granted
	}
	return max(l/3, quickest)
}

// window is how many questions of a browser or a viewer wait for an answer: those of a whole lease at the quickest pace.
// The one before them was asked at least a lease ago, so its answer couldn't give any time. The caller holds h.mu.
func (h *Host) window() int { return int(h.lease()/quickest) + 1 }

// New returns a Host. It does nothing until it is connected.
func New(cfg Config) *Host {
	h := &Host{cfg: cfg, profiles: map[string]*profile{}, viewers: map[string]*viewer{}}
	h.ctx, h.end = context.WithCancel(context.Background())
	h.stuck, h.jam = context.WithCancelCause(context.Background())
	for _, id := range cfg.Memory.Profiles() {
		m, _ := cfg.Memory.Profile(id)
		p := &profile{want: m.Want, failure: m.Failure}
		if m.Want.GetRunning() != nil && p.failure == 0 {
			p.failure = v1.Failure_FAILURE_GONE // it ended with the process before
		}
		h.profiles[id] = p
	}
	return h
}

// Close ends the work of the host and the journals of its sessions, and waits for that until ctx ends. It stops no browser:
// each ends with its lease, and at the latest when the backend is opened again. After an error something still hangs, and
// the memory and the journal are in use until the process ends.
func (h *Host) Close(ctx context.Context) error {
	h.end()
	h.mu.Lock()
	h.drop(h.conn)
	h.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		h.turn.Lock() // what a frame has begun
		defer h.turn.Unlock()
		h.work.Wait()
		var errs []error
		for _, p := range h.profiles {
			if p.run != nil && p.run.lines != nil {
				errs = append(errs, p.run.lines.Close())
			}
		}
		done <- errors.Join(errs...)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("host: it doesn't end: %w", ctx.Err())
	}
}

// Stop ends every browser as if its session had ended, each after it has had its moment to write its profile, and returns
// once all are certainly gone or ctx ends. The gateway hears that they are gone, as it would after a crash. Without it a
// process that is told to stop leaves its browsers to their leases, and they end without writing what they have in memory.
// What the gateway wants afterwards starts nothing, so Close should follow.
func (h *Host) Stop(ctx context.Context) error {
	h.mu.Lock()
	h.stopping = true
	for _, p := range h.profiles {
		if p.run != nil && !p.run.over || p.next != nil {
			h.lose(p, v1.Failure_FAILURE_GONE)
		}
	}
	h.mu.Unlock()
	for {
		h.mu.Lock()
		n := h.running()
		h.mu.Unlock()
		if n == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("host: %d browsers may still be there: %w", n, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// errDeleting refuses a change while the profiles of the workspace are deleted.
var errDeleting = errors.New("host: the profiles of the workspace are being deleted")

// write does a change of the memory or the journal, unless the profiles of the workspace are being deleted: then it writes
// nothing and returns errDeleting. The caller doesn't hold mu.
func (h *Host) write(do func() error) error {
	h.frozen.RLock()
	defer h.frozen.RUnlock()
	if h.deleting {
		return errDeleting
	}
	return do()
}

// kept looks at what the memory says to a change. Once it is stuck, only opening it again helps, so the process has to end.
func (h *Host) kept(err error) error {
	if errors.Is(err, memory.ErrStuck) {
		h.jam(memory.ErrStuck)
	}
	return err
}

// Serve ends what has run out and asks for new leases, until ctx ends. It returns memory.ErrStuck when only a new process
// can go on.
func (h *Host) Serve(ctx context.Context) error {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-h.stuck.Done():
			return context.Cause(h.stuck)
		case <-t.C:
			h.Tick()
		}
	}
}

// Tick does what is due.
func (h *Host) Tick() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.cfg.Now()
	if c := h.conn; c != nil && c.waits && now-c.since >= h.lease() { // dead, or its gateway is
		h.cfg.Log.Warn("the gateway answers no question, so the connection ends")
		h.drop(c)
	}
	if len(h.held) > 0 && now-h.reported >= h.every(0) {
		h.report()
	}
	for _, p := range h.profiles {
		r := p.run
		switch {
		case r == nil || r.over:
		case r.until > 0 && now >= r.until:
			h.lose(p, v1.Failure_FAILURE_GONE)
		case r.until == 0 && now-r.began >= h.lease(): // it keeps a place that another session could have
			h.cfg.Log.Error("the gateway doesn't say whether a session may start", "profile", r.profile, "session", r.session)
			h.lose(p, v1.Failure_FAILURE_START)
		case now-r.asked >= h.every(r.granted):
			h.ask(p)
		}
		if r != nil && !r.over && r.browser != nil && r.untidy && !r.tidying && now-r.tidied >= tidyEvery {
			r.tidying = true
			b := r.browser
			h.work.Go(func() {
				_ = h.settleView(r, b)
				h.mu.Lock()
				r.tidying = false
				h.mu.Unlock()
			})
		}
	}
	h.tickViewers(now)
}

// want is the gateway's wanted state for a profile. After an error the gateway has to send it again.
func (h *Host) want(w *v1.Want) error {
	id, session := w.GetProfileId(), w.GetRunning().GetSessionId()
	h.mu.Lock()
	p := h.profiles[id]
	if p == nil {
		p = &profile{}
	}
	switch have := p.want.GetNumber(); {
	case w.GetNumber() < have:
		h.mu.Unlock()
		return nil
	case w.GetNumber() == have && have > 0:
		if !proto.Equal(w, p.want) {
			h.cfg.Log.Error("the gateway gives one number to two wanted states", "profile", id, "number", have)
			h.lose(p, v1.Failure_FAILURE_CONFLICT)
		}
		p.owed = true
		h.settle(p)
		h.mu.Unlock()
		return nil
	}
	// What belongs to the number before ends now, also if the new one can't be written down. Nobody waits for its answer
	// any more, and "reached" would be wrong for a session that is ended here before its browser ran.
	p.owed, p.refused = false, 0
	h.outdated(id, w.GetNumber())
	goesOn := false
	hosts := slices.Equal(w.GetRunning().GetHosts(), p.want.GetRunning().GetHosts()) // a running browser can't take others
	for _, r := range []*run{p.run, p.next} {
		switch {
		case r == nil:
		case r.session == session && !r.over && hosts:
			goesOn, r.token = true, [sha256.Size]byte{}
			r.closeStreams(w.GetNumber(), v1.Closed_REASON_NUMBER) // nothing is carried over a hand-over
		default:
			r.stop()
		}
	}
	if p.next != nil && p.next.over {
		p.next = nil
	}
	h.settle(p)
	h.mu.Unlock()

	var failure v1.Failure
	start := w.GetRunning() != nil && !goesOn
	err := h.write(func() error {
		if start && h.cfg.Memory.Started(session) {
			start, failure = false, v1.Failure_FAILURE_GONE
		}
		err := h.kept(h.cfg.Memory.Set(w, start))
		if errors.Is(err, memory.ErrLost) || errors.Is(err, memory.ErrFull) && start {
			h.cfg.Log.Error("no session can start", "error", err)
			start, failure = false, v1.Failure_FAILURE_START
			err = h.kept(h.cfg.Memory.Set(w, false))
		}
		return err
	})
	if errors.Is(err, errDeleting) { // its browser has ended above, and nothing is written down
		if w.GetRunning() != nil {
			failure = v1.Failure_FAILURE_GONE
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.reached(id, w.GetNumber(), failure)
		return nil
	}
	if errors.Is(err, memory.ErrUnconfirmed) { // it goes on with the gateway's word, in confirmed
		h.mu.Lock()
		defer h.mu.Unlock()
		if len(h.held) >= backlog {
			return err
		}
		h.held = append(h.held, w) // all of them, so that what came later doesn't count less, and the highest number wins
		return nil
	}
	if errors.Is(err, memory.ErrInvalid) {
		h.cfg.Log.Error("the gateway wants something that can't be", "error", err)
		return nil // it would only say the same again
	}
	if errors.Is(err, memory.ErrFull) { // not even its number can be kept, so nothing may run for it
		h.cfg.Log.Error("a wanted state can't be kept", "profile", id, "error", err)
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, r := range []*run{p.run, p.next} {
			if r != nil {
				r.stop()
			}
		}
		p.next, p.id, p.refused = nil, id, w.GetNumber()
		h.settle(p)
		return nil
	}
	if err != nil {
		return err
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	h.profiles[id] = p
	p.want, p.failure, p.owed = w, failure, true
	if p.run != nil {
		p.run.questions = nil // they were asked for the number before
	}
	if start {
		p.next = &run{profile: id, session: session, used: h.cfg.Now()}
	}
	if goesOn {
		if (p.run == nil || p.run.over) && p.next == nil {
			p.failure = v1.Failure_FAILURE_GONE // it ended while the number was written
		}
		h.ask(p)
	}
	h.settle(p)
	return nil
}

// report sends the events that wait, also none: the gateway answers with the number of the last one it has, and only that
// confirms the memory. The caller holds h.mu.
func (h *Host) report(events ...*v1.Event) {
	h.reported = h.cfg.Now()
	for {
		some := events[:min(len(events), batch)]
		h.say(&v1.HostFrame{Frame: &v1.HostFrame_Events{Events: &v1.Events{Events: some}}})
		if events = events[len(some):]; len(events) == 0 {
			return
		}
	}
}

// confirmed is the gateway's word on how many events it has. What has waited for it goes on, or is refused if the memory
// is an old copy.
func (h *Host) confirmed(n uint64) error {
	err := h.kept(h.write(func() error { return h.cfg.Memory.Confirm(n) }))
	if errors.Is(err, errDeleting) {
		return nil // the host asks again when the deletion is over
	}
	if err != nil {
		h.cfg.Log.Error("events that the gateway has", "error", err)
	}
	if err != nil && !errors.Is(err, memory.ErrLost) {
		return nil // the same word would only bring the same error
	}
	h.mu.Lock()
	held := h.held
	h.held = nil
	h.mu.Unlock()
	for _, w := range held {
		if err := h.want(w); err != nil {
			return err
		}
	}
	return nil
}

// stop ends a browser: nothing of it is of use from now on, and settle ends it. The caller holds h.mu.
func (r *run) stop() {
	r.over, r.token, r.questions = true, [sha256.Size]byte{}, nil
	r.closeStreams(0, v1.Closed_REASON_ENDED)
}

// lose is for a profile that can't stay, or get, as it is wanted. The caller holds h.mu.
func (h *Host) lose(p *profile, f v1.Failure) {
	if p.run != nil {
		p.run.stop()
	}
	if p.next != nil {
		p.next.stop()
		p.next = nil
	}
	p.failure, p.owed = f, true
	h.settle(p)
}

// settle brings a profile to what is wanted, one step after the other, and answers when it is there. Steps that wait for
// a browser or the disk are done without h.mu. The caller holds h.mu.
func (h *Host) settle(p *profile) {
	if p.busy || h.ctx.Err() != nil {
		return
	}
	p.busy = true
	h.work.Go(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		for h.ctx.Err() == nil && h.step(p) {
		}
		p.busy = false
	})
}

// step does one thing and reports whether there may be more. It holds h.mu, except while it waits.
func (h *Host) step(p *profile) bool {
	r := p.run
	wait := func(do func()) {
		h.mu.Unlock()
		defer h.mu.Lock()
		do()
	}
	switch {
	case r != nil && r.over:
		wait(func() { h.finish(r) })
		if h.ctx.Err() == nil { // otherwise it may still be there
			p.run = nil
		}
	case r == nil && p.next != nil:
		if h.stopping || h.closing > 0 {
			h.lose(p, v1.Failure_FAILURE_GONE)
			return true
		}
		if h.running() >= h.cfg.Slots {
			h.lose(p, v1.Failure_FAILURE_NO_SLOT)
			return true
		}
		p.run, p.next = p.next, nil
		p.run.began = h.cfg.Now()
		h.ask(p)
	case r != nil && r.browser == nil && r.until > 0:
		until, w := r.until, p.want.GetRunning()
		var b backend.Browser
		var lines *journal.Session
		var err error
		wait(func() { b, lines, err = h.start(r, w, until) })
		r.browser, r.lines, r.moved = b, lines, until
		if err != nil && !r.over {
			h.cfg.Log.Error("a browser doesn't start", "profile", r.profile, "session", r.session, "error", err)
			h.lose(p, v1.Failure_FAILURE_START)
		}
		if b != nil {
			h.work.Go(func() { h.watch(p, r, b) })
		}
	case r != nil && r.browser != nil && r.moved < r.until:
		until := r.until
		wait(func() { _ = r.browser.Move(until) }) // after an error the browser ends, and watch sees that
		r.moved = until
	case p.refused != 0: // its browser has gone in the first case
		h.reached(p.id, p.refused, v1.Failure_FAILURE_START)
		p.refused = 0
	case p.owed && r != nil && r.browser != nil && !r.over && !r.settled(p.want):
		// Neko may still give control to a viewer that loses it, with its keys held down: it is taken back first.
		b := r.browser
		var err error
		wait(func() { err = h.settleView(r, b) })
		if err != nil && p.run == r && !r.over {
			h.cfg.Log.Error("Neko may give control to somebody who doesn't have it, so the browser ends", "error", err)
			h.lose(p, v1.Failure_FAILURE_GONE)
		}
	case p.owed && (r == nil || r.browser != nil):
		id, number, failure := p.want.GetProfileId(), p.want.GetNumber(), p.failure
		p.owed = false
		if failure != 0 {
			wait(func() {
				err := h.write(func() error {
					if m, _ := h.cfg.Memory.Profile(id); m.Failure != failure && m.Want.GetNumber() == number {
						return h.kept(h.cfg.Memory.Fail(id, number, failure))
					}
					return nil
				})
				if err != nil && !errors.Is(err, errDeleting) {
					h.cfg.Log.Error("how a session went isn't written down", "error", err) // after a restart it is gone anyway
				}
			})
			if p.owed || p.want.GetNumber() != number {
				return true // something else has happened since
			}
		}
		h.reached(id, number, failure)
	default:
		return false
	}
	return true
}

// reached answers a wanted state. The caller holds h.mu.
func (h *Host) reached(id string, number uint64, f v1.Failure) {
	h.say(&v1.HostFrame{Frame: &v1.HostFrame_Reached{Reached: &v1.Reached{ProfileId: id, Number: number, Failure: f}}})
}

// running counts the browsers that aren't certainly gone. The caller holds h.mu.
func (h *Host) running() (n int) {
	for _, p := range h.profiles {
		if p.run != nil {
			n++
		}
	}
	return n
}

// start returns when the browser runs, or when what was started of it is gone. That it has to end meanwhile doesn't cut
// this short: the backend would come back before it is gone.
func (h *Host) start(r *run, w *v1.Running, until time.Duration) (backend.Browser, *journal.Session, error) {
	var lines *journal.Session
	err := h.write(func() (err error) {
		lines, err = h.cfg.Journal.Start(r.session)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	if w.GetEmptyProfile() {
		if err := h.cfg.Backend.DeleteProfile(h.ctx, r.profile); err != nil {
			return nil, lines, err
		}
	}
	b, err := h.cfg.Backend.Start(h.ctx, backend.Spec{Profile: r.profile, Hosts: w.GetHosts(), Until: until})
	if err != nil {
		return nil, lines, err
	}
	return b, lines, nil
}

// finish returns when the browser is certainly gone, or the host ends.
func (h *Host) finish(r *run) {
	if r.browser != nil {
		if err := r.browser.Stop(h.ctx); err != nil {
			h.cfg.Log.Warn("a browser takes long to end", "profile", r.profile, "session", r.session, "error", err)
			select {
			case <-r.browser.Done():
			case <-h.ctx.Done():
			}
		}
	}
	if r.lines != nil {
		if err := r.lines.Close(); err != nil {
			h.cfg.Log.Error("the end of a session's journal", "session", r.session, "error", err)
		}
	}
}

// watch notices that a browser has ended without being told to.
func (h *Host) watch(p *profile, r *run, b backend.Browser) {
	select {
	case <-b.Done():
	case <-h.ctx.Done():
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if p.run == r && !r.over {
		h.lose(p, v1.Failure_FAILURE_GONE)
	}
}

// ask asks whether a profile's browser may go on. The caller holds h.mu.
func (h *Host) ask(p *profile) {
	r := p.run
	if h.conn == nil || r == nil || r.over {
		return
	}
	h.question++
	r.asked = h.cfg.Now()
	if !h.conn.waits {
		h.conn.waits, h.conn.since = true, r.asked
	}
	r.questions = h.forget(r.questions)
	r.questions = append(r.questions[max(len(r.questions)-h.window()+1, 0):], question{h.question, r.asked})
	h.say(&v1.HostFrame{Frame: &v1.HostFrame_Renew{Renew: &v1.Renew{RequestId: h.question, Idle: durationpb.New(r.asked - r.used),
		Subject: &v1.Renew_Profile{Profile: &v1.Held{ProfileId: r.profile, Number: p.want.GetNumber()}}}}})
}

// renewed is an answer. It counts from the question, so one that comes late gives no more time than the gateway did. One
// to a question that isn't open changes nothing.
func (h *Host) renewed(a *v1.RenewResult) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.viewerRenewed(a) {
		return
	}
	for _, p := range h.profiles {
		r := p.run
		if r == nil {
			continue
		}
		i := slices.IndexFunc(r.questions, func(q question) bool { return q.id == a.GetRequestId() })
		if i < 0 {
			continue
		}
		q, now := r.questions[i], h.cfg.Now()
		r.questions = slices.Delete(r.questions, i, i+1)
		if h.conn != nil {
			h.conn.waits = false
		}
		if q.over(now, h.lease()) {
			return
		}
		length := a.GetLease().AsDuration()
		if a.GetLease() != nil && (!a.GetLease().IsValid() || length > h.lease()) {
			h.cfg.Log.Error("the gateway gives a lease that can't be one", "profile", r.profile, "session", r.session, "lease", length)
			length = 0
		}
		if length <= 0 {
			h.lose(p, v1.Failure_FAILURE_GONE)
		} else if until := q.at + length; until > now {
			r.until, r.granted = max(r.until, until), length
			h.settle(p)
		}
		return
	}
}

// token makes a new token for the agent in control. Only its hash stays here.
func (h *Host) token(t *v1.TokenRequest) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := &v1.TokenResult{RequestId: t.GetRequestId(), Result: &v1.TokenResult_Failure{Failure: v1.Failure_FAILURE_NUMBER}}
	if p := h.profiles[t.GetProfile().GetProfileId()]; p != nil && p.want.GetNumber() == t.GetProfile().GetNumber() && p.agent() != nil {
		token := rand.Text()
		p.run.token = sha256.Sum256([]byte(token))
		a.Result = &v1.TokenResult_Token{Token: token}
	}
	h.say(&v1.HostFrame{Frame: &v1.HostFrame_Token{Token: a}})
}

// agent is the browser that an agent may use now, nil for none. The caller holds h.mu.
func (p *profile) agent() *run {
	if r := p.run; r != nil && !r.over && r.browser != nil && r.session == p.want.GetRunning().GetSessionId() && p.want.GetRunning().GetAgent() != nil {
		return r
	}
	return nil
}

// Accepts reports whether whoever has this token may use the profile's browser now. If so, it counts as used.
func (h *Host) Accepts(profile, token string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.profiles[profile]
	if p == nil {
		return false
	}
	r, got := p.agent(), sha256.Sum256([]byte(token))
	if r == nil || r.token == [sha256.Size]byte{} || h.cfg.Now() >= r.until {
		return false
	}
	if subtle.ConstantTimeCompare(r.token[:], got[:]) != 1 {
		return false
	}
	r.used = h.cfg.Now()
	return true
}

// Report keeps an event about a profile until the gateway has it. Whoever caused it hears of success only after that. It
// fails while the gateway hasn't confirmed the memory, and nothing runs then that could cause one.
func (h *Host) Report(e *v1.Event) error {
	h.order.Lock()
	defer h.order.Unlock()
	e = proto.CloneOf(e)
	e.Time = timestamppb.New(h.cfg.Clock.Now())
	err := h.write(func() (err error) {
		e, err = h.cfg.Memory.Add(e)
		return err
	})
	if h.kept(err) != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.report(e)
	return nil
}
