package host

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/cdp"
	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/browser/internal/journal"
	"viakelso.com/kelso/browser/internal/memory"
	"viakelso.com/kelso/browser/internal/screen/screentest"
	"viakelso.com/kelso/conformance/browserhost"
	"viakelso.com/kelso/pkg/clock"
)

// machine is what outlives a host's process: the disk, and a backend that runs no browser and checks what it is told.
type machine struct {
	*testing.T
	clock *clock.Fake
	zero  time.Time
	dir   string
	slots int
	// anyCharacter is what AnyCharacter says.
	anyCharacter bool

	mu       sync.Mutex
	browsers map[string]*browser // by profile
	started  int
	deleted  []string
	data     map[string]bool // the profiles that have data on the disk
	// deleteFails, if set, is what DeleteAll says after it has deleted everything.
	deleteFails error
	fail        error                              // of the next start
	starting    chan struct{}                      // if set, a start says here that it has begun, and waits until it is closed
	stopping    chan struct{}                      // if set, a stop waits for it
	saveFails   bool                               // a clean stop ends without a confirmed profile write
	hung        bool                               // a stop fails, and the browser stays until gone
	cdp         *fakeCDP                           // what every browser answers at its CDP door; nil: nothing
	journal     func(*journal.Session) cdp.Journal // set before boot; nil: the session's own
	neko        *screentest.Neko                   // what every browser answers at its View door; nil: nothing
	real        *real                              // the host on a connection, in connected
}

type browser struct {
	m       *machine
	profile string
	done    chan struct{}
	mu      sync.Mutex
	until   time.Duration
	saved   bool
}

func newMachine(t *testing.T, c *clock.Fake) *machine {
	m := &machine{T: t, clock: c, zero: c.Now().Add(-time.Hour), dir: t.TempDir(), slots: 2, browsers: map[string]*browser{}, data: map[string]bool{}}
	if err := memory.Create(filepath.Join(m.dir, "memory")); err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *machine) now() time.Duration { return m.clock.Now().Sub(m.zero) }

func (m *machine) Start(_ context.Context, s backend.Spec) (backend.Browser, error) {
	m.mu.Lock()
	wait := m.starting
	m.mu.Unlock()
	if wait != nil {
		wait <- struct{}{}
		<-wait
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.browsers[s.Profile] != nil {
		m.Errorf("a second browser for %s", s.Profile)
	}
	if s.Until == 0 {
		m.Error("a start without a lease")
	}
	if left := s.Until - m.now(); left > deadline.Max {
		m.Errorf("a start with a lease of %v", left)
	}
	if err := m.fail; err != nil {
		m.fail = nil
		return nil, err
	}
	m.started++
	m.data[s.Profile] = true
	b := &browser{m: m, profile: s.Profile, done: make(chan struct{}), until: s.Until}
	m.browsers[s.Profile] = b
	return b, nil
}

func (m *machine) DeleteProfile(_ context.Context, profile string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleted = append(m.deleted, profile)
	delete(m.data, profile)
	return nil
}
func (m *machine) DeleteAll(context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.browsers) > 0 {
		m.Error("profiles deleted while a browser runs")
	}
	gone := slices.Sorted(maps.Keys(m.data))
	m.deleted = append(m.deleted, gone...)
	clear(m.data)
	return gone, m.deleteFails
}

func (m *machine) Sandbox() bool      { return true }
func (m *machine) AnyCharacter() bool { return m.anyCharacter }

func (b *browser) Move(until time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.until = max(b.until, until)
	return nil
}
func (b *browser) Dial(ctx context.Context, door backend.Door) (net.Conn, error) {
	switch {
	case door == backend.CDP && b.m.cdp != nil:
		return b.m.cdp.dial(), nil
	case door == backend.View && b.m.neko != nil:
		return b.m.neko.Dial(ctx)
	}
	return nil, backend.ErrEnded
}

func (b *browser) Keeper() (name, password string) {
	return screentest.KeeperName, screentest.KeeperPassword
}
func (b *browser) Done() <-chan struct{} { return b.done }

func (b *browser) Saved() bool {
	select {
	case <-b.done:
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.saved
	default:
		return false
	}
}

func (b *browser) Stop(context.Context) error {
	b.m.mu.Lock()
	wait, hung, saveFails := b.m.stopping, b.m.hung, b.m.saveFails
	b.m.mu.Unlock()
	if hung {
		return errors.New("it takes too long")
	}
	if wait != nil {
		<-wait
	}
	b.mu.Lock()
	b.saved = !saveFails
	b.mu.Unlock()
	b.gone()
	return nil
}

func (b *browser) gone() {
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	if b.m.browsers[b.profile] == b {
		delete(b.m.browsers, b.profile)
		close(b.done)
	}
}

// boot starts a host's process.
func (m *machine) boot() *Host {
	mem, err := memory.Open(filepath.Join(m.dir, "memory"))
	if err != nil {
		m.Error(err)
		return nil
	}
	j, err := journal.Open(filepath.Join(m.dir, "journal"), m.clock)
	if err != nil {
		m.Error(err)
		return nil
	}
	h := New(Config{Version: "0.0.0", Backend: m, Memory: mem, Journal: j, Slots: m.slots, Now: m.now, Clock: m.clock,
		Log: slog.New(slog.DiscardHandler)})
	h.journal = m.journal
	return h
}

// crash ends the process, and what the next one ends when it opens the backend.
func (m *machine) crash(h *Host) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := h.Close(ctx); err != nil {
		m.Error(err)
	}
	m.mu.Lock()
	for id := range m.browsers {
		delete(m.browsers, id)
	}
	m.mu.Unlock()
	if err := errors.Join(h.cfg.Memory.Close(), h.cfg.Journal.Close()); err != nil {
		m.Error(err)
	}
}

// real is the host as the cases of the contract use one.
type real struct {
	m      *machine
	client browserhostv1connect.LinkClient
	mu     sync.Mutex
	h      *Host
	hang   func()
}

func (r *real) boot() {
	h := r.m.boot()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = h.connect(ctx, r.client, time.Millisecond, 4*time.Millisecond)
	}()
	r.h, r.hang = h, func() { cancel(); <-done }
}

func (r *real) host() *Host {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.h
}

func (r *real) Restart() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hang()
	r.m.crash(r.h)
	r.boot()
}

func (r *real) Running(profile string) string {
	h := r.host()
	h.mu.Lock()
	defer h.mu.Unlock()
	if p := h.profiles[profile]; p != nil && p.run != nil && !p.run.over {
		return p.run.session
	}
	return ""
}

func (r *real) LeaseEnd(profile string) time.Time {
	r.m.mu.Lock()
	b := r.m.browsers[profile]
	r.m.mu.Unlock()
	if b == nil {
		return time.Time{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return r.m.zero.Add(b.until)
}

func (r *real) Asked() int { return asked(r.host()) }

func asked(h *Host) (n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.profiles {
		for _, r := range []*run{p.run, p.next} {
			if r != nil {
				n += len(r.questions)
			}
		}
	}
	return n
}

func (r *real) Watching(string) bool { return false }
func (r *real) Tick()                { r.host().Tick() }

func (r *real) MoveFile(profile string) {
	e := &v1.Event{ProfileId: profile, SessionId: r.Running(profile),
		Event: &v1.Event_FileMoved{FileMoved: &v1.FileMoved{Direction: v1.FileMoved_DIRECTION_UPLOAD, Size: 1}}}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		err := r.host().Report(e)
		if errors.Is(err, memory.ErrUnconfirmed) && time.Now().Before(end) {
			continue
		}
		if err != nil {
			r.m.Error(err)
		}
		return
	}
}

func (r *real) Backup() (restore func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	file := filepath.Join(r.m.dir, "memory", "memory.db")
	b, err := os.ReadFile(file)
	if err != nil {
		r.m.Error(err)
	}
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.hang()
		r.m.crash(r.h)
		if err := os.WriteFile(file, b, 0o600); err != nil { //nolint:gosec // a folder of the test
			r.m.Error(err)
		}
		r.boot()
	}
}

// The cases that the gateway and a browser host must pass together, with this host and a fake gateway.
func TestConformance(t *testing.T) {
	browserhost.Run(t, browserhost.Sides{NoViewers: true, Gateway: browserhost.Fakes.Gateway,
		Host: func(t *testing.T, c *clock.Fake, url string, client *http.Client) browserhost.Host {
			r := &real{m: newMachine(t, c), client: browserhostv1connect.NewLinkClient(client, url)}
			r.boot()
			t.Cleanup(func() { r.hang(); r.m.crash(r.h) })
			return r
		}})
}

// wire is a host and a connection whose other end is the test.
type wire struct {
	*machine
	h *Host
	c *conn
}

func newWire(t *testing.T, set func(*machine)) *wire {
	t.Helper()
	m := newMachine(t, clock.NewFake(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)))
	if set != nil {
		set(m)
	}
	w := &wire{machine: m, h: m.boot()}
	w.connect()
	t.Cleanup(func() { m.crash(w.h) })
	return w
}

// connect is a new connection to a gateway that has confirmed the memory.
func (w *wire) connect() {
	w.Helper()
	w.c = w.h.attach(func() {})
	w.tell(stored(0))
}

func stored(n uint64) *v1.GatewayFrame {
	return &v1.GatewayFrame{Frame: &v1.GatewayFrame_EventsStored{EventsStored: &v1.EventsStored{Sequence: n}}}
}

func (w *wire) tell(f *v1.GatewayFrame) {
	w.Helper()
	if err := w.h.handle(w.c, f); err != nil {
		w.Fatal(err)
	}
}

func want(profile string, number uint64, session string) *v1.GatewayFrame {
	x := &v1.Want{ProfileId: profile, Number: number, State: &v1.Want_Stopped{Stopped: &v1.Stopped{}}}
	if session != "" {
		x.State = &v1.Want_Running{Running: &v1.Running{SessionId: session, Control: &v1.Running_Agent{Agent: &v1.Agent{}}, Hosts: []string{"a.test"}}}
	}
	return &v1.GatewayFrame{Frame: &v1.GatewayFrame_Want{Want: x}}
}

func yes(id uint64) *v1.GatewayFrame {
	return &v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: id, Lease: durationpb.New(browserhost.Lease)}}}
}

// next returns the next frame of the host that fits.
func (w *wire) next(what string, fits func(*v1.HostFrame) bool) *v1.HostFrame {
	w.Helper()
	for end := time.After(10 * time.Second); ; {
		select {
		case f := <-w.c.out:
			if fits(f) {
				return f
			}
		case <-end:
			w.Fatalf("never came: %s", what)
		}
	}
}

func (w *wire) question() uint64 {
	w.Helper()
	return w.next("a question about a lease", func(f *v1.HostFrame) bool { return f.GetRenew() != nil }).GetRenew().GetRequestId()
}

func (w *wire) reached(profile string, number uint64, failure v1.Failure) {
	w.Helper()
	r := w.next("an answer to a wanted state", func(f *v1.HostFrame) bool { return f.GetReached() != nil }).GetReached()
	if r.GetProfileId() != profile || r.GetNumber() != number || r.GetFailure() != failure {
		w.Errorf("reached %v, want %s %d %v", r, profile, number, failure)
	}
}

// quiet checks that the host has said nothing about a wanted state.
func (w *wire) quiet() {
	w.Helper()
	time.Sleep(50 * time.Millisecond) // too short only hides a fault, and never makes one up
	for {
		select {
		case f := <-w.c.out:
			if f.GetReached() != nil {
				w.Errorf("too early: %v", f)
			}
		default:
			return
		}
	}
}

// opens asks for the agent's stream. Its refusal says what the host thinks: LIMIT is that it would be let in, for this
// connection has no streams.
func (w *wire) opens(stream uint64, profile string, number uint64) v1.Closed_Reason {
	w.Helper()
	w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Open{Open: &v1.Open{StreamId: stream, Kind: v1.Open_KIND_CDP,
		Profile: &v1.Held{ProfileId: profile, Number: number}}}})
	return w.next("a refusal", func(f *v1.HostFrame) bool { return f.GetRefused() != nil }).GetRefused().GetReason()
}

func (w *wire) runs(profile string, number uint64, session string) {
	w.Helper()
	w.tell(want(profile, number, session))
	w.tell(yes(w.question()))
	w.reached(profile, number, 0)
}

func (m *machine) starts() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.started
}

// A browser that doesn't start, or for which there is no room, ends its session. The session doesn't get a second one.
func TestStartThatFails(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(*testing.T, *wire)
		want v1.Failure
	}{
		"the backend": {func(_ *testing.T, w *wire) { w.fail = errors.New("no browser") }, v1.Failure_FAILURE_START},
		"the journal": {func(t *testing.T, w *wire) {
			if err := os.RemoveAll(filepath.Join(w.dir, "journal")); err != nil {
				t.Fatal(err)
			}
		}, v1.Failure_FAILURE_START},
		"no slot": {func(_ *testing.T, w *wire) { w.runs("p", 1, "a"); w.runs("q", 1, "b") }, v1.Failure_FAILURE_NO_SLOT},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWire(t, nil)
			c.set(t, w)
			before := w.starts()
			w.tell(want("r", 1, "c"))
			if c.want == v1.Failure_FAILURE_START {
				w.tell(yes(w.question()))
			}
			w.reached("r", 1, c.want)
			w.tell(want("r", 1, "c"))
			w.reached("r", 1, c.want)
			w.tell(want("r", 2, "c"))
			w.reached("r", 2, v1.Failure_FAILURE_GONE)
			if n := w.starts() - before; n != 0 {
				t.Errorf("%d started", n)
			}
		})
	}
}

// The next session's browser starts only when the one before is certainly gone, however long that takes, and nobody hears
// before that it is. A new connection still hears of the one that isn't gone.
func TestOldBrowserThatTakesLong(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	free := make(chan struct{})
	w.mu.Lock()
	w.stopping = free
	w.mu.Unlock()
	w.tell(want("p", 2, "b"))
	w.quiet()
	w.c = w.h.attach(func() {})
	if s := w.next("the hello", func(f *v1.HostFrame) bool { return f.GetHello() != nil }).GetHello().GetProfiles(); len(s) != 1 || s[0].GetSessionId() != "a" || s[0].GetNumber() != 2 ||
		s[0].GetPresence() != v1.Presence_PRESENCE_UNSURE {
		t.Errorf("the hello names %v", s)
	}
	close(free)
	w.tell(yes(w.question()))
	w.reached("p", 2, 0)
	if n := w.starts(); n != 2 {
		t.Errorf("%d started", n)
	}
}

// A number that was replaced before its browser ran is never called reached: the gateway would take it for running.
func TestReplacedBeforeItStarts(t *testing.T) {
	w := newWire(t, nil)
	w.tell(want("p", 1, "a"))
	w.question()
	w.tell(want("p", 2, ""))
	w.reached("p", 2, 0)
}

// A session that ends while its browser starts: the browser that then comes is stopped, and only after that the end is
// confirmed. A connection made meanwhile hears of the session, or the gateway would take it for ended already.
func TestEndDuringAStart(t *testing.T) {
	w := newWire(t, nil)
	free := make(chan struct{})
	w.starting = free
	w.tell(want("p", 1, "a"))
	w.tell(yes(w.question()))
	<-free
	w.tell(want("p", 2, ""))
	w.quiet()
	w.c = w.h.attach(func() {})
	if s := w.next("the hello", func(f *v1.HostFrame) bool { return f.GetHello() != nil }).GetHello().GetProfiles(); len(s) != 1 || s[0].GetSessionId() != "a" || s[0].GetPresence() != v1.Presence_PRESENCE_UNSURE {
		t.Errorf("the hello names %v", s)
	}
	close(free)
	w.reached("p", 2, 0)
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.browsers) != 0 {
		t.Error("the browser runs on")
	}
}

// A host that is told to stop ends its browsers through the backend, which lets them write, instead of leaving them to their
// leases, and returns only when they are gone. The gateway hears that the sessions are over, and nothing starts afterwards.
func TestStop(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	free := make(chan struct{})
	w.mu.Lock()
	w.stopping = free
	w.mu.Unlock()
	stopped := make(chan error, 1)
	go func() { stopped <- w.h.Stop(context.Background()) }()
	select {
	case err := <-stopped:
		t.Fatalf("returned while the browser is there: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(free)
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	left := len(w.browsers)
	w.mu.Unlock()
	if left != 0 {
		t.Error("a browser is left")
	}
	w.reached("p", 1, v1.Failure_FAILURE_GONE)
	w.tell(want("q", 1, "b"))
	w.reached("q", 1, v1.Failure_FAILURE_GONE)
	if n := w.starts(); n != 1 {
		t.Errorf("%d started", n)
	}
}

// The gateway's page relies on it: a letter sent to a screen that doesn't take it is lost without an error.
func TestHelloSaysWhetherAnyCharacterIsTaken(t *testing.T) {
	w := newWire(t, nil)
	for _, says := range []bool{true, false} {
		w.anyCharacter = says
		w.c = w.h.attach(func() {})
		if got := w.next("the hello", func(f *v1.HostFrame) bool { return f.GetHello() != nil }).GetHello().GetAnyCharacter(); got != says {
			t.Errorf("the browsers take any character: %v, the hello says %v", says, got)
		}
	}
}

// A new connection hears whether a profile's browser may be there. The gateway frees a profile on NONE, so NONE comes only
// once the browser is gone, and a session that has ended but whose browser hasn't is not NONE (TestOldBrowserThatTakesLong).
func TestHelloPresence(t *testing.T) {
	w := newWire(t, nil)
	hello := func() map[string]v1.Presence {
		t.Helper()
		w.c = w.h.attach(func() {})
		got := map[string]v1.Presence{}
		for _, s := range w.next("the hello", func(f *v1.HostFrame) bool { return f.GetHello() != nil }).GetHello().GetProfiles() {
			got[s.GetProfileId()] = s.GetPresence()
		}
		w.tell(stored(0))
		return got
	}
	w.runs("p", 1, "a")
	w.tell(want("q", 1, ""))
	w.reached("q", 1, 0)
	if got := hello(); got["p"] != v1.Presence_PRESENCE_RUNNING || got["q"] != v1.Presence_PRESENCE_NONE {
		t.Errorf("while p runs: %v", got)
	}
	w.tell(want("p", 2, ""))
	w.reached("p", 2, 0)
	if got := hello(); got["p"] != v1.Presence_PRESENCE_NONE {
		t.Errorf("after p's end: %v", got)
	}
}

// A browser that ends by itself ends its session, and nobody gets a stream to it.
func TestBrowserEndsByItself(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	if p, q := w.opens(1, "p", 1), w.opens(2, "q", 1); p != v1.Closed_REASON_LIMIT || q != v1.Closed_REASON_NUMBER {
		t.Errorf("while it runs: %v, for another profile %v", p, q)
	}
	w.mu.Lock()
	b := w.browsers["p"]
	w.mu.Unlock()
	b.gone()
	w.reached("p", 1, v1.Failure_FAILURE_GONE)
	if got := w.opens(3, "p", 1); got != v1.Closed_REASON_NUMBER {
		t.Errorf("after its end: %v", got)
	}
}

// What can't be written down isn't done. What the number replaces ends all the same.
func TestDiskThatFails(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	if err := w.h.cfg.Memory.Close(); err != nil { // from now on every change fails
		t.Fatal(err)
	}
	if err := w.h.handle(w.c, want("p", 2, "b")); err == nil {
		t.Error("the connection goes on, so the gateway wouldn't say it again")
	}
	w.quiet()
	w.mu.Lock()
	n := len(w.browsers)
	w.mu.Unlock()
	if n != 0 || w.starts() != 1 {
		t.Errorf("%d run, %d started", n, w.starts())
	}
	w.crash(w.h)
	w.h = w.boot()
	w.connect()
	w.runs("p", 2, "b")
}

// New sign-in: the profile's data is gone before its browser starts.
func TestEmptyProfile(t *testing.T) {
	w := newWire(t, nil)
	f := want("p", 1, "a")
	f.GetWant().GetRunning().EmptyProfile = true
	w.tell(f)
	w.tell(yes(w.question()))
	w.reached("p", 1, 0)
	w.runs("q", 1, "b")
	if !slices.Equal(w.deleted, []string{"p"}) {
		t.Errorf("deleted %v", w.deleted)
	}
}

// How long nobody has used the browser is what the gateway ends an idle session by.
func TestIdle(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	for i := range 2 {
		w.clock.Advance(renewEvery)
		w.h.Tick()
		r := w.next("a question", func(f *v1.HostFrame) bool { return f.GetRenew() != nil }).GetRenew()
		w.tell(yes(r.GetRequestId()))
		if got, want := r.GetIdle().AsDuration(), time.Duration(i+1)*renewEvery; got != want {
			t.Errorf("idle for %v, want %v", got, want)
		}
	}
}

// A gateway that takes nothing doesn't fill the memory, and holds up nobody.
func TestGatewayThatTakesNothing(t *testing.T) {
	w := newWire(t, nil)
	ended := false
	w.c = w.h.attach(func() { ended = true })
	w.h.mu.Lock()
	for range backlog + 1 {
		w.h.say(&v1.HostFrame{})
	}
	gone := w.h.conn == nil
	w.h.mu.Unlock()
	if !ended || !gone {
		t.Error("the connection goes on")
	}
}

// What can't be a wanted state changes nothing, and doesn't end the connection: the gateway would only repeat it.
func TestWantThatCannotBe(t *testing.T) {
	w := newWire(t, nil)
	w.tell(want("../p", 1, "a"))
	w.tell(want("p", 1, "../a"))
	w.tell(want("p", 0, "a"))
	w.runs("p", 1, "a")
	if n := w.starts(); n != 1 {
		t.Errorf("%d started", n)
	}
}

// A browser that doesn't end holds its slot and its profile until it is certainly gone, also when its stop has failed.
func TestStopThatFails(t *testing.T) {
	w := newWire(t, func(m *machine) { m.slots = 1 })
	w.runs("p", 1, "a")
	w.mu.Lock()
	w.hung = true
	b := w.browsers["p"]
	w.mu.Unlock()
	w.tell(want("p", 2, ""))
	w.quiet()
	w.tell(want("q", 1, "b"))
	w.reached("q", 1, v1.Failure_FAILURE_NO_SLOT)
	b.gone()
	w.reached("p", 2, 0)
	w.runs("q", 2, "c")
}

// After a restart nothing runs. A wanted state from before is answered with how it went, and never as reached.
func TestAfterARestart(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	w.mu.Lock()
	w.fail = errors.New("no browser")
	w.mu.Unlock()
	w.tell(want("q", 1, "b"))
	w.tell(yes(w.question()))
	w.reached("q", 1, v1.Failure_FAILURE_START)
	w.crash(w.h)
	w.h = w.boot()
	w.connect()
	w.tell(want("p", 1, "a"))
	w.reached("p", 1, v1.Failure_FAILURE_GONE)
	w.tell(want("q", 1, "b"))
	w.reached("q", 1, v1.Failure_FAILURE_START)
}

// A lease has an upper limit whatever the gateway says, and an answer that comes late takes nothing back: the browser
// goes on until the latest end that it has.
func TestLeases(t *testing.T) {
	w := newWire(t, nil)
	w.tell(want("p", 1, "a"))
	w.tell(yes(w.question()))
	w.reached("p", 1, 0)
	w.clock.Advance(renewEvery)
	w.h.Tick()
	first := w.question()
	w.clock.Advance(renewEvery)
	w.h.Tick()
	w.tell(yes(w.question()))
	w.tell(yes(first))
	w.clock.Advance(browserhost.Lease - time.Second)
	w.h.Tick()
	w.quiet()
	if got := w.opens(1, "p", 1); got != v1.Closed_REASON_LIMIT {
		t.Errorf("before its lease ends: %v", got)
	}
	w.clock.Advance(time.Second)
	if got := w.opens(2, "p", 1); got != v1.Closed_REASON_ENDED { // no Tick has noticed yet
		t.Errorf("after its lease: %v", got)
	}
}

// A token is only for the present number, and only while an agent has control.
// A first answer that can't be one starts nothing.
func TestLeaseThatCannotBe(t *testing.T) {
	w := newWire(t, nil)
	w.tell(want("p", 1, "a"))
	long := yes(w.question())
	long.GetRenewed().Lease = durationpb.New(browserhost.Lease + 1)
	w.tell(long)
	w.reached("p", 1, v1.Failure_FAILURE_GONE)
	if n := w.starts(); n != 0 {
		t.Errorf("%d started", n)
	}
}

// Only some of the questions are answered. The others don't pile up, and a refusal that comes after a whole lease is too old
// to count.
func TestQuestionsWithoutAnswers(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	var first uint64
	for i := range 20 {
		w.clock.Advance(renewEvery)
		w.h.Tick()
		q := w.question()
		if i == 0 {
			first = q
		}
		if i == 4 {
			w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: first}}})
		}
		if i%2 == 1 { // one in two gets lost
			w.tell(yes(q))
		}
		if n := asked(w.h); n > w.h.window() {
			t.Fatalf("%d questions are open", n)
		}
	}
	w.quiet()
	if n := w.starts(); n != 1 || w.opens(1, "p", 1) != v1.Closed_REASON_LIMIT {
		t.Errorf("%d started, and the last one doesn't run any more", n)
	}
}

// What still comes from a connection that was replaced changes nothing.
func TestOldConnection(t *testing.T) {
	w := newWire(t, nil)
	old := w.c
	w.c = w.h.attach(func() {})
	if err := w.h.handle(old, want("p", 1, "a")); err == nil {
		t.Error("the old connection goes on")
	}
	w.quiet()
	if ids := w.h.cfg.Memory.Profiles(); len(ids) != 0 {
		t.Errorf("it knows %v", ids)
	}
}

// A wanted state that is too large to be kept is answered, so that the gateway doesn't repeat it for ever, and the browser
// of the state before it ends.
func TestWantThatCannotBeKept(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	f := want("p", 2, "a")
	f.GetWant().GetRunning().StartUrl = "https://a.test/" + strings.Repeat("a", 100_000)
	free := make(chan struct{})
	w.mu.Lock()
	w.stopping = free
	w.mu.Unlock()
	w.tell(f)
	w.quiet() // not before the browser is gone
	close(free)
	w.reached("p", 2, v1.Failure_FAILURE_START)
	w.runs("p", 3, "b")

	// Nobody waits for the refusal any more when a later number comes before it.
	free = make(chan struct{})
	w.mu.Lock()
	w.stopping = free
	w.mu.Unlock()
	f.GetWant().Number = 4
	w.tell(f)
	w.tell(want("p", 5, ""))
	close(free)
	w.reached("p", 5, 0)
}

// Nothing starts before the gateway has said how many events it has: the memory could be an old copy. The host asks for that
// after every Hello, also without events, and again if no answer comes.
func TestNothingStartsUnconfirmed(t *testing.T) {
	w := newWire(t, nil)
	reports := func(f *v1.HostFrame) bool { return f.GetEvents() != nil }
	w.crash(w.h)
	w.h = w.boot()
	w.c = w.h.attach(func() {})
	w.next("a report without events", reports)
	w.tell(want("p", 1, "a"))
	w.tell(want("q", 1, "b"))
	w.tell(want("q", 2, ""))
	w.reached("q", 2, 0)
	w.quiet()
	w.h.Tick()
	if len(w.c.out) != 0 {
		t.Error("the host asks at every tick")
	}
	w.clock.Advance(renewEvery)
	w.h.Tick()
	w.next("another report", reports)
	if n := asked(w.h); n != 0 || w.starts() != 0 {
		t.Errorf("%d questions about a lease, %d starts", n, w.starts())
	}
	w.tell(stored(0))
	w.tell(yes(w.question()))
	w.reached("p", 1, 0)
	w.quiet()
	w.tell(stored(0))
	w.quiet() // it is done once
	if n := w.starts(); n != 1 {
		t.Errorf("%d started", n)
	}
}

// What waited is forgotten with its connection: the next one can be to a gateway that doesn't want it any more.
func TestWaitedOnAnOldConnection(t *testing.T) {
	w := newWire(t, nil)
	w.crash(w.h)
	w.h = w.boot()
	w.c = w.h.attach(func() {})
	w.tell(want("p", 1, "a"))
	w.connect()
	if p, there := w.h.cfg.Memory.Profile("p"); there {
		t.Errorf("the host goes on with %v", p.Want)
	}
}

// What waits for the gateway's word has an end, and the highest number counts, in whatever order they came.
func TestWaitsForTheWord(t *testing.T) {
	w := newWire(t, nil)
	w.crash(w.h)
	w.h = w.boot()
	w.c = w.h.attach(func() {})
	w.tell(want("p", 2, "b"))
	w.tell(want("p", 1, "a"))
	for n := range uint64(backlog - 2) {
		w.tell(want("q", n+1, "c"))
	}
	if w.h.handle(w.c, want("q", backlog, "c")) == nil {
		t.Error("the host keeps more and more")
	}
	w.tell(stored(0))
	if p, _ := w.h.cfg.Memory.Profile("p"); p.Want.GetNumber() != 2 || !w.h.cfg.Memory.Started("b") || w.h.cfg.Memory.Started("a") {
		t.Errorf("the host has reached %v", p.Want)
	}
}

// The gateway has more events than this host has ever made. What waited is answered, and nothing starts any more.
func TestOldCopy(t *testing.T) {
	w := newWire(t, nil)
	w.crash(w.h)
	w.h = w.boot()
	w.c = w.h.attach(func() {})
	w.tell(want("p", 1, "a"))
	w.tell(stored(1))
	w.reached("p", 1, v1.Failure_FAILURE_START)
	w.tell(want("p", 2, "b"))
	w.reached("p", 2, v1.Failure_FAILURE_START)
	w.tell(want("p", 3, ""))
	w.reached("p", 3, 0)
	if n := w.starts(); n != 0 {
		t.Errorf("%d started", n)
	}
}

// A refusal that comes when the browser is already ending says nothing new, and the host remembers no question of it.
func TestQuestionsOfAnEndedBrowser(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	free := make(chan struct{})
	w.mu.Lock()
	w.stopping = free
	w.mu.Unlock()
	w.clock.Advance(renewEvery)
	w.h.Tick()
	q := w.question()
	w.tell(want("p", 1, "b")) // a conflict
	if n := asked(w.h); n != 0 {
		t.Errorf("%d questions stay", n)
	}
	w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: q}}})
	close(free)
	w.reached("p", 1, v1.Failure_FAILURE_CONFLICT)
}

// An answer to a question that was asked on an earlier connection doesn't count.
func TestAnswerToAnOldConnection(t *testing.T) {
	w := newWire(t, nil)
	w.tell(want("p", 1, "a"))
	old := w.question()
	w.connect()
	w.tell(yes(old))
	w.quiet()
	if n := w.starts(); n != 0 {
		t.Errorf("%d started", n)
	}
}

// Events go out in the order of their numbers. If a later one overtook an earlier one, the gateway would confirm both, and
// the earlier one would be missing in the audit log.
func TestEventsInTheirOrder(t *testing.T) {
	w := newWire(t, nil)
	w.h.mu.Lock() // the first one can't go out
	var both sync.WaitGroup
	for range 2 {
		both.Go(func() {
			if err := w.h.Report(&v1.Event{ProfileId: "p"}); err != nil {
				t.Error(err)
			}
		})
	}
	for end := time.Now().Add(10 * time.Second); len(w.h.cfg.Memory.Events()) == 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // too short only hides a fault
	if n := len(w.h.cfg.Memory.Events()); n != 1 {
		t.Errorf("%d have a number before the first is on its way", n)
	}
	w.h.mu.Unlock()
	both.Wait()
}

// A browser ends while the number of a hand-over is written. The gateway hears that it is gone, and never only "reached".
func TestEndDuringAHandOver(t *testing.T) {
	w := newWire(t, nil)
	for i := range uint64(20) {
		session := fmt.Sprint("s", i)
		w.runs("p", 2*i+1, session)
		w.mu.Lock()
		b := w.browsers["p"]
		w.mu.Unlock()
		go b.gone()
		w.tell(want("p", 2*i+2, session))
		w.next("the word that it is gone", func(f *v1.HostFrame) bool {
			return f.GetReached().GetNumber() == 2*i+2 && f.GetReached().GetFailure() == v1.Failure_FAILURE_GONE
		})
	}
}

// A start fails after another session has taken its place. That is no failure of the new one.
func TestStartThatFailsTooLate(t *testing.T) {
	w := newWire(t, nil)
	step := make(chan struct{})
	w.mu.Lock()
	w.starting, w.fail = step, errors.New("no browser")
	w.mu.Unlock()
	w.tell(want("p", 1, "a"))
	w.tell(yes(w.question()))
	<-step
	w.tell(want("p", 2, "b"))
	w.mu.Lock()
	w.starting = nil
	w.mu.Unlock()
	step <- struct{}{}
	w.tell(yes(w.question()))
	w.reached("p", 2, 0)
}

// Close returns although something hangs, and says so.
func TestCloseHasAnEnd(t *testing.T) {
	w := newWire(t, nil)
	step := make(chan struct{})
	w.mu.Lock()
	w.starting = step
	w.mu.Unlock()
	w.tell(want("p", 1, "a"))
	w.tell(yes(w.question()))
	<-step
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if err := w.h.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("closed: %v", err)
	}
	step <- struct{}{}
}

// renewEvery is how often the host asks with the default lease.
const renewEvery = deadline.Default / 3

// The gateway's Settings set the lease: the host asks after a third of it, or of a shorter grant, and takes no longer
// one. Settings that can't be kept end the connection.
func TestSettings(t *testing.T) {
	settings := func(lease time.Duration, l *v1.Limits) *v1.GatewayFrame {
		s := &v1.Settings{Limits: l}
		if lease != 0 {
			s.Lease = durationpb.New(lease)
		}
		return &v1.GatewayFrame{Frame: &v1.GatewayFrame_Settings{Settings: s}}
	}
	w := newWire(t, nil)
	for _, bad := range []*v1.GatewayFrame{
		settings(30*time.Second, nil), settings(11*time.Minute, nil),
		{Frame: &v1.GatewayFrame_Settings{Settings: &v1.Settings{Lease: &durationpb.Duration{Seconds: 60, Nanos: -1}}}},
		settings(0, &v1.Limits{Streams: 300}), settings(0, &v1.Limits{Streams: 256, StreamWindow: 16 << 20}),
	} {
		if err := w.h.handle(w.c, bad); err == nil {
			t.Errorf("%v is taken", bad)
		}
	}
	w.tell(settings(6*time.Minute, &v1.Limits{Streams: 8}))
	w.tell(want("p", 1, "a"))
	q := w.question()
	w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: q, Lease: durationpb.New(6 * time.Minute)}}})
	w.reached("p", 1, 0)
	w.clock.Advance(2*time.Minute - time.Second)
	w.h.Tick()
	if len(w.c.out) != 0 {
		t.Fatalf("asked before a third of the lease: %v", <-w.c.out)
	}
	w.clock.Advance(time.Second)
	w.h.Tick()
	q = w.question()
	w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: q, Lease: durationpb.New(time.Minute)}}})
	w.clock.Advance(20 * time.Second) // a third of the shorter grant
	w.h.Tick()
	q = w.question()
	w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: q, Lease: durationpb.New(7 * time.Minute)}}})
	w.reached("p", 1, v1.Failure_FAILURE_GONE) // longer than the lease of the Settings
	if h := w.h; h.streamLimit() != 8 {
		t.Errorf("the gateway's stream limit isn't kept: %d", h.streamLimit())
	}
}

// After a short grant the worker asks every second, and an answer to any question of the last lease still counts: a slow
// line ends nothing that its answers would have kept.
func TestShortGrantsKeepTheQuestionsOfALease(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	w.tell(want("p", 2, "a"))
	q := w.question()
	w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: q, Lease: durationpb.New(3 * time.Second)}}})
	w.reached("p", 2, 0)
	var first uint64
	for i := range 40 {
		w.clock.Advance(time.Second)
		w.h.Tick()
		if q := w.question(); i == 0 {
			first = q
		}
	}
	w.h.mu.Lock()
	r := w.h.profiles["p"].run
	before, asked := r.until, len(r.questions)
	w.h.mu.Unlock()
	if asked < 40 {
		t.Fatalf("%d questions kept of 40 within one lease", asked)
	}
	w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: first, Lease: durationpb.New(deadline.Default)}}})
	w.h.mu.Lock()
	after := r.until
	w.h.mu.Unlock()
	if after <= before {
		t.Errorf("the answer to the first question of a short grant gave nothing: until %v, before %v", after, before)
	}
	// And the worker asks no quicker than every second, so that this stays bounded.
	w.h.Tick()
	select {
	case f := <-w.c.out:
		if f.GetRenew() != nil {
			t.Errorf("asked again within the same second")
		}
	default:
	}
}

// A stopped browser is saved only when its backend confirms the profile write, and the proof names that session.
func TestStoppedProfileReportsOnlyAConfirmedSave(t *testing.T) {
	for _, fails := range []bool{false, true} {
		t.Run(fmt.Sprint(fails), func(t *testing.T) {
			w := newWire(t, func(m *machine) { m.saveFails = fails })
			w.runs("p", 1, "a")
			w.tell(want("p", 2, ""))
			r := w.next("stopped profile", func(f *v1.HostFrame) bool { return f.GetReached() != nil }).GetReached()
			saved := "a"
			if fails {
				saved = ""
			}
			if r.GetNumber() != 2 || r.GetFailure() != 0 || r.GetSavedSessionId() != saved {
				t.Fatalf("unconfirmed or wrong save: %v", r)
			}
			w.runs("p", 3, "b")
			w.tell(want("p", 3, "b"))
			r = w.next("running profile", func(f *v1.HostFrame) bool { return f.GetReached() != nil }).GetReached()
			if r.GetSavedSessionId() != "" {
				t.Fatalf("a running session reported an old save: %v", r)
			}
		})
	}
}
