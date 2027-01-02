package pool

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/pkg/poolwire"
)

const (
	// MaxLane, MaxWaiting and MaxWaitingBytes bound what waits for one store, for all, and the size of the words among it. A
	// frame over them is refused, and the gateway sends it again.
	MaxLane         = 64
	MaxWaiting      = 1024
	MaxWaitingBytes = 64 << 20
	// StuckAfter is how long a shared write may take before the pool gives up (ErrStuck).
	StuckAfter = 30 * time.Second

	renewCheck    = 10 * time.Minute
	stableSession = time.Minute
	stopGrace     = 5 * time.Second
)

// Config is what a pool runs with. The caller holds the pool's lock from before it read the keys until the process ends.
type Config struct {
	// EndingFor is the host's retention window; nil means seven days, zero means one attempt of at most ten seconds.
	EndingFor    *time.Duration
	HTTP         *http.Client
	Dir          string // the pool's folder
	Identity     *tunnel.Identity
	Gateway      *tunnel.Gateway
	Certificates *tunnel.Certificates
	Keys         Backend
	// SealIdentities has Keys wrap the private keys of a new store's identity: a key service seals the keyring.
	SealIdentities bool
	Register       *Register
	// Open makes the broker of one store, which has caught up.
	Open                   func(context.Context, *Opened) (Runner, error)
	Version                string
	Log                    *slog.Logger
	MinBackoff, MaxBackoff time.Duration // default: the tunnel's
	Stuck                  time.Duration // default StuckAfter
	Now                    func() time.Time
}

// Opened is a store that is ready to be used.
type Opened struct {
	Workspace, Dir, Group string
	TrustBundle           []byte
	Repin                 bool // the host had the bundle replaced: the store takes it instead of the grant keys that it trusts
	Identity              *tunnel.Identity
	Certificates          *tunnel.Certificates
	Store                 *store.Store // the pool closes it
	// Permit is tunnel.Config.Permit.
	Permit func(ctx context.Context) ([]byte, error)
}

// Runner is the broker of one store.
type Runner interface {
	// CaughtUp writes down what went while the store caught up (store.Tx.Unwritten).
	CaughtUp() error
	// Run serves the store until ctx ends, and leaves nothing that uses it.
	Run(ctx context.Context) error
	Close()
}

// Pool holds the stores of many workspaces. Each has a lane of its own, in which everything about it happens in turn, so that one
// that is slow holds up only itself. mu covers memory alone: nobody opens, writes or sends while holding it.
type Pool struct {
	c    Config
	run  string
	keys guarded
	reg  *guard // the register's

	turns   chan struct{}
	turnFor time.Duration

	mu      sync.Mutex
	members map[string]*member // by workspace
	link    *link              // the present connection
	// refusedWishes are the gateway's wishes in this connection that the host's list refuses, by workspace. refusedMore: there
	// were more than are kept.
	refusedWishes map[string]wish
	refusedMore   bool
	waiting       int
	bytes         int
	closing       bool
	ended         chan struct{}   // made by the first shutdown, closed when every store is
	life          context.Context //nolint:containedctx // of all stores, from Run
	lanes         sync.WaitGroup
}

// New returns a pool.
func New(c Config) (*Pool, error) {
	if c.Dir == "" || c.Identity == nil || c.Gateway == nil || c.Certificates == nil || c.Keys == nil || c.Register == nil || c.Open == nil {
		return nil, errors.New("pool: incomplete configuration")
	}
	if c.EndingFor != nil && *c.EndingFor < 0 {
		return nil, errors.New("pool: negative service ending window")
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	c.MinBackoff, c.MaxBackoff = cmp.Or(c.MinBackoff, tunnel.MinBackoff), cmp.Or(c.MaxBackoff, tunnel.MaxBackoff)
	c.Stuck = cmp.Or(c.Stuck, StuckAfter)
	c.Gateway.Certificate = c.Certificates.Current
	p := &Pool{c: c, run: rand.Text(), keys: guarded{c.Keys, &guard{now: time.Now}}, reg: &guard{now: time.Now},
		turns: make(chan struct{}, MaxLists), turnFor: turnFor, members: map[string]*member{}, life: context.Background()}
	c.Register.busy = p.reg.begin
	all, err := c.Register.All()
	if err != nil {
		return nil, err
	}
	for _, e := range all {
		p.members[e.Workspace] = &member{workspace: e.Workspace, entry: e, ready: make(chan struct{})}
	}
	return p, nil
}

// Run serves the pool until ctx ends. After ErrStuck something may still write.
func (p *Pool) Run(ctx context.Context) error {
	life, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	p.mu.Lock()
	p.life = life
	for _, t := range p.members {
		if t.entry.State == Removing {
			p.postLocked(t, job{do: func() { _ = p.finishRemoval(t) }})
		}
	}
	p.mu.Unlock()
	go p.watch(life, stop)
	attempt := 0
	for life.Err() == nil {
		start := time.Now()
		welcomed, err := p.connect(life)
		if life.Err() != nil {
			break
		}
		if welcomed && time.Since(start) >= stableSession {
			attempt = 0
		}
		p.c.Log.Warn("pool: disconnected", "err", err)
		select {
		case <-life.Done():
		case <-time.After(p.backoff(attempt)):
		}
		attempt++
	}
	return p.shutdown(context.Cause(life))
}

func (p *Pool) lifetime() context.Context {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.life
}

// watch ends the pool when a shared part is stuck.
func (p *Pool) watch(ctx context.Context, stop context.CancelCauseFunc) {
	t := time.NewTicker(max(p.c.Stuck/10, time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for what, g := range map[string]*guard{"key backend": p.keys.g, "register": p.reg} {
				if g.stuck(p.c.Stuck) {
					p.c.Log.Error("pool: a write doesn't end: ending every tunnel and the process", "to", what, "after", p.c.Stuck)
					stop(ErrStuck)
					return
				}
			}
		}
	}
}

// shutdown ends every store. When something is stuck it waits only for the tunnels, and not for long. Otherwise it waits as long
// as a shared write may take, and returns ErrStuck if the end didn't come. Another call waits for the same end.
func (p *Pool) shutdown(cause error) error {
	p.mu.Lock()
	p.closing = true
	if p.ended == nil {
		p.ended = make(chan struct{})
		go p.haltAll(slices.Collect(maps.Values(p.members)))
	}
	done := p.ended
	p.mu.Unlock()
	known := errors.Is(cause, ErrStuck)
	limit := p.c.Stuck
	if known {
		limit = stopGrace
	}
	select {
	case <-done:
		if !known {
			return nil
		}
	case <-time.After(limit):
	}
	return ErrStuck
}

func (p *Pool) haltAll(all []*member) {
	defer close(p.ended)
	p.lanes.Wait() // no lane begins any more, so what is only theirs is now this function's
	var wg sync.WaitGroup
	for _, t := range all {
		wg.Go(func() { p.halt(t) })
	}
	wg.Wait()
}

// backoff is uniform in [0, min(max, min·2^attempt)].
func (p *Pool) backoff(attempt int) time.Duration {
	d := p.c.MinBackoff
	for i := 0; i < attempt && d < p.c.MaxBackoff; i++ {
		d *= 2
	}
	d = min(d, p.c.MaxBackoff)
	var b [8]byte
	_, _ = rand.Read(b[:])
	return time.Duration(binary.LittleEndian.Uint64(b[:]) % (uint64(d) + 1)) //nolint:gosec // G115: d > 0
}

// job is one step in a lane.
type job struct {
	link *link // the connection it belongs to: the step is left out when that has ended. nil: none
	size int
	do   func()
}

// tryLocked adds a job to the store's lane, or reports false when too much waits. Whoever looked the store up holds the lock since
// then: a lane that ends may forget its store.
func (p *Pool) tryLocked(t *member, j job) bool {
	if len(t.queue) >= MaxLane || p.waiting >= MaxWaiting || p.bytes+j.size > MaxWaitingBytes {
		if t.entry.State == 0 && !t.running {
			delete(p.members, t.workspace)
		}
		return false
	}
	return p.postLocked(t, j)
}

// postLocked is tryLocked without the bounds, for the pool's own steps and the host's.
func (p *Pool) postLocked(t *member, j job) bool {
	if p.closing {
		return false
	}
	t.queue = append(t.queue, j)
	p.waiting++
	p.bytes += j.size
	if !t.running {
		t.running = true
		p.lanes.Go(func() { p.lane(t) })
	}
	return true
}

func (p *Pool) lane(t *member) {
	for {
		p.mu.Lock()
		if len(t.queue) == 0 || p.closing {
			p.waiting -= len(t.queue)
			t.queue, t.running = nil, false
			if t.entry.State == 0 {
				delete(p.members, t.workspace) // nothing came of it
			}
			p.mu.Unlock()
			return
		}
		j := t.queue[0]
		t.queue[0] = job{}
		t.queue = t.queue[1:]
		p.waiting--
		p.mu.Unlock()
		if j.link == nil || !j.link.over() {
			j.do()
		}
		p.mu.Lock()
		p.bytes -= j.size // until here its word is in memory
		p.mu.Unlock()
	}
}

// withdrawLocked takes back the steps that wait for a connection that has ended. A lane that hangs doesn't get to them, and they
// would take the places of all stores.
func (p *Pool) withdrawLocked(t *member) {
	t.queue = slices.DeleteFunc(t.queue, func(j job) bool {
		if j.link == nil || j.link == p.link {
			return false
		}
		p.waiting--
		p.bytes -= j.size
		return true
	})
}

// begin makes l the present connection. Every store says where it stands.
func (p *Pool) begin(l *link) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.link, p.refusedWishes, p.refusedMore = l, map[string]wish{}, false
	for _, name := range slices.Sorted(maps.Keys(p.members)) {
		t := p.members[name]
		t.words, t.caught = 0, 0
		p.withdrawLocked(t)
		p.postLocked(t, job{link: l, do: func() { p.present(l, t) }})
	}
}

// finish ends every permit: none outlives its connection.
func (p *Pool) finish(*link) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.link, p.refusedWishes, p.refusedMore = nil, nil, false // the next connection is asked for everything again
	for _, t := range p.members {
		t.forbid()
	}
}

// receive hands a frame to its store's lane. What doesn't name a store of this pool in all three parts is ignored.
func (p *Pool) receive(l *link, fr *brokerv1.PoolGatewayFrame) {
	switch m := fr.GetFrame().(type) {
	case *brokerv1.PoolGatewayFrame_Enrol:
		workspace, app, after := m.Enrol.GetWorkspace(), m.Enrol.GetApp(), m.Enrol.GetAfter()
		if !poolwire.ValidWanted(workspace, app) {
			return
		}
		p.mu.Lock()
		t := p.memberLocked(workspace)
		ok := p.tryLocked(t, job{link: l, do: func() { p.enrol(l, t, app, after) }})
		p.mu.Unlock()
		if !ok {
			l.refuse(&brokerv1.StoreRef{Workspace: workspace}, brokerv1.StoreRefusal_CODE_UNAVAILABLE)
		}
	case *brokerv1.PoolGatewayFrame_Binding:
		p.hand(l, m.Binding.GetStore(), len(m.Binding.GetTrustBundle()), func(t *member) func() {
			return func() { p.bind(l, t, m.Binding) }
		})
	case *brokerv1.PoolGatewayFrame_Word:
		p.hear(l, m.Word)
	case *brokerv1.PoolGatewayFrame_Permit:
		if len(m.Permit.GetPermit()) == poolwire.NonceSize {
			p.hand(l, m.Permit.GetStore(), 0, func(t *member) func() {
				word := t.words
				return func() { p.permit(l, t, word, m.Permit.GetPermit()) }
			})
		}
	case *brokerv1.PoolGatewayFrame_Remove:
		p.order(l, m.Remove.GetStore(), m.Remove.GetPurpose())
	case *brokerv1.PoolGatewayFrame_Refusal:
		p.hand(l, m.Refusal.GetStore(), 0, func(t *member) func() { return func() { p.refused(t, m.Refusal.GetCode()) } })
	}
}

// order gives an order to remove a store to the workspace's lane, also when the store isn't the present one: the gateway keeps
// asking until it gets an answer.
func (p *Pool) order(l *link, ref *brokerv1.StoreRef, purpose brokerv1.RemoveStore_Purpose) {
	if !poolwire.ValidRef(ref.GetEnrolmentId(), ref.GetWorkspace(), ref.GetBrokerId()) {
		return
	}
	p.mu.Lock()
	t := p.memberLocked(ref.GetWorkspace())
	ok := p.tryLocked(t, job{link: l, do: func() { p.remove(l, t, ref, purpose) }})
	p.mu.Unlock()
	if !ok {
		l.refuse(ref, brokerv1.StoreRefusal_CODE_UNAVAILABLE)
	}
}

// memberLocked is the workspace's member, a new one if there is none.
func (p *Pool) memberLocked(workspace string) *member {
	t := p.members[workspace]
	if t == nil {
		t = &member{workspace: workspace, ready: make(chan struct{})}
		p.members[workspace] = t
	}
	return t
}

// hand gives a step to the store that ref names, if this pool has it. step is called under the lock and returns the step, or nil
// for none.
func (p *Pool) hand(l *link, ref *brokerv1.StoreRef, size int, step func(*member) func()) {
	p.mu.Lock()
	t := p.namedLocked(ref)
	ok := true
	if t != nil {
		ref = t.ref() // to answer with nothing else that the gateway's has
		if do := step(t); do != nil {
			ok = p.tryLocked(t, job{link: l, size: size, do: do})
		}
	}
	p.mu.Unlock()
	if !ok {
		l.refuse(ref, brokerv1.StoreRefusal_CODE_UNAVAILABLE)
	}
}

func (p *Pool) namedLocked(ref *brokerv1.StoreRef) *member {
	t := p.members[ref.GetWorkspace()]
	if t == nil || t.entry.Broker == "" || t.entry.ID != ref.GetEnrolmentId() || t.entry.Broker != ref.GetBrokerId() {
		return nil
	}
	return t
}

// hear puts a word together. Its parts follow each other on the connection, so this is the reader's, not a lane's. From its first
// part on, no permit counts that isn't for it.
func (p *Pool) hear(l *link, m *brokerv1.StoreWord) {
	ref := m.GetStore()
	p.mu.Lock()
	known := p.namedLocked(ref) != nil
	p.mu.Unlock()
	if !known {
		return
	}
	list, err := l.heard.Add(ref.GetEnrolmentId(), m.GetHighest(), fromWire(m.GetOrders()), m.GetPart(), m.GetParts())
	var refuse brokerv1.StoreRefusal_Code
	size := 0
	switch {
	case errors.Is(err, poolwire.ErrTooMuch):
		refuse = brokerv1.StoreRefusal_CODE_TOO_MUCH
	case err != nil || list != nil && string(list.Digest()) != string(m.GetDigest()):
		refuse = brokerv1.StoreRefusal_CODE_INVALID
	case list != nil:
		size = list.Size()
	}
	p.hand(l, ref, size, func(t *member) func() {
		t.words++
		word := t.words
		switch {
		case refuse != 0:
			return func() { p.answerRefusal(l, t, refuse) }
		case list != nil:
			return func() { p.word(l, t, word, *list, m.GetDigest()) }
		}
		return nil
	})
}

func (l *link) refuse(ref *brokerv1.StoreRef, code brokerv1.StoreRefusal_Code) {
	l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Refusal{Refusal: &brokerv1.StoreRefusal{Store: ref, Code: code}}})
}

func fromWire(rs []*brokerv1.Retirement) []poolwire.Retirement {
	out := make([]poolwire.Retirement, 0, len(rs))
	for _, r := range rs {
		out = append(out, poolwire.Retirement{Connection: r.GetConnectionId(), Slot: r.GetSlot(), UpTo: r.GetUpTo()})
	}
	return out
}

func toWire(rs []poolwire.Retirement) []*brokerv1.Retirement {
	out := make([]*brokerv1.Retirement, 0, len(rs))
	for _, r := range rs {
		out = append(out, &brokerv1.Retirement{ConnectionId: r.Connection, Slot: r.Slot, UpTo: r.UpTo})
	}
	return out
}

var errPermitGone = fmt.Errorf("pool: no permit: %w", context.Canceled)
