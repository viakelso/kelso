package pool

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/poolwire"
)

// maxAhead is how far a word may be ahead of a store's own numbers (broker/internal/store).
const maxAhead = 1 << 32

// FakePool is a pool that keeps everything in memory. What it would write to its disk is in stores and outlives Stop.
type FakePool struct {
	g    PoolGateway
	keys Keys
	cert []byte

	life sync.Mutex
	end  context.CancelFunc // of the present run. Stop mustn't wait for mu: a frame that the gateway doesn't take holds it

	mu     sync.Mutex
	stores map[string]*poolStore // by workspace
	run    *poolRun              // nil while it is stopped
}

// poolStore is a store with its enrolment. Its credentials stand for the files and keys that a real one has.
type poolStore struct {
	store
	known
	bound   bool
	removed bool
	former  []*brokerv1.StoreRef // that the workspace had before
	creds   map[[2]string]uint64 // the number of the sign-in, by connection and slot
}

// poolRun is what a pool forgets when it stops.
type poolRun struct {
	id     string
	ctx    context.Context //nolint:containedctx // it is the run's life
	link   *poolLink       // the present connection
	tunnel map[string]context.CancelFunc
}

type poolLink struct {
	epoch  uint64
	nonce  []byte
	stream *connect.BidiStreamForClient[brokerv1.PoolFrame, brokerv1.PoolGatewayFrame]
	heard  poolwire.Collector
	ready  map[string]bool   // the stores that carried out the newest word
	permit map[string][]byte // by workspace
}

// StartPool joins a pool to the gateway and runs it until the test ends.
func StartPool(t testing.TB, g PoolGateway) *FakePool {
	t.Helper()
	p := &FakePool{g: g, keys: NewKeys(t), stores: map[string]*poolStore{}}
	res, err := p.gateway().register(t, p.keys, g.Token, true)
	if err == nil && g.Approve != nil {
		g.Approve(t, p.keys.ID)
		res, err = p.gateway().register(t, p.keys, g.Token, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(grant.TrustBundleHash(res.GetTrustBundle()), g.TrustBundleHash) {
		t.Fatal("the registration brings another trust bundle than the token")
	}
	p.cert = res.GetCertificate()
	p.Start(t)
	t.Cleanup(func() { p.Stop(t) })
	return p
}

func (p *FakePool) gateway() Target { return Target{URL: p.g.URL, RootCAs: p.g.RootCAs} }

// Target is the pool as the cases see it.
func (p *FakePool) Target() PoolTarget {
	return PoolTarget{Stop: p.Stop, Start: p.Start, Connect: p.Connect, SignIn: p.SignIn, Holds: p.Holds, Gone: p.Gone}
}

// Start runs the pool on what it has stored.
func (p *FakePool) Start(t testing.TB) {
	ctx, stop := context.WithCancel(context.Background())
	r := &poolRun{id: rand.Text(), ctx: ctx, tunnel: map[string]context.CancelFunc{}}
	p.life.Lock()
	p.end = stop
	p.life.Unlock()
	p.mu.Lock()
	p.run = r
	p.mu.Unlock()
	client := brokerv1connect.NewPoolClient(p.gateway().client(t, p.keys, p.cert), p.g.URL, connect.WithReadMaxBytes(poolwire.MaxFrame))
	go func() {
		for ctx.Err() == nil {
			p.connect(r, client)
			pause(ctx)
		}
	}()
}

// closeWith closes a stream when ctx ends or the returned function is called. The end of ctx alone doesn't end a stream that is
// open: neither side would notice.
func closeWith[Req, Res any](ctx context.Context, st *connect.BidiStreamForClient[Req, Res]) func() {
	ctx, end := context.WithCancel(ctx)
	context.AfterFunc(ctx, func() {
		_ = st.CloseRequest()
		_ = st.CloseResponse()
	})
	return end
}

func pause(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Millisecond):
	}
}

// Stop ends it as a crash would.
func (p *FakePool) Stop(testing.TB) {
	p.life.Lock()
	p.end()
	p.life.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.run = nil
}

// Connect does nothing: this store keeps an order for a name that it doesn't know.
func (p *FakePool) Connect(testing.TB, string, map[string][]string) {}

// SignIn stores a credential in a store that is in use.
func (p *FakePool) SignIn(t testing.TB, workspace, connection, slot string) uint64 {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.stores[workspace]
	if s == nil || p.run == nil || p.run.tunnel[workspace] == nil {
		t.Fatal("the store isn't in use")
	}
	s.highest++
	s.creds[[2]string{connection, slot}] = s.highest
	return s.highest
}

// Holds reports whether the store has a credential for the connection.
func (p *FakePool) Holds(_ testing.TB, workspace, connection, slot string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stores[workspace] != nil && p.stores[workspace].creds[[2]string{connection, slot}] != 0
}

// InUse reports whether the store has its tunnel, without which nobody can sign in.
func (p *FakePool) InUse(workspace string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.run != nil && p.run.tunnel[workspace] != nil
}

// Gone reports whether only the record of the store's removal is left.
func (p *FakePool) Gone(_ testing.TB, workspace string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.stores[workspace]
	return s != nil && s.removed && s.creds == nil && s.keys.Identity == nil
}

func (p *FakePool) connect(r *poolRun, client brokerv1connect.PoolClient) {
	ctx, end := context.WithCancel(r.ctx)
	defer end()
	l := &poolLink{stream: client.Connect(ctx), ready: map[string]bool{}, permit: map[string][]byte{}}
	defer closeWith(ctx, l.stream)()
	h := hello(p.keys)
	h.Run = r.id
	if l.stream.Send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Hello{Hello: h}}) != nil {
		return
	}
	first, err := l.stream.Receive()
	w := first.GetWelcome()
	if err != nil || w.GetProtocol() != poolwire.Protocol || len(w.GetNonce()) != poolwire.NonceSize || first.GetEpoch() == 0 {
		return
	}
	l.epoch, l.nonce = first.GetEpoch(), w.GetNonce()
	p.mu.Lock()
	r.link = l
	for _, name := range slices.Sorted(maps.Keys(p.stores)) {
		p.present(l, p.stores[name])
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		r.link = nil
	}()
	for {
		fr, err := l.stream.Receive()
		if err != nil {
			return
		}
		if fr.GetEpoch() == l.epoch {
			p.receive(r, l, fr)
		}
	}
}

// Those below are called with p.mu held. Sending waits for a gateway that doesn't read, and with it everything else does. An
// error in sending shows when the connection reads.

func (l *poolLink) send(fr *brokerv1.PoolFrame) {
	fr.Epoch = l.epoch
	_ = l.stream.Send(fr)
}

func (l *poolLink) refuse(ref *brokerv1.StoreRef, code brokerv1.StoreRefusal_Code) {
	l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Refusal{Refusal: &brokerv1.StoreRefusal{Store: ref, Code: code}}})
}

// present says what the pool has for a workspace: that it is removed, an offer without a binding yet, or where it stands.
func (p *FakePool) present(l *poolLink, s *poolStore) {
	switch {
	case s.removed:
		l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: s.ref}}})
	case !s.bound:
		p.offer(l, s)
	default:
		standing := s.list()
		parts := standing.Parts()
		for i, rs := range parts {
			l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: s.ref, Highest: s.highest,
				Retired: toWire(rs), Part: uint32(i), Parts: uint32(len(parts))}}}) //nolint:gosec // G115: few parts
		}
	}
}

func (p *FakePool) offer(l *poolLink, s *poolStore) {
	c := poolConn{keys: p.keys, epoch: l.epoch, nonce: l.nonce}
	l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Offer{Offer: c.offer(s.store, nil)}})
}

func (p *FakePool) receive(r *poolRun, l *poolLink, fr *brokerv1.PoolGatewayFrame) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.ctx.Err() != nil {
		return // stopped, and what is stored belongs to the next run
	}
	switch m := fr.GetFrame().(type) {
	case *brokerv1.PoolGatewayFrame_Enrol:
		p.enrol(l, m.Enrol)
	case *brokerv1.PoolGatewayFrame_Binding:
		s, b := p.named(l, m.Binding.GetStore()), m.Binding
		if s != nil && poolwire.ValidBinding(b.GetCertificate(), b.GetTrustBundle(), b.GetGroupConfig()) && certifies(b.GetCertificate(), s.keys.public()) &&
			p.trusts(b.GetTrustBundle(), b.GetCertificate(), s.ref.GetWorkspace()) && names(b.GetGroupConfig()) {
			isNew := !s.bound
			s.bound, s.cert = true, b.GetCertificate()
			if isNew {
				p.present(l, s)
			}
		}
	case *brokerv1.PoolGatewayFrame_Word:
		if s := p.named(l, m.Word.GetStore()); s != nil && s.bound {
			p.word(l, s, m.Word)
		}
	case *brokerv1.PoolGatewayFrame_Permit:
		s := p.named(l, m.Permit.GetStore())
		if s != nil && l.ready[s.ref.GetWorkspace()] && len(m.Permit.GetPermit()) == poolwire.NonceSize {
			l.permit[s.ref.GetWorkspace()] = m.Permit.GetPermit()
			p.open(r, s)
		}
	case *brokerv1.PoolGatewayFrame_Remove:
		ref := m.Remove.GetStore()
		if !poolwire.ValidRef(ref.GetEnrolmentId(), ref.GetWorkspace(), ref.GetBrokerId()) {
			return
		}
		s := p.stores[ref.GetWorkspace()]
		switch {
		case s != nil && slices.ContainsFunc(s.former, func(f *brokerv1.StoreRef) bool { return same(f, ref) }):
			l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: ref}}})
		case s == nil || !same(s.ref, ref):
			l.refuse(ref, brokerv1.StoreRefusal_CODE_NOT_HERE)
		case s.app == "":
			l.refuse(s.ref, brokerv1.StoreRefusal_CODE_ORDINARY)
		default:
			if end := r.tunnel[s.ref.GetWorkspace()]; end != nil {
				end()
				delete(r.tunnel, s.ref.GetWorkspace())
			}
			delete(l.permit, s.ref.GetWorkspace())
			s.removed, s.creds, s.retired, s.keys, s.cert = true, nil, nil, Keys{}, nil
			p.present(l, s)
		}
	}
}

func certifies(der, key []byte) bool {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return false
	}
	pub, ok := c.PublicKey.(ed25519.PublicKey)
	return ok && bytes.Equal(pub, key)
}

// trusts reports whether the bundle is this gateway's for the workspace, and its CA issued the certificate.
func (p *FakePool) trusts(bundle, certificate []byte, workspace string) bool {
	tb, _, err := grant.DecodeTrustBundle(bundle, grant.TrustBundleHash(bundle))
	if err != nil || tb.Wsp != workspace || !bytes.Equal(tb.GatewayIdentity, p.g.Identity) {
		return false
	}
	ca, err := x509.ParseCertificate(tb.BrokerCA)
	if err != nil {
		return false
	}
	c, err := x509.ParseCertificate(certificate)
	return err == nil && c.CheckSignatureFrom(ca) == nil
}

// names reports whether a group config names a group.
func names(config []byte) bool {
	var c struct {
		V     uint   `cbor:"v"`
		Group string `cbor:"group"`
	}
	return dcbor.Unmarshal(config, &c) == nil && c.V == 1 && strings.HasPrefix(c.Group, "bgr_")
}

// named returns the store that all three parts of ref name. For a removed one it answers so and returns nil.
func (p *FakePool) named(l *poolLink, ref *brokerv1.StoreRef) *poolStore {
	s := p.stores[ref.GetWorkspace()]
	if s == nil || !same(s.ref, ref) {
		return nil
	}
	if s.removed {
		p.present(l, s)
		return nil
	}
	return s
}

func (p *FakePool) enrol(l *poolLink, m *brokerv1.EnrolStore) {
	workspace, app := m.GetWorkspace(), m.GetApp()
	if !poolwire.ValidWanted(workspace, app) {
		return
	}
	ref, s := &brokerv1.StoreRef{Workspace: workspace}, p.stores[workspace]
	var former []*brokerv1.StoreRef
	if s != nil && s.removed && s.app == app && m.GetAfter() == s.ref.GetEnrolmentId() {
		former, s = append(s.former, s.ref), nil // the gateway heard that it is gone, and asks for the next one
	}
	switch {
	case s != nil && s.removed && m.GetAfter() != s.ref.GetEnrolmentId():
		p.present(l, s)
	case s != nil && (s.app != app || m.GetAfter() == s.ref.GetEnrolmentId()):
		l.refuse(ref, brokerv1.StoreRefusal_CODE_CONFLICT)
	case s != nil:
		p.offer(l, s)
	case app == "" && !p.g.Ordinary, app != "" && app != p.g.App:
		l.refuse(ref, brokerv1.StoreRefusal_CODE_NOT_ALLOWED)
	default:
		k, err := makeKeys()
		if err != nil {
			l.refuse(ref, brokerv1.StoreRefusal_CODE_UNAVAILABLE)
			return
		}
		s = &poolStore{store: store{keys: k, app: app, ref: &brokerv1.StoreRef{EnrolmentId: newID("enr_"), Workspace: workspace, BrokerId: k.ID}},
			creds: map[[2]string]uint64{}, former: former}
		p.stores[workspace] = s
		p.offer(l, s)
	}
}

func (p *FakePool) word(l *poolLink, s *poolStore, m *brokerv1.StoreWord) {
	list, err := l.heard.Add(s.ref.GetEnrolmentId(), m.GetHighest(), fromWire(m.GetOrders()), m.GetPart(), m.GetParts())
	l.ready[s.ref.GetWorkspace()] = false
	switch {
	case errors.Is(err, poolwire.ErrTooMuch):
		l.refuse(s.ref, brokerv1.StoreRefusal_CODE_TOO_MUCH)
	case err != nil || list != nil && (!bytes.Equal(list.Digest(), m.GetDigest()) || list.Highest > s.highest+maxAhead):
		l.refuse(s.ref, brokerv1.StoreRefusal_CODE_INVALID)
	case list == nil: // not whole yet
	case s.app == "" && len(list.Retired) > 0:
		l.refuse(s.ref, brokerv1.StoreRefusal_CODE_ORDINARY)
	default:
		if s.learn(*list) != nil {
			l.refuse(s.ref, brokerv1.StoreRefusal_CODE_TOO_MUCH) // each word was small enough, all of them aren't
			return
		}
		for _, o := range list.Retired {
			if s.creds[[2]string{o.Connection, o.Slot}] <= o.UpTo {
				delete(s.creds, [2]string{o.Connection, o.Slot})
			}
		}
		l.ready[s.ref.GetWorkspace()] = true
		l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_CaughtUp{CaughtUp: &brokerv1.StoreCaughtUp{Store: s.ref, Digest: m.GetDigest()}}})
	}
}

// open keeps a tunnel open for as long as the store may have one. One that is open stays: only a new one needs a permit.
func (p *FakePool) open(r *poolRun, s *poolStore) {
	workspace := s.ref.GetWorkspace()
	if r.tunnel[workspace] != nil {
		return
	}
	ctx, end := context.WithCancel(r.ctx)
	r.tunnel[workspace] = end
	client := brokerv1connect.NewTunnelClient(p.gateway().httpClient(s.keys, s.cert), p.g.URL)
	go func() {
		for ; ctx.Err() == nil; pause(ctx) {
			p.mu.Lock()
			var permit []byte
			if r.link != nil {
				permit = r.link.permit[workspace]
			}
			p.mu.Unlock()
			if permit == nil {
				continue
			}
			st := client.Connect(ctx)
			closing := closeWith(ctx, st)
			_ = st.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{BrokerId: s.ref.GetBrokerId(),
				Version: "0.0.0-test", ProtocolVersions: []uint32{1}, StoreMode: "local", Run: r.id, PoolPermit: permit}}})
			for {
				if _, err := st.Receive(); err != nil {
					break
				}
			}
			closing()
		}
	}()
}
