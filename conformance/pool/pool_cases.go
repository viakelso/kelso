package pool

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protowire"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/poolwire"
	"viakelso.com/kelso/pkg/sas"
)

// PoolGateway is the gateway that a pool under test joins, and what the pool's host allows.
type PoolGateway struct {
	URL     string
	RootCAs *x509.CertPool
	Token   string // a join token whose registration is approved at once
	// Approve lets in the pool with this id, where the gateway isn't one that does that at once. Optional.
	Approve func(t testing.TB, id string)
	App     string // the only managing app the host allows
	// Ordinary: the host also allows ordinary workspaces.
	Ordinary bool
	// Identity is the gateway identity that the token names, and TrustBundleHash the hash of the bundle that a registration brings.
	Identity, TrustBundleHash []byte
}

// PoolTarget is a pool under test, with what its host and its users do.
type PoolTarget struct {
	// Stop ends the pool as a crash would, and Start runs it again on what it had stored. It runs from the beginning.
	Stop, Start func(t testing.TB)
	// Connect makes connections with these slots, by id, in a store that is in use. A store may answer an order for a name that
	// it doesn't know without keeping it, since no sign-in can have that name.
	Connect func(t testing.TB, workspace string, slots map[string][]string)
	// SignIn stores a credential in a slot of a connection, which has the slots "default" and "stream", of a store that is in
	// use, and returns its number.
	SignIn func(t testing.TB, workspace, connection, slot string) uint64
	// Holds reports whether the store has that credential and the key that opens it.
	Holds func(t testing.TB, workspace, connection, slot string) bool
	// Gone reports whether nothing is left of the store but the record that it was removed: no file and no key.
	Gone func(t testing.TB, workspace string) bool
}

// RunPool runs the cases that test the pool, each against one of its own. The suite plays the gateway, also one that is
// an old copy, is confused or lies. RunGateway tests the other side.
//
// The cases count on one order: a pool answers the frames about one store in the order in which they came.
func RunPool(t *testing.T, start func(*testing.T, PoolGateway) PoolTarget) {
	for name, tc := range map[string]struct {
		ordinary bool
		patience time.Duration
		run      func(*testing.T, *playedGateway)
	}{
		"a store proves its keys for this connection":    {run: poolOffers},
		"the host decides who has a store":               {run: poolHostDecides},
		"a binding for something else has no effect":     {run: poolBindings},
		"no tunnel before the store has caught up":       {run: poolPermits},
		"a frame of another connection changes nothing":  {run: poolEpochs},
		"a word counts as a whole or not at all":         {run: poolWords},
		"every word is carried out before the permit":    {run: poolSecondWord},
		"an ordinary store takes no order":               {ordinary: true, run: poolOrdinary},
		"a removed store never comes back":               {run: poolRemoval},
		"a new store only after the one that is gone":    {run: poolNextStore},
		"what was stored outlives a restart":             {run: poolRestarts},
		"an unknown protocol ends the connection":        {run: poolProtocol},
		"a frame that is too large isn't read":           {run: poolLargeFrames},
		"a word that is too large isn't carried out":     {run: poolLargeWord},
		"no tunnel connects without the pool's own link": {run: poolTunnels},
		"an order is for one slot":                       {run: poolSlots},
		// A 4 MiB word requires validating thousands of records before the pool can answer.
		"what is kept for a store has a limit":       {run: poolFullStore, patience: time.Minute},
		"a gateway that doesn't read misses nothing": {run: poolSlowGateway},
	} {
		t.Run("pool: "+name, func(t *testing.T) {
			f := Start(t)
			g := &playedGateway{patience: wait, t: t, f: f, script: &script{peers: make(chan *poolPeer, 64), tries: make(chan tunnelTry, 1024), ends: make(chan string, 1024), byLink: map[*link]*poolPeer{}, cut: make(chan struct{})}}
			if tc.patience > 0 {
				g.patience = tc.patience
			}
			f.script = g.script
			as := f.PoolGateway(t)
			as.App, as.Ordinary = newID("app_"), tc.ordinary
			g.app = as.App
			g.pool = start(t, as)
			tc.run(t, g)
		})
	}
}

// script hands a case what the pool sends, instead of answering it.
type script struct {
	peers  chan *poolPeer
	tries  chan tunnelTry
	ends   chan string // the workspaces whose tunnel the pool ended
	byLink map[*link]*poolPeer

	mu    sync.Mutex
	cut   chan struct{} // closed to end the tunnels there are
	stall chan struct{} // until it is closed, nothing is read. nil: read
}

func (s *script) mayRead() {
	s.mu.Lock()
	stall := s.stall
	s.mu.Unlock()
	if stall != nil {
		<-stall
	}
}

// tunnelTry is a tunnel that somebody opened. Each one is let in.
type tunnelTry struct {
	workspace, broker string
	permit            []byte
}

// The fake calls these three with its lock held.
func (s *script) connected(l *link, h *brokerv1.PoolHello) {
	p := &poolPeer{link: l, hello: h, in: make(chan *brokerv1.PoolFrame, 4096)}
	s.byLink[l] = p
	s.peers <- p
}

func (s *script) heard(l *link, fr *brokerv1.PoolFrame) {
	if p := s.byLink[l]; p != nil {
		p.in <- fr
	}
}

func (s *script) gone(l *link) {
	close(s.byLink[l].in)
	delete(s.byLink, l)
}

func (s *script) tunnel(ctx context.Context, ca string, h *brokerv1.Hello, stream *connect.BidiStream[brokerv1.BrokerFrame, brokerv1.GatewayFrame]) error {
	s.mu.Lock()
	cut := s.cut
	s.mu.Unlock()
	s.tries <- tunnelTry{workspace: ca, broker: h.GetBrokerId(), permit: h.GetPoolPermit()}
	if err := stream.Send(welcome()); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		s.ends <- ca
	case <-cut:
	}
	return connect.NewError(connect.CodeAborted, errors.New("the gateway ended the tunnel"))
}

type playedGateway struct {
	patience time.Duration
	t        testing.TB
	f        *Fake
	script   *script
	pool     PoolTarget
	app      string
}

// poolPeer is one connection of the pool, which a case drives frame by frame.
type poolPeer struct {
	g     *playedGateway
	link  *link
	hello *brokerv1.PoolHello
	in    chan *brokerv1.PoolFrame // closed when the connection ended
}

// arrive waits for the pool's next connection and doesn't answer it yet.
func (g *playedGateway) arrive() *poolPeer {
	g.t.Helper()
	select {
	case p := <-g.script.peers:
		p.g = g
		if p.hello.GetProtocol() != poolwire.Protocol || p.hello.GetPoolId() != p.link.pool ||
			!poolwire.ValidHello(p.hello.GetVersion(), p.hello.GetRun()) {
			g.t.Fatalf("hello %v", p.hello)
		}
		return p
	case <-time.After(g.patience):
		g.t.Fatal("the pool doesn't connect")
		return nil
	}
}

func (p *poolPeer) welcome(protocol uint32) {
	p.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Welcome{Welcome: &brokerv1.PoolWelcome{Protocol: protocol, Nonce: p.link.nonce}}})
}

func (g *playedGateway) connection() *poolPeer {
	g.t.Helper()
	p := g.arrive()
	p.welcome(poolwire.Protocol)
	return p
}

// again ends the connection and waits for the next one.
func (p *poolPeer) again() *poolPeer {
	p.g.t.Helper()
	p.link.end(errors.New("the gateway ended it"))
	return p.g.connection()
}

func (p *poolPeer) send(fr *brokerv1.PoolGatewayFrame) {
	if fr.Epoch == 0 {
		fr.Epoch = p.link.epoch
	}
	p.g.f.mu.Lock()
	defer p.g.f.mu.Unlock()
	p.link.put(fr)
}

// heard waits for a frame of one kind and skips others.
func heard[T any](p *poolPeer, get func(*brokerv1.PoolFrame) *T) *T {
	p.g.t.Helper()
	for limit := time.After(p.g.patience); ; {
		select {
		case fr, ok := <-p.in:
			if !ok {
				p.g.t.Fatal("the pool ended the connection")
			}
			if fr.GetEpoch() != p.link.epoch {
				p.g.t.Fatalf("a frame of epoch %d in %d", fr.GetEpoch(), p.link.epoch)
			}
			if m := get(fr); m != nil {
				return m
			}
		case <-limit:
			p.g.t.Fatalf("no %T from the pool", *new(T))
		}
	}
}

func (p *poolPeer) refused(want brokerv1.StoreRefusal_Code) {
	p.g.t.Helper()
	if r := heard(p, (*brokerv1.PoolFrame).GetRefusal); r.GetCode() != want {
		p.g.t.Fatalf("refused with %v, want %v", r.GetCode(), want)
	}
}

// ended waits until the pool has ended the connection. No frame may come before.
func (p *poolPeer) ended() {
	p.g.t.Helper()
	select {
	case fr, ok := <-p.in:
		if ok {
			p.g.t.Fatalf("%T, want the end of the connection", fr.GetFrame())
		}
	case <-time.After(p.g.patience):
		p.g.t.Fatal("the pool keeps the connection")
	}
}

// nothing makes sure that no frame sent so far was answered: the next answer is the one to a question asked now.
func (p *poolPeer) nothing(s enrolled) {
	p.g.t.Helper()
	p.enrol(s.ref.GetWorkspace(), newID("app_"))
	select {
	case fr, ok := <-p.in:
		if !ok || fr.GetRefusal().GetCode() != brokerv1.StoreRefusal_CODE_CONFLICT {
			p.g.t.Fatalf("got %v, want no answer", fr)
		}
	case <-time.After(p.g.patience):
		p.g.t.Fatal("the pool answers nothing any more")
	}
}

// noTunnel is only a first look: that none came by then is shown by the permit of the next one.
func (g *playedGateway) noTunnel() {
	g.t.Helper()
	select {
	case try := <-g.script.tries:
		g.t.Fatalf("%s opened a tunnel", try.workspace)
	default:
	}
}

func (g *playedGateway) tunnel(s enrolled, permit []byte) {
	g.t.Helper()
	select {
	case try := <-g.script.tries:
		if try.workspace != s.ref.GetWorkspace() || try.broker != s.ref.GetBrokerId() || !bytes.Equal(try.permit, permit) {
			g.t.Fatalf("a tunnel of %s with another permit, want %s with its newest", try.workspace, s.ref.GetWorkspace())
		}
	case <-time.After(g.patience):
		g.t.Fatal("no tunnel")
	}
}

// enrolled is a store as the gateway knows it.
type enrolled struct {
	ref   *brokerv1.StoreRef
	offer *brokerv1.StoreOffer
}

func (p *poolPeer) enrol(workspace, app string) { p.enrolAfter(workspace, app, "") }

func (p *poolPeer) enrolAfter(workspace, app, after string) {
	p.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Enrol{Enrol: &brokerv1.EnrolStore{Workspace: workspace, App: app, After: after}}})
}

// offered waits for an offer and checks its proof.
func (p *poolPeer) offered(workspace, app string) enrolled {
	p.g.t.Helper()
	o := heard(p, (*brokerv1.PoolFrame).GetOffer)
	ref := o.GetStore()
	if ref.GetWorkspace() != workspace || o.GetApp() != app || ref.GetBrokerId() != grant.BrokerID(o.GetIdentityPub()) || ref.GetBrokerId() == p.link.pool {
		p.g.t.Fatalf("an offer for %v and app %q, want %s and %q", ref, o.GetApp(), workspace, app)
	}
	if !poolwire.VerifyOffer(poolwire.Offer{Pool: p.link.pool, Epoch: p.link.epoch, Nonce: p.link.nonce, Enrolment: ref.GetEnrolmentId(),
		Workspace: ref.GetWorkspace(), Broker: ref.GetBrokerId(), App: o.GetApp(), Identity: o.GetIdentityPub(),
		Sealing: o.GetSealingPub(), SealingSig: o.GetSealingPubSig(), CSR: o.GetCsr()}, o.GetSignature()) ||
		!sas.VerifySealingKey(o.GetIdentityPub(), o.GetSealingPub(), o.GetSealingPubSig()) {
		p.g.t.Fatal("the offer doesn't prove its keys for this connection")
	}
	return enrolled{ref: ref, offer: o}
}

func (p *poolPeer) certificate(s enrolled) []byte {
	p.g.t.Helper()
	p.g.f.mu.Lock()
	defer p.g.f.mu.Unlock()
	if p.g.f.cas[s.ref.GetWorkspace()] == nil {
		p.g.f.newCA(s.ref.GetWorkspace())
	}
	der, err := p.g.f.issue(s.ref.GetWorkspace(), s.offer.GetCsr(), s.offer.GetIdentityPub())
	if err != nil {
		p.g.t.Fatal(err)
	}
	return der
}

func (p *poolPeer) binding(s enrolled, certificate []byte) *brokerv1.StoreBinding {
	p.g.f.mu.Lock()
	defer p.g.f.mu.Unlock()
	return &brokerv1.StoreBinding{Store: s.ref, Certificate: certificate, TrustBundle: p.g.f.cas[s.ref.GetWorkspace()].bundle, GroupConfig: groupConfig()}
}

func (p *poolPeer) sendBinding(b *brokerv1.StoreBinding) {
	p.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Binding{Binding: b}})
}

func (p *poolPeer) bind(s enrolled, certificate []byte) { p.sendBinding(p.binding(s, certificate)) }

// standing waits for all that a store says of itself.
func (p *poolPeer) standing(s enrolled) poolwire.List {
	p.g.t.Helper()
	var col poolwire.Collector
	for {
		m := heard(p, (*brokerv1.PoolFrame).GetStanding)
		if !same(m.GetStore(), s.ref) {
			continue // another store's
		}
		l, err := col.Add(s.ref.GetEnrolmentId(), m.GetHighest(), fromWire(m.GetRetired()), m.GetPart(), m.GetParts())
		if err != nil {
			p.g.t.Fatalf("part %d of %d: %v", m.GetPart(), m.GetParts(), err)
		}
		if l != nil {
			return *l
		}
	}
}

// newStore enrols a store up to its standing.
func (p *poolPeer) newStore(app string) enrolled {
	p.g.t.Helper()
	workspace := newID("wsp_")
	p.enrol(workspace, app)
	s := p.offered(workspace, app)
	p.bind(s, p.certificate(s))
	if l := p.standing(s); l.Highest != 0 || len(l.Retired) != 0 {
		p.g.t.Fatalf("a new store stands at %+v", l)
	}
	return s
}

// word sends a word with this digest. The list may be one that no honest gateway sends.
func (p *poolPeer) word(ref *brokerv1.StoreRef, l poolwire.List, digest []byte, epoch uint64) {
	parts := l.Parts()
	for i, rs := range parts {
		p.send(&brokerv1.PoolGatewayFrame{Epoch: epoch, Frame: &brokerv1.PoolGatewayFrame_Word{Word: &brokerv1.StoreWord{Store: ref, Highest: l.Highest,
			Orders: toWire(rs), Part: uint32(i), Parts: uint32(len(parts)), Digest: digest}}}) //nolint:gosec // G115: few parts
	}
}

func (p *poolPeer) catchUp(s enrolled, l poolwire.List) {
	began := time.Now()
	defer func() {
		p.g.t.Logf("catch-up: %d retirements, %d bytes, %s", len(l.Retired), l.Size(), time.Since(began))
	}()

	p.g.t.Helper()
	p.word(s.ref, l, l.Digest(), 0)
	if m := heard(p, (*brokerv1.PoolFrame).GetCaughtUp); !same(m.GetStore(), s.ref) || !bytes.Equal(m.GetDigest(), l.Digest()) {
		p.g.t.Fatalf("%v caught up with another word", m.GetStore())
	}
}

func newPermit() []byte {
	b := make([]byte, poolwire.NonceSize)
	_, _ = rand.Read(b)
	return b
}

func (p *poolPeer) permit(ref *brokerv1.StoreRef, permit []byte, epoch uint64) {
	p.send(&brokerv1.PoolGatewayFrame{Epoch: epoch, Frame: &brokerv1.PoolGatewayFrame_Permit{Permit: &brokerv1.StorePermit{Store: ref, Permit: permit}}})
}

// admit gives a store that has caught up its permit, and waits for the tunnel.
func (p *poolPeer) admit(s enrolled) []byte {
	p.g.t.Helper()
	permit := newPermit()
	p.permit(s.ref, permit, 0)
	p.g.tunnel(s, permit)
	return permit
}

// inUse enrols a store and signs in to a connection of it.
func (p *poolPeer) inUse(app, con string) (enrolled, uint64) {
	p.g.t.Helper()
	s := p.newStore(app)
	p.catchUp(s, poolwire.List{})
	p.admit(s)
	return s, p.g.pool.SignIn(p.g.t, s.ref.GetWorkspace(), con, slot)
}

func (p *poolPeer) remove(ref *brokerv1.StoreRef, epoch uint64) {
	p.send(&brokerv1.PoolGatewayFrame{Epoch: epoch, Frame: &brokerv1.PoolGatewayFrame_Remove{Remove: &brokerv1.RemoveStore{Store: ref}}})
}

func (p *poolPeer) removed(s enrolled) {
	p.g.t.Helper()
	if m := heard(p, (*brokerv1.PoolFrame).GetRemoved); !same(m.GetStore(), s.ref) {
		p.g.t.Fatalf("%v is removed, want %v", m.GetStore(), s.ref)
	}
}

// notHere hears that the pool never had this store.
func (p *poolPeer) notHere(ref *brokerv1.StoreRef) {
	p.g.t.Helper()
	if r := heard(p, (*brokerv1.PoolFrame).GetRefusal); r.GetCode() != brokerv1.StoreRefusal_CODE_NOT_HERE || !same(r.GetStore(), ref) {
		p.g.t.Fatalf("%v, want that %v isn't here", r, ref)
	}
}

func (g *playedGateway) holds(s enrolled, con string, want bool) {
	g.t.Helper()
	if got := g.pool.Holds(g.t, s.ref.GetWorkspace(), con, slot); got != want {
		g.t.Fatalf("the credential of %s: held %t, want %t", con, got, want)
	}
}

// others are references that differ from a store's in one part each.
func others(s enrolled) map[string]*brokerv1.StoreRef {
	r := s.ref
	return map[string]*brokerv1.StoreRef{
		"another enrolment": {EnrolmentId: newID("enr_"), Workspace: r.GetWorkspace(), BrokerId: r.GetBrokerId()},
		"another workspace": {EnrolmentId: r.GetEnrolmentId(), Workspace: newID("wsp_"), BrokerId: r.GetBrokerId()},
		"another broker":    {EnrolmentId: r.GetEnrolmentId(), Workspace: r.GetWorkspace(), BrokerId: newID("brk_")},
		"nothing":           nil,
	}
}

func poolOffers(t *testing.T, g *playedGateway) {
	p := g.connection()
	workspace := newID("wsp_")
	p.enrol(workspace, g.app)
	first := p.offered(workspace, g.app)
	sameStore := func(o enrolled) {
		t.Helper()
		if !same(o.ref, first.ref) || !bytes.Equal(o.offer.GetIdentityPub(), first.offer.GetIdentityPub()) || !bytes.Equal(o.offer.GetSealingPub(), first.offer.GetSealingPub()) {
			t.Fatal("the pool offers another store for the same workspace")
		}
	}
	p.enrol(workspace, g.app) // the answer was lost
	sameStore(p.offered(workspace, g.app))
	p = p.again() // and so was the binding: the pool offers it again unasked
	sameStore(p.offered(workspace, g.app))
	p.bind(first, p.certificate(first))
	p.standing(first)
	for _, bad := range [][2]string{{"", g.app}, {"wsp_x", g.app}, {newID("wsp_"), "app_x"}, {newID("enr_"), g.app}} {
		p.enrol(bad[0], bad[1])
	}
	p.nothing(first)
}

func poolHostDecides(t *testing.T, g *playedGateway) {
	p := g.connection()
	for _, app := range []string{newID("app_"), ""} { // an app the host didn't name, and an ordinary workspace
		p.enrol(newID("wsp_"), app)
		p.refused(brokerv1.StoreRefusal_CODE_NOT_ALLOWED)
	}
	s := p.newStore(g.app)
	for _, app := range []string{newID("app_"), ""} {
		p.enrol(s.ref.GetWorkspace(), app)
		p.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	}
	p.catchUp(s, poolwire.List{}) // the store is as it was
}

func poolBindings(t *testing.T, g *playedGateway) {
	p := g.connection()
	workspace := newID("wsp_")
	p.enrol(workspace, g.app)
	s := p.offered(workspace, g.app)
	good := p.certificate(s)
	for name, ref := range others(s) {
		t.Log(name)
		b := p.binding(s, good)
		b.Store = ref
		p.sendBinding(b)
		p.nothing(s)
	}
	k := NewKeys(t)
	foreign := p.certificate(enrolled{ref: s.ref, offer: &brokerv1.StoreOffer{Csr: k.CSR, IdentityPub: k.public()}})
	for name, cert := range map[string][]byte{"another key's certificate": foreign, "no certificate": nil, "no X.509": []byte("x"),
		"a certificate that is too large": append(slices.Clone(good), make([]byte, poolwire.MaxCertificate)...)} {
		t.Log(name)
		p.bind(s, cert)
		p.nothing(s)
	}
	other := newID("wsp_")
	g.f.mu.Lock()
	g.f.newCA(other)
	ca, otherCA := g.f.cas[workspace].cert.Raw, g.f.cas[other].cert.Raw
	g.f.mu.Unlock()
	for name, change := range map[string]func(*brokerv1.StoreBinding){
		"no trust bundle":                   func(b *brokerv1.StoreBinding) { b.TrustBundle = nil },
		"a trust bundle that is too large":  func(b *brokerv1.StoreBinding) { b.TrustBundle = make([]byte, poolwire.MaxTrustBundle+1) },
		"another workspace's trust bundle":  func(b *brokerv1.StoreBinding) { b.TrustBundle = g.f.trustBundle(other, ca, g.f.identity()) },
		"another gateway's trust bundle":    func(b *brokerv1.StoreBinding) { b.TrustBundle = g.f.trustBundle(workspace, ca, make([]byte, 32)) },
		"a trust bundle with another CA":    func(b *brokerv1.StoreBinding) { b.TrustBundle = g.f.trustBundle(workspace, otherCA, g.f.identity()) },
		"no group config":                   func(b *brokerv1.StoreBinding) { b.GroupConfig = nil },
		"a group config that is too large":  func(b *brokerv1.StoreBinding) { b.GroupConfig = make([]byte, poolwire.MaxGroupConfig+1) },
		"a group config that names nothing": func(b *brokerv1.StoreBinding) { b.GroupConfig = []byte{0xa1, 0x61, 'v', 1} },
	} {
		t.Log(name)
		b := p.binding(s, good)
		change(b)
		p.sendBinding(b)
		p.nothing(s)
	}
	p.bind(s, good)
	p.standing(s)
}

func poolPermits(t *testing.T, g *playedGateway) {
	p := g.connection()
	s, other := p.newStore(g.app), p.newStore(g.app)
	p.permit(s.ref, newPermit(), 0) // it hasn't caught up
	p.nothing(s)
	// Half a word is no word.
	half := func() {
		l := poolwire.List{Highest: 3, Retired: []poolwire.Retirement{retired(conA, 1)}}
		p.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Word{Word: &brokerv1.StoreWord{Store: s.ref, Highest: 3,
			Orders: toWire(l.Retired), Parts: 2, Digest: l.Digest()}}})
		p.permit(s.ref, newPermit(), 0)
		p.nothing(s)
	}
	half()
	p.catchUp(s, poolwire.List{})
	half() // and it ends what the word before it allowed
	p.catchUp(s, poolwire.List{})
	for name, ref := range others(s) {
		t.Log(name)
		p.permit(ref, newPermit(), 0)
	}
	p.permit(other.ref, newPermit(), 0)
	p.permit(s.ref, nil, 0)
	p.permit(s.ref, make([]byte, poolwire.NonceSize-1), 0)
	p.nothing(s)
	g.noTunnel()
	p.admit(s) // the first tunnel there is
}

func poolEpochs(t *testing.T, g *playedGateway) {
	p := g.connection()
	s, n := p.inUse(g.app, conA)
	g.cutTunnels()
	g.anyTunnel(s)
	old := p.link.epoch
	p = p.again()
	p.standing(s)
	order := poolwire.List{Highest: n, Retired: []poolwire.Retirement{retired(conA, n)}}
	for _, epoch := range []uint64{old, p.link.epoch + 1} {
		p.word(s.ref, order, order.Digest(), epoch)
		p.remove(s.ref, epoch)
		p.send(&brokerv1.PoolGatewayFrame{Epoch: epoch, Frame: &brokerv1.PoolGatewayFrame_Enrol{Enrol: &brokerv1.EnrolStore{Workspace: newID("wsp_"), App: g.app}}})
	}
	p.nothing(s)
	g.holds(s, conA, true)
	p.catchUp(s, poolwire.List{Highest: n})
	p.permit(s.ref, newPermit(), old)
	p.nothing(s)
	g.cutTunnels()
	p.admit(s)
}

func poolWords(t *testing.T, g *playedGateway) {
	p := g.connection()
	s, n := p.inUse(g.app, conA)
	p = p.again()
	if l := p.standing(s); l.Highest != n || len(l.Retired) != 0 {
		t.Fatalf("the store stands at %+v, want the number %d", l, n)
	}
	order := retired(conA, n)
	good := poolwire.List{Highest: n, Retired: []poolwire.Retirement{order}}
	for name, l := range map[string]poolwire.List{
		"an order beyond the highest number": {Highest: n, Retired: []poolwire.Retirement{order, retired(conB, n+1)}},
		"a slot twice":                       {Highest: n, Retired: []poolwire.Retirement{order, order}},
		"the OAuth app":                      {Highest: n, Retired: []poolwire.Retirement{order, {Connection: conA, Slot: brokerlocal.SlotApp, UpTo: 1}}},
		"no connection":                      {Highest: n, Retired: []poolwire.Retirement{order, {Connection: "x", Slot: slot, UpTo: 1}}},
		"number zero":                        {Highest: n, Retired: []poolwire.Retirement{order, retired(conB, 0)}},
		"an impossible number":               {Highest: 1 << 53, Retired: []poolwire.Retirement{order}},
		"a number far beyond the store's":    {Highest: 1<<53 - 1, Retired: []poolwire.Retirement{order}},
	} {
		t.Log(name)
		p.word(s.ref, l, l.Digest(), 0)
		p.refused(brokerv1.StoreRefusal_CODE_INVALID)
	}
	for name, digest := range map[string][]byte{"no digest": nil, "another word's digest": (poolwire.List{Highest: n}).Digest()} {
		t.Log(name)
		p.word(s.ref, good, digest, 0)
		p.refused(brokerv1.StoreRefusal_CODE_INVALID)
	}
	for name, ref := range others(s) {
		t.Log(name)
		p.word(ref, good, good.Digest(), 0)
	}
	p.nothing(s)
	g.holds(s, conA, true)
	p.catchUp(s, good)
	g.holds(s, conA, false)
	p = p.again()
	if l := p.standing(s); l.Highest != n || !slices.Contains(l.Retired, order) {
		t.Fatalf("the store stands at %+v, want the order", l)
	}
}

// poolSecondWord: an order came while the store caught up, so the gateway answers with another word.
func poolSecondWord(_ *testing.T, g *playedGateway) {
	p := g.connection()
	s, n := p.inUse(g.app, conA)
	p = p.again()
	p.standing(s)
	p.catchUp(s, poolwire.List{Highest: n})
	p.catchUp(s, poolwire.List{Highest: n, Retired: []poolwire.Retirement{retired(conA, n)}})
	g.holds(s, conA, false)
	p.catchUp(s, poolwire.List{Highest: n, Retired: []poolwire.Retirement{retired(conA, n)}}) // and once more, with nothing new
	g.cutTunnels()
	p.admit(s)
}

func poolOrdinary(_ *testing.T, g *playedGateway) {
	p := g.connection()
	s, n := p.inUse("", conA)
	p = p.again()
	p.standing(s)
	order := poolwire.List{Highest: n, Retired: []poolwire.Retirement{retired(conA, n)}}
	p.word(s.ref, order, order.Digest(), 0)
	p.refused(brokerv1.StoreRefusal_CODE_ORDINARY)
	p.remove(s.ref, 0)
	p.refused(brokerv1.StoreRefusal_CODE_ORDINARY)
	g.holds(s, conA, true)
	p.catchUp(s, poolwire.List{Highest: n})
	g.holds(s, conA, true)
}

func poolRemoval(t *testing.T, g *playedGateway) {
	p := g.connection()
	s, n := p.inUse(g.app, conA)
	for name, ref := range others(s) {
		t.Log(name)
		p.remove(ref, 0)
		if ref != nil {
			p.notHere(ref)
		}
	}
	p.remove(&brokerv1.StoreRef{EnrolmentId: "enr_x", Workspace: s.ref.GetWorkspace(), BrokerId: s.ref.GetBrokerId()}, 0)
	p.nothing(s)
	g.holds(s, conA, true)
	p.remove(s.ref, 0)
	p.removed(s)
	select {
	case <-g.script.ends:
	case <-time.After(g.patience):
		t.Fatal("the removed store's tunnel goes on")
	}
	if !g.pool.Gone(t, s.ref.GetWorkspace()) {
		t.Fatal("something is left of the removed store")
	}
	stays := func() {
		t.Helper()
		p.remove(s.ref, 0) // the answer was lost
		p.removed(s)
		p.enrol(s.ref.GetWorkspace(), g.app)
		p.removed(s)
		l := poolwire.List{Highest: n}
		p.word(s.ref, l, l.Digest(), 0)
		p.permit(s.ref, newPermit(), 0)
		p.bind(s, p.certificate(s))
		p.remove(s.ref, 0)
		for { // whatever it says to the others, it is that the store is removed
			fr := heard(p, func(fr *brokerv1.PoolFrame) *brokerv1.PoolFrame { return fr })
			if fr.GetRemoved() == nil {
				t.Fatalf("%T about a removed store", fr.GetFrame())
			}
			if len(p.in) == 0 {
				break
			}
		}
		g.noTunnel()
	}
	stays()
	p = p.again()
	p.removed(s) // unasked: the gateway may be the one from a backup
	g.pool.Stop(t)
	g.pool.Start(t)
	p = g.connection()
	p.removed(s)
	stays()
}

func poolNextStore(t *testing.T, g *playedGateway) {
	p := g.connection()
	first, _ := p.inUse(g.app, conA)
	workspace, after := first.ref.GetWorkspace(), first.ref.GetEnrolmentId()
	p.enrolAfter(workspace, g.app, after)
	p.refused(brokerv1.StoreRefusal_CODE_CONFLICT) // the pool has it still, so nobody was told that it is gone
	g.holds(first, conA, true)
	p.remove(first.ref, 0)
	p.removed(first)
	for _, wrong := range []string{"", newID("enr_"), "x"} {
		p.enrolAfter(workspace, g.app, wrong)
		p.removed(first)
	}
	p.enrolAfter(workspace, newID("app_"), after)
	p.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	p.enrolAfter(workspace, g.app, after)
	second := p.offered(workspace, g.app)
	if second.ref.GetEnrolmentId() == after || second.ref.GetBrokerId() == first.ref.GetBrokerId() ||
		bytes.Equal(second.offer.GetSealingPub(), first.offer.GetSealingPub()) {
		t.Fatal("the new store has something of the old one")
	}
	p.enrolAfter(workspace, g.app, after) // the answer was lost
	if again := p.offered(workspace, g.app); !same(again.ref, second.ref) {
		t.Fatal("asked twice, the pool makes two")
	}
	g.pool.Stop(t)
	g.pool.Start(t)
	p = g.connection()
	if again := p.offered(workspace, g.app); !same(again.ref, second.ref) {
		t.Fatal("after a restart the pool offers another one")
	}
	p.remove(first.ref, 0) // the gateway hasn't heard yet that it is gone
	p.removed(first)
	p.bind(second, p.certificate(second))
	if l := p.standing(second); l.Highest != 0 || len(l.Retired) != 0 {
		t.Fatalf("a new store stands at %+v", l)
	}
	p.catchUp(second, poolwire.List{})
	p.admit(second)
	p.remove(first.ref, 0) // mustn't reach this one
	p.removed(first)
	p.remove(&brokerv1.StoreRef{EnrolmentId: after, Workspace: workspace, BrokerId: second.ref.GetBrokerId()}, 0)
	p.refused(brokerv1.StoreRefusal_CODE_NOT_HERE)
	if m := g.pool.SignIn(t, workspace, conA, slot); m == 0 {
		t.Fatal("the new store gives a sign-in no number")
	}
	g.holds(second, conA, true)
	p.remove(second.ref, 0)
	p.removed(second)
	if !g.pool.Gone(t, workspace) {
		t.Fatal("something is left of the second store")
	}
	p.enrolAfter(workspace, g.app, after) // a gateway from before the second one
	p.removed(second)
	p.remove(first.ref, 0)
	p.removed(first)
}

func poolRestarts(t *testing.T, g *playedGateway) {
	p := g.connection()
	restart := func() {
		t.Helper()
		run := p.hello.GetRun()
		g.pool.Stop(t)
		g.pool.Start(t)
		p = g.connection()
		if p.hello.GetRun() == run {
			t.Fatal("a new start has the run of the last one")
		}
	}
	workspace := newID("wsp_")
	p.enrol(workspace, g.app)
	first := p.offered(workspace, g.app)
	restart() // the offer
	s := p.offered(workspace, g.app)
	if !same(s.ref, first.ref) || !bytes.Equal(s.offer.GetSealingPub(), first.offer.GetSealingPub()) {
		t.Fatal("another store for the same workspace")
	}
	p.bind(s, p.certificate(s))
	p.standing(s)
	restart() // the binding
	p.standing(s)
	p.catchUp(s, poolwire.List{Highest: 7})
	p.admit(s)
	n := g.pool.SignIn(t, workspace, conA, slot)
	if n <= 7 {
		t.Fatalf("the number %d is given a second time", n)
	}
	restart() // the highest number and the credential
	if l := p.standing(s); l.Highest != n {
		t.Fatalf("the store stands at %+v, want the number %d", l, n)
	}
	g.noTunnel() // no permit outlives its connection
	g.holds(s, conA, true)
	p.catchUp(s, poolwire.List{Highest: n, Retired: []poolwire.Retirement{retired(conA, n)}})
	restart() // the order
	if l := p.standing(s); !slices.Contains(l.Retired, retired(conA, n)) {
		t.Fatalf("the store stands at %+v and has forgotten the order", l)
	}
	g.holds(s, conA, false)
}

func poolProtocol(_ *testing.T, g *playedGateway) {
	for _, protocol := range []uint32{0, 99} {
		p := g.arrive()
		p.welcome(protocol)
		p.enrol(newID("wsp_"), g.app)
		p.ended()
	}
	p := g.arrive()
	p.enrol(newID("wsp_"), g.app) // the welcome comes first
	p.ended()
	g.connection().newStore(g.app)
}

func poolLargeFrames(t *testing.T, g *playedGateway) {
	p := g.connection()
	s, _ := p.inUse(g.app, conA)
	random := make([]byte, poolwire.MaxFrame) // stays large when it is compressed
	_, _ = rand.Read(random)
	for name, large := range map[string][]byte{"compressed": make([]byte, poolwire.MaxFrame), "not compressible": random} {
		t.Log(name)
		p.bind(s, large)
		p.hungUp()
		p = g.connection()
		p.standing(s)
		m := &brokerv1.RemoveStore{Store: s.ref}
		m.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 1000, protowire.BytesType), large))
		p.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Remove{Remove: m}})
		p.hungUp()
		p = g.connection()
		p.standing(s)
	}
	g.holds(s, conA, true)
}

// hungUp is ended for a pool that may have said something before the frame came.
func (p *poolPeer) hungUp() {
	p.g.t.Helper()
	for limit := time.After(p.g.patience); ; {
		select {
		case _, ok := <-p.in:
			if !ok {
				return
			}
		case <-limit:
			p.g.t.Fatal("the pool keeps the connection")
		}
	}
}

func poolLargeWord(t *testing.T, g *playedGateway) {
	p := g.connection()
	s, n := p.inUse(g.app, conA)
	p = p.again()
	p.standing(s)
	l := longList(poolwire.MaxList / longList(1).Size())
	l.Highest = max(l.Highest, n)
	l.Retired = append(l.Retired, retired(conA, n), retired(conB, n))
	p.word(s.ref, l, l.Digest(), 0)
	p.refused(brokerv1.StoreRefusal_CODE_TOO_MUCH)
	g.holds(s, conA, true)
	p.catchUp(s, poolwire.List{Highest: n})
	g.cutTunnels()
	p.admit(s) // the store goes on
}

// cutTunnels ends the tunnels there are and forgets the tries so far.
func (g *playedGateway) cutTunnels() {
	for len(g.script.tries) > 0 {
		<-g.script.tries
	}
	g.script.mu.Lock()
	defer g.script.mu.Unlock()
	close(g.script.cut)
	g.script.cut = make(chan struct{})
}

func (g *playedGateway) anyTunnel(s enrolled) {
	g.t.Helper()
	select {
	case try := <-g.script.tries:
		if try.workspace != s.ref.GetWorkspace() {
			g.t.Fatalf("a tunnel of %s, want %s", try.workspace, s.ref.GetWorkspace())
		}
	case <-time.After(g.patience):
		g.t.Fatal("no tunnel")
	}
}

func poolTunnels(_ *testing.T, g *playedGateway) {
	p := g.connection()
	s := p.newStore(g.app)
	p.catchUp(s, poolwire.List{})
	permit := p.admit(s)
	g.cutTunnels()
	g.tunnel(s, permit) // only the tunnel broke: the permit still counts
	p.link.end(errors.New("the gateway ended it"))
	p = g.arrive() // the pool knows that its connection ended
	g.cutTunnels()
	time.Sleep(200 * time.Millisecond) // so that a pool which tries again without its own link has the time to
	p.welcome(poolwire.Protocol)
	p.standing(s)
	p.nothing(s)
	g.noTunnel()
	p.catchUp(s, poolwire.List{})
	p.admit(s) // the first try since then
}

func poolSlots(t *testing.T, g *playedGateway) {
	const stream = "stream"
	p := g.connection()
	s, first := p.inUse(g.app, conA)
	workspace := s.ref.GetWorkspace()
	n := g.pool.SignIn(t, workspace, conA, stream)
	orders := []poolwire.Retirement{{Connection: conA, Slot: stream, UpTo: n}, {Connection: conB, Slot: stream, UpTo: n}} // conB has none
	g.pool.Connect(t, workspace, map[string][]string{conB: {stream}})
	p = p.again()
	p.standing(s)
	p.catchUp(s, poolwire.List{Highest: n, Retired: orders})
	if g.pool.Holds(t, workspace, conA, stream) {
		t.Error("the credential of the ordered slot is still there")
	}
	if !g.pool.Holds(t, workspace, conA, slot) {
		t.Errorf("sign-in %d of the other slot went too", first)
	}
	g.pool.Stop(t)
	g.pool.Start(t)
	p = g.connection()
	l := p.standing(s)
	if !slices.Contains(l.Retired, orders[0]) || !slices.Contains(l.Retired, orders[1]) || slices.Contains(l.Retired, retired(conA, first)) {
		t.Errorf("the store stands at %+v, want the two orders and nothing of the other slot", l)
	}
}

func slotsOf(l poolwire.List) map[string][]string {
	out := map[string][]string{}
	for _, r := range l.Retired {
		out[r.Connection] = append(out[r.Connection], r.Slot)
	}
	return out
}

// poolFullStore: each word is small enough, but not what a store would have to keep of all of them.
func poolFullStore(t *testing.T, g *playedGateway) {
	p := g.connection()
	s, n := p.inUse(g.app, conA)
	first := longList(poolwire.MaxList / longList(1).Size())
	g.pool.Connect(t, s.ref.GetWorkspace(), slotsOf(first))
	p = p.again()
	p.standing(s)
	first.Highest = max(first.Highest, n)
	p.catchUp(s, first)
	more := longList(2)
	for i := range more.Retired { // others than the first word's
		more.Retired[i].Connection = strings.Replace(more.Retired[i].Connection, "con_0", "con_1", 1)
	}
	more.Highest = first.Highest + 1
	more.Retired = append(more.Retired, retired(conA, n))
	p.word(s.ref, more, more.Digest(), 0)
	p.refused(brokerv1.StoreRefusal_CODE_TOO_MUCH)
	p.permit(s.ref, newPermit(), 0)
	p.nothing(s)
	g.holds(s, conA, true)
	p = p.again()
	if l := p.standing(s); l.Highest != first.Highest || !slices.Contains(l.Retired, first.Retired[0]) || slices.Contains(l.Retired, more.Retired[0]) {
		t.Fatalf("the store stands at %d with %d orders, want %d with the first word's", l.Highest, len(l.Retired), first.Highest)
	}
	first.Retired[0].UpTo++ // this needs no more room
	first.Highest++
	p.catchUp(s, first)
	g.cutTunnels()
	p.admit(s)
}

// poolSlowGateway: the stores have more to say than may wait. The pool stops for the gateway or connects again, but each store's
// standing and removal arrives in the end.
func poolSlowGateway(t *testing.T, g *playedGateway) {
	p := g.connection()
	full := longList(poolwire.MaxList / longList(1).Size())
	left := map[string]bool{}
	for range 6 { // over MaxQueue, and what the network holds
		s := p.newStore(g.app)
		p.catchUp(s, poolwire.List{})
		g.pool.Connect(t, s.ref.GetWorkspace(), slotsOf(full))
		p.catchUp(s, full)
		left[s.ref.GetEnrolmentId()] = true
	}
	s := p.newStore(g.app)
	p.remove(s.ref, 0)
	p.removed(s)
	left[s.ref.GetEnrolmentId()] = true

	stall := make(chan struct{})
	g.script.mu.Lock()
	g.script.stall = stall
	g.script.mu.Unlock()
	p = p.again()
	time.Sleep(300 * time.Millisecond) // the pool fills what can wait
	g.script.mu.Lock()
	g.script.stall = nil
	g.script.mu.Unlock()
	close(stall)
	var col poolwire.Collector
	for limit := time.After(g.patience); len(left) > 0; {
		select {
		case fr, ok := <-p.in:
			if !ok {
				p, col = g.connection(), poolwire.Collector{}
				continue
			}
			delete(left, fr.GetRemoved().GetStore().GetEnrolmentId())
			if m := fr.GetStanding(); m != nil {
				id := m.GetStore().GetEnrolmentId()
				if l, err := col.Add(id, m.GetHighest(), fromWire(m.GetRetired()), m.GetPart(), m.GetParts()); err != nil {
					t.Fatalf("part %d of %d after a gap: %v", m.GetPart(), m.GetParts(), err)
				} else if l != nil {
					delete(left, id)
				}
			}
		case <-limit:
			t.Fatalf("%d of 7 stores said nothing", len(left))
		}
	}
}
