package tunnelhub_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/api/problem"
	poolcases "viakelso.com/kelso/conformance/pool"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/poolwire"
	"viakelso.com/kelso/pkg/sas"
)

// The refusals and answers that every gateway must give a broker pool. The pool's side of them is tested in broker/cmd/kelso-broker.
func TestPoolCases(t *testing.T) {
	soon := func(c *tunnelhub.Config) { c.AskAgain = time.Second } // the cases wait less than the default
	poolcases.RunGateway(t, func(t *testing.T) poolcases.Target { return newPoolWorld(t, soon).target() })
}

// poolWorld is a gateway that takes pools.
type poolWorld struct {
	*world
	pool string // the newest one that joined

	offerAgain func(*poolClient) // offers the newest store in use once more
}

func newPoolWorld(t *testing.T, opts ...func(*tunnelhub.Config)) *poolWorld {
	t.Helper()
	p := &poolWorld{}
	p.world = newWorld(t, append(opts, func(c *tunnelhub.Config) { c.Pools = brokerpools.New(c.Locators.(*store.Identity)) })...)
	return p
}

func (p *poolWorld) pools() *brokerpools.Records { return brokerpools.New(p.idn) }

func (p *poolWorld) target() poolcases.Target {
	roots := x509.NewCertPool()
	roots.AddCert(p.srv.Certificate())
	return poolcases.Target{URL: p.srv.URL, RootCAs: roots, Token: p.token, Approve: p.approve, Want: p.want,
		Order: func(_ testing.TB, workspace, connection, slot string, upTo uint64) error {
			return p.hub.RecordOrder(p.ctx, core.WorkspaceID(workspace), connection, slot, upTo)
		},
		Remove: func(_ testing.TB, workspace string) error {
			return p.hub.EndStore(p.ctx, core.WorkspaceID(workspace))
		},
		Again: func(_ testing.TB, workspace string) error {
			return p.hub.WantStore(p.ctx, core.WorkspaceID(workspace), core.BrokerID(p.pool))
		},
		Restart: func(testing.TB) poolcases.Target {
			p.start(func(c *tunnelhub.Config) { c.Pools = brokerpools.New(p.idn) })
			return p.target()
		}}
}

func (p *poolWorld) token(t testing.TB, pool bool) string {
	t.Helper()
	var tok tunnelhub.IssuedJoinToken
	var err error
	if pool {
		tok, err = p.hub.NewPoolToken(p.ctx, p.wsp, time.Hour)
	} else {
		tok, err = p.hub.NewJoinToken(p.ctx, p.wsp, "default", p.owner, time.Hour, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	return tok.Token
}

// approve lets in who registered with the token, as the operator does with the code that the pool shows.
func (p *poolWorld) approve(t testing.TB, token, id string) {
	t.Helper()
	tok, _ := tunnelhub.ParseJoinToken(token)
	all, err := p.pools().List(p.ctx)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(b brokerpools.Pool) bool { return b.JoinTokenID == tok.ID })
	if i < 0 {
		p.q(func(q *store.Queries) error { return q.BrokerApprove(p.ctx, "usr_test", time.Now(), string(p.wsp), id) })
		return
	}
	if err := p.pools().Approve(p.ctx, core.BrokerID(id), *all[i].Sas, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.pool = id
}

// want makes a workspace and asks the pool for its store. Without a pool yet, the first one that joins is asked.
func (p *poolWorld) want(t testing.TB, managed bool) (workspace, app string) {
	t.Helper()
	ws := storetest.NewWorkspace(p.t, p.db, p.st, "w-"+strings.ToLower(ids.New(ids.PrefixWorkspace)[4:12]), p.km.Provision)
	if managed {
		app = ids.New(ids.PrefixApp)
		storetest.ManagingApp(t, p.db, app)
		storetest.Manage(t, p.db, string(ws.ID), app)
	}
	if err := p.hub.WantStore(p.ctx, ws.ID, core.BrokerID(p.pool)); err != nil {
		t.Fatal(err)
	}
	return string(ws.ID), app
}

// poolClient is a pool's side of one connection, as much of it as these tests need.
type poolClient struct {
	t      *testing.T
	keys   poolcases.Keys
	stream *connect.BidiStreamForClient[brokerv1.PoolFrame, brokerv1.PoolGatewayFrame]
	frames chan *brokerv1.PoolGatewayFrame
	err    error // why it ended, once frames is closed
	epoch  uint64
	nonce  []byte
}

func (b *fakeBroker) asPool(cert []byte) *fakeBroker { b.cert = cert; return b }

func (w *world) registerPool(b *fakeBroker, token string) (*brokerv1.RegisterResult, error) {
	w.t.Helper()
	req := b.registerRequest(w.t, token)
	req.Pool = true
	res, err := w.client(nil).Register(w.ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// joinPool pairs a new pool.
func (p *poolWorld) joinPool() *fakeBroker {
	p.t.Helper()
	b, token := newBroker(p.t), p.token(p.t, true)
	if _, err := p.registerPool(b, token); err != nil {
		p.t.Fatal(err)
	}
	p.approve(p.t, token, string(b.id))
	res, err := p.registerPool(b, token)
	if err != nil || res.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		p.t.Fatalf("after the approval: %v %v", res.GetStatus(), err)
	}
	return b.asPool(res.GetCertificate())
}

func (w *world) poolClient(b *fakeBroker) brokerv1connect.PoolClient {
	tr := w.srv.Client().Transport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = true
	present(tr.TLSClientConfig, b.tlsCert())
	w.t.Cleanup(tr.CloseIdleConnections)
	return brokerv1connect.NewPoolClient(&http.Client{Transport: tr}, w.srv.URL)
}

// connectPool connects a process of the pool that has just started.
func (w *world) connectPool(b *fakeBroker) *poolClient {
	w.t.Helper()
	return w.connectPoolRun(b, rand.Text())
}

func (w *world) connectPoolRun(b *fakeBroker, run string) *poolClient {
	w.t.Helper()
	ctx, end := context.WithCancel(w.ctx)
	w.t.Cleanup(end)
	c := &poolClient{t: w.t, keys: b.poolKeys(w.t), stream: w.poolClient(b).Connect(ctx), frames: make(chan *brokerv1.PoolGatewayFrame, 100)}
	_ = c.stream.Send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Hello{Hello: &brokerv1.PoolHello{PoolId: string(b.id), Version: "1.0.0",
		Protocol: poolwire.Protocol, Run: run}}}) // a refusal shows when it reads
	go func() {
		defer close(c.frames)
		for {
			f, err := c.stream.Receive()
			if err != nil {
				c.err = err
				return
			}
			c.frames <- f
		}
	}()
	f := c.next()
	c.epoch, c.nonce = f.GetEpoch(), f.GetWelcome().GetNonce()
	return c
}

func (b *fakeBroker) poolKeys(t *testing.T) poolcases.Keys {
	sp := b.sealing.PublicKey().Bytes()
	return poolcases.Keys{Identity: b.idKey, Sealing: sp, SealingSig: ed25519.Sign(b.idKey, sas.SealingKeyMessage(sp)), CSR: b.csr(t), ID: string(b.id)}
}

func (c *poolClient) next() *brokerv1.PoolGatewayFrame {
	c.t.Helper()
	select {
	case f, ok := <-c.frames:
		if !ok {
			c.t.Fatalf("the gateway ended the connection: %v", c.err)
		}
		return f
	case <-time.After(20 * time.Second):
		c.t.Fatal("the gateway says nothing")
	}
	return nil
}

func (c *poolClient) ended(want connect.Code) {
	c.t.Helper()
	limit := time.After(20 * time.Second)
	for {
		select {
		case _, ok := <-c.frames:
			if !ok {
				if connect.CodeOf(c.err) != want {
					c.t.Errorf("ended with %v, want %v", c.err, want)
				}
				return
			}
		case <-limit:
			c.t.Fatal("the gateway keeps the connection")
		}
	}
}

func (c *poolClient) send(f *brokerv1.PoolFrame) {
	c.t.Helper()
	f.Epoch = c.epoch
	if err := c.stream.Send(f); err != nil {
		c.t.Fatal(err)
	}
}

func (c *poolClient) refused(want brokerv1.StoreRefusal_Code) {
	c.t.Helper()
	if f := c.next(); f.GetRefusal().GetCode() != want {
		c.t.Fatalf("%v, want %v", f, want)
	}
}

// wanted waits until the pool is asked for the workspace's store.
func (c *poolClient) wanted(workspace string) {
	c.t.Helper()
	if f := c.next(); f.GetEnrol().GetWorkspace() != workspace {
		c.t.Fatalf("%v, want the wish for a store", f)
	}
}

// offer offers a store with these keys, and returns its name.
func (c *poolClient) offer(k poolcases.Keys, enrolment, workspace, app string) *brokerv1.StoreRef {
	c.t.Helper()
	ref := &brokerv1.StoreRef{EnrolmentId: enrolment, Workspace: workspace, BrokerId: k.ID}
	pub := k.Identity.Public().(ed25519.PublicKey)
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Offer{Offer: &brokerv1.StoreOffer{Store: ref, App: app, IdentityPub: pub, SealingPub: k.Sealing,
		SealingPubSig: k.SealingSig, Csr: k.CSR, Signature: ed25519.Sign(k.Identity, poolwire.OfferMessage(poolwire.Offer{Pool: c.keys.ID, Epoch: c.epoch,
			Nonce: c.nonce, Enrolment: enrolment, Workspace: workspace, Broker: k.ID, App: app, Identity: pub, Sealing: k.Sealing, SealingSig: k.SealingSig,
			CSR: k.CSR}))}}})
	return ref
}

func (c *poolClient) binding() *brokerv1.StoreBinding {
	c.t.Helper()
	f := c.next()
	if f.GetBinding() == nil {
		c.t.Fatalf("%v, want a binding", f)
	}
	return f.GetBinding()
}

// catchUp brings a bound store without anything in it to its permit.
func (c *poolClient) catchUp(ref *brokerv1.StoreRef) []byte {
	c.t.Helper()
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: ref, Parts: 1}}})
	f := c.next()
	if f.GetWord() == nil {
		c.t.Fatalf("%v, want a word", f)
	}
	c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_CaughtUp{CaughtUp: &brokerv1.StoreCaughtUp{Store: ref, Digest: f.GetWord().GetDigest()}}})
	if f = c.next(); f.GetPermit() == nil {
		c.t.Fatalf("%v, want a permit", f)
	}
	return f.GetPermit().GetPermit()
}

// storeTunnel opens a store's tunnel, and returns a channel that is closed when it ended.
func (w *world) storeTunnel(b *fakeBroker, permit []byte) (ended <-chan error, err error) {
	w.t.Helper()
	ctx, end := context.WithCancel(w.ctx)
	w.t.Cleanup(end)
	s := w.client(b.tlsCert()).Connect(ctx)
	_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{BrokerId: string(b.id), Version: "1.0.0",
		ProtocolVersions: []uint32{1}, StoreMode: "local", Run: rand.Text(), PoolPermit: permit}}})
	if _, err := s.Receive(); err != nil {
		return nil, err
	}
	ch := make(chan error, 1)
	go func() {
		for {
			if _, err := s.Receive(); err != nil {
				ch <- err
				return
			}
		}
	}()
	return ch, nil
}

func quick(c *tunnelhub.Config) { c.Recheck, c.AskAgain = 50*time.Millisecond, 50*time.Millisecond }

const enrolment = "enr_aaaaaaaaaaaaaaaaaaaaaaaaaa"

// What a certificate is good for follows from what the key is in the workspace, so there it is a pool's or a broker's, never both.
func TestAKeyIsAPoolsOrABrokers(t *testing.T) {
	p := newPoolWorld(t)
	pool := p.joinPool()
	if _, err := p.client(nil).Register(p.ctx, connect.NewRequest(pool.registerRequest(t, p.token(t, false)))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a pool's key joins as a broker: %v", err)
	}
	broker := newBroker(t)
	p.join(broker)
	if _, err := p.registerPool(broker, p.token(t, true)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a broker's key joins as a pool: %v", err)
	}

	c := p.connectPool(pool)
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	c.offer(pool.poolKeys(t), enrolment, workspace, app)
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	other := newBroker(t)
	in := *p.world
	in.wsp = core.WorkspaceID(workspace)
	in.addGroup()
	in.join(other)
	c.offer(other.poolKeys(t), enrolment, workspace, app)
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)

	// None of these took the workspace's place.
	c.offer(newBroker(t).poolKeys(t), enrolment, workspace, app)
	c.binding()
	// And a store is one workspace's.
	second, app := p.want(t, true)
	c.wanted(second)
	c.offer(newBroker(t).poolKeys(t), enrolment, second, app)
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
}

// A key can join as a broker and as a pool at the same moment, since the two are kept on two sides of the database. It is a pool then:
// otherwise its certificate would open an ordinary tunnel, which goes on when the pool is revoked.
func TestAKeyThatJoinsInTwoRolesAtOnceIsAPool(t *testing.T) {
	p := newPoolWorld(t, quick)
	b, token := newBroker(t), p.token(t, true)
	tok, _ := tunnelhub.ParseJoinToken(token)

	// The pool's registration stops at its token, after it saw that the key is no broker's.
	release := storetest.HoldRow(t, p.db, "broker_pools", "join_token_id", tok.ID)
	registered := make(chan error, 1)
	go func() { _, err := p.registerPool(b, token); registered <- err }()
	for end := time.Now().Add(20 * time.Second); !storetest.WaitsForLock(t, p.db); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the pool's registration doesn't wait")
		}
	}
	p.join(b)
	broker := *b
	ended, err := p.storeTunnel(&broker, nil)
	if err != nil {
		t.Fatalf("the broker, before there is a pool: %v", err)
	}
	release()
	if err := <-registered; err != nil {
		t.Fatalf("the pool: %v", err)
	}

	select {
	case <-ended: //nolint:errcheck // whatever the reason
	case <-time.After(20 * time.Second):
		t.Error("the broker's tunnel goes on")
	}
	if _, err := p.storeTunnel(&broker, nil); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the broker connects: %v", err)
	}
	if _, err := p.client(broker.tlsCert()).RenewCertificate(p.ctx, connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: b.csr(t)})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the broker gets a new certificate: %v", err)
	}
	p.approve(t, token, string(b.id))
	res, err := p.registerPool(b, token)
	if err != nil {
		t.Fatalf("the approved pool: %v", err)
	}
	p.connectPool(b.asPool(res.GetCertificate()))
}

// Two workspaces may each let the same key in, in another role. What it may do then follows from the workspace whose CA signed the
// certificate, so neither role lends the other anything, and each is revoked where it was given.
func TestAKeyWithTwoRolesInTwoWorkspaces(t *testing.T) {
	p := newPoolWorld(t, quick)
	there := p.second()
	// as returns the key with the certificate of one of its roles.
	as := func(b *fakeBroker, cert []byte) *fakeBroker { c := *b; c.cert = cert; return &c }
	live := func(what string, ended <-chan error) {
		t.Helper()
		select {
		case err := <-ended:
			t.Errorf("%s ended: %v", what, err)
		case <-time.After(300 * time.Millisecond): // several times Recheck
		}
	}
	over := func(what string, ended <-chan error) {
		t.Helper()
		select {
		case <-ended: //nolint:errcheck // whatever the reason
		case <-time.After(20 * time.Second):
			t.Fatalf("%s goes on", what)
		}
	}

	// An ordinary broker there, a pool here.
	both := newBroker(t)
	there.join(both)
	broker, token := as(both, both.cert), p.token(t, true)
	if _, err := p.registerPool(both, token); err != nil {
		t.Fatal(err)
	}
	p.approve(t, token, string(both.id))
	res, err := p.registerPool(both, token)
	if err != nil {
		t.Fatal(err)
	}
	pool := as(both, res.GetCertificate())
	if _, err := p.storeTunnel(pool, nil); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the pool's certificate opens a tunnel: %v", err)
	}
	s := p.poolClient(broker).Connect(p.ctx)
	_ = s.Send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Hello{Hello: &brokerv1.PoolHello{PoolId: string(both.id), Version: "1.0.0",
		Protocol: poolwire.Protocol, Run: rand.Text()}}})
	if _, err := s.Receive(); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the ordinary broker's certificate opens Pool: %v", err)
	}
	brokerEnd, err := p.storeTunnel(broker, nil)
	if err != nil {
		t.Fatal(err)
	}

	// An ordinary broker there, a store of a workspace here.
	twin := newBroker(t)
	there.join(twin)
	plain := as(twin, twin.cert)
	plainEnd, err := p.storeTunnel(plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := p.connectPool(pool)
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	ref := c.offer(twin.poolKeys(t), enrolment, workspace, app)
	held := as(twin, c.binding().GetCertificate())
	permit := c.catchUp(ref)
	if _, err := p.storeTunnel(held, nil); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the store gets in without its permit: %v", err)
	}
	if _, err := p.storeTunnel(plain, permit); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the ordinary broker gets in with the store's permit: %v", err)
	}
	if n := len(p.hub.Connected(core.WorkspaceID(workspace))); n != 0 {
		t.Errorf("%d brokers are connected in the store's workspace, want none", n)
	}
	storeEnd, err := p.storeTunnel(held, permit)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.hub.RecordOrder(p.ctx, there.wsp, "con_a", "default", 1); !errors.Is(err, brokerpools.ErrUnknown) {
		t.Errorf("an order for the ordinary broker's workspace: %v", err)
	}

	if err := p.pools().Revoke(p.ctx, pool.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.ended(connect.CodePermissionDenied)
	over("the revoked pool's store", storeEnd)
	live("the ordinary broker with the pool's key", brokerEnd)
	live("the ordinary broker with the store's key", plainEnd)
	there.q(func(q *store.Queries) error {
		return errors.Join(q.BrokerRevoke(p.ctx, string(there.wsp), string(both.id)), q.BrokerRevoke(p.ctx, string(there.wsp), string(twin.id)))
	})
	over("the revoked broker with the pool's key", brokerEnd)
	over("the revoked broker with the store's key", plainEnd)
}

// Only the code that the pool shows lets it in: whoever got hold of the token first has another one.
func TestApprovingAPool(t *testing.T) {
	p := newPoolWorld(t)
	b, token := newBroker(t), p.token(t, true)
	res, err := p.registerPool(b, token)
	if err != nil || res.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING || len(res.GetCertificate()) > 0 {
		t.Fatalf("%v %v", res, err)
	}
	if _, err := p.registerPool(newBroker(t), token); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("another key uses the token: %v", err)
	}
	for _, code := range []string{"", "000 000", res.GetSas() + "0"} {
		if err := p.pools().Approve(p.ctx, b.id, code, time.Now()); kelso.CodeOf(err) != problem.InvalidInput {
			t.Errorf("approved with %q: %v", code, err)
		}
	}
	if again, err := p.registerPool(b, token); err != nil || again.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING {
		t.Fatalf("%v %v, want it to wait", again, err)
	}
	if err := p.pools().Approve(p.ctx, "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa", res.GetSas(), time.Now()); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("an unknown pool: %v", err)
	}
	for _, code := range []string{strings.ToLower(res.GetSas()), " " + strings.ReplaceAll(res.GetSas(), "-", " ")} { // as somebody types it
		if err := p.pools().Approve(p.ctx, b.id, code, time.Now()); err != nil {
			t.Fatalf("approving with %q: %v", code, err)
		}
	}
	if res, err = p.registerPool(b, token); err != nil || len(res.GetCertificate()) == 0 {
		t.Fatalf("%v %v", res, err)
	}
	if _, err := p.registerPool(b, token); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the token counts twice: %v", err)
	}
	pools, err := p.pools().List(p.ctx)
	if err != nil || len(pools) != 1 || *pools[0].ID != string(b.id) || pools[0].Status != "active" {
		t.Errorf("%+v %v", pools, err)
	}
	if got := storetest.OutboxEvents(t, p.db); !slices.Equal(got, []string{brokerpools.EventToken, brokerpools.EventApproved}) {
		t.Errorf("logged %v", got)
	}
}

func TestRevokingAPool(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, store := p.joinPool(), newBroker(t)
	c := p.connectPool(pool)
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	ref := c.offer(store.poolKeys(t), enrolment, workspace, app)
	store.cert = c.binding().GetCertificate()
	permit := c.catchUp(ref)
	ended, err := p.storeTunnel(store, permit)
	if err != nil {
		t.Fatal(err)
	}
	renew := func(b *fakeBroker, pool bool) error {
		req := connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: b.csr(t)})
		if pool {
			_, err := p.poolClient(b).RenewCertificate(p.ctx, req)
			return err
		}
		_, err := p.client(b.tlsCert()).RenewCertificate(p.ctx, req)
		return err
	}
	if err := errors.Join(renew(pool, true), renew(store, false)); err != nil {
		t.Fatal(err)
	}

	if err := p.pools().Revoke(p.ctx, pool.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	c.ended(connect.CodePermissionDenied)
	select {
	case <-ended: //nolint:errcheck // whatever the reason
	case <-time.After(20 * time.Second):
		t.Fatal("the store's tunnel goes on")
	}
	if _, err := p.storeTunnel(store, permit); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the store connects again: %v", err)
	}
	for name, err := range map[string]error{"the pool": renew(pool, true), "the store": renew(store, false)} {
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s gets a new certificate: %v", name, err)
		}
	}
	if err := p.hub.WantStore(p.ctx, p.second().wsp, pool.id); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("a revoked pool is asked for a store: %v", err)
	}
	if err := p.pools().Approve(p.ctx, pool.id, "000 000", time.Now()); kelso.CodeOf(err) != problem.InvalidInput {
		t.Errorf("a revoked pool is approved: %v", err)
	}
}

// storeInUse is a store's tunnel, and what its pool connects again with.
func (p *poolWorld) storeInUse(run string) (pool, s *fakeBroker, workspace core.WorkspaceID, ended <-chan error) {
	p.t.Helper()
	pool, s = p.joinPool(), newBroker(p.t)
	c := p.connectPoolRun(pool, run)
	ws, app := p.want(p.t, true)
	c.wanted(ws)
	ref := c.offer(s.poolKeys(p.t), enrolment, ws, app)
	s.cert = c.binding().GetCertificate()
	ended, err := p.storeTunnel(s, c.catchUp(ref))
	if err != nil {
		p.t.Fatal(err)
	}
	eventually(p.t, 10*time.Second, func() bool { return len(p.hub.Connected(core.WorkspaceID(ws))) == 1 }) // the Welcome comes before
	return pool, s, core.WorkspaceID(ws), ended
}

// A copy of the pool that was started from the same files, or from a backup, takes its place. What the older one still does
// isn't done in the store that counts.
func TestAnOlderCopyOfAPoolLosesItsTunnels(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, _, _, ended := p.storeInUse("one")
	p.connectPoolRun(pool, "one") // the same process: its stores are the same
	select {
	case err := <-ended:
		t.Fatalf("the store's tunnel ends when its pool connects again: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	p.connectPoolRun(pool, "another")
	select {
	case err := <-ended:
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the older copy's tunnel goes on")
	}
}

// The gateway looks at its tunnels only now and then, and an order must not go to the older copy before it does.
func TestAnOlderCopyOfAPoolGetsNoOrder(t *testing.T) {
	p := newPoolWorld(t, func(c *tunnelhub.Config) { c.Recheck = time.Hour })
	pool, s, wsp, ended := p.storeInUse("one")
	send := func(ctx context.Context) error {
		ctx, end := context.WithTimeout(ctx, 2*time.Second)
		defer end()
		_, err := p.hub.Execute(ctx, core.ExecRequest{Workspace: wsp, Broker: s.id, Exec: &brokerv1.ExecRequest{ExecId: rand.Text()}})
		return err
	}
	if err := send(core.WithDestroying(p.ctx)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v, want an order on its way to a store that doesn't answer", err)
	}
	p.connectPoolRun(pool, "another")
	if err := send(core.WithDestroying(p.ctx)); kelso.CodeOf(err) != problem.BrokerUnavailable {
		t.Errorf("an order to the older copy: %v", err)
	}
	select {
	case err := <-ended:
		t.Fatalf("the tunnel ended, which proves nothing: %v", err)
	default:
	}
}

// Two gateway processes serve one database. The pool's newest connection counts, wherever it is.
func TestAPoolAtTwoGateways(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool, store := p.joinPool(), newBroker(t)
	other := *p.world
	other.srv = nil
	other.start(func(c *tunnelhub.Config) { c.Pools = brokerpools.New(p.idn); quick(c) })

	c := p.connectPool(pool)
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	ref := c.offer(store.poolKeys(t), enrolment, workspace, app)
	store.cert = c.binding().GetCertificate()
	old := c.catchUp(ref)
	if _, err := other.storeTunnel(store, old); err != nil {
		t.Fatalf("the permit counts at one gateway only: %v", err)
	}

	there := other.connectPool(pool)
	c.ended(connect.CodeAborted)
	for name, w := range map[string]*world{"the first": p.world, "the second": &other} {
		if _, err := w.storeTunnel(store, old); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s takes the permit of the connection before: %v", name, err)
		}
	}
	permit := there.catchUp(ref)
	if _, err := p.storeTunnel(store, permit); err != nil {
		t.Error(err)
	}
	// What one gateway is asked for reaches the pool at the other.
	second, _ := p.want(t, false)
	there.wanted(second)
}

// The two sides of the database are written one after the other. What fails between them is done again, by the running gateway
// itself or when the pool offers the store to the next one, and it stays the same store.
func TestAFailureWhileAStoreIsBound(t *testing.T) {
	var fails atomic.Bool
	var enrolled atomic.Int32
	p := newPoolWorld(t, quick, func(c *tunnelhub.Config) {
		c.StoreEnrolled = func(context.Context, core.WorkspaceID) error { enrolled.Add(1); return nil }
		tx := c.Tx
		c.Tx = func(ctx context.Context, wsp ids.WorkspaceID, fn func(*store.Queries) error) error {
			return tx(ctx, wsp, func(q *store.Queries) error {
				if err := fn(q); err != nil {
					return err
				}
				if gs, err := q.StoreStandingGet(ctx, string(wsp)); err != nil || len(gs) > 0 && fails.Load() {
					return errors.Join(err, errors.New("the database is gone"))
				}
				return nil
			})
		}
	})
	pool := p.joinPool()
	c := p.connectPool(pool)
	keys := newBroker(t).poolKeys(t)
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	fails.Store(true)
	c.offer(keys, enrolment, workspace, app)
	c.refused(brokerv1.StoreRefusal_CODE_UNAVAILABLE)
	if enrolled.Load() != 0 {
		t.Fatal("notified before broker commit")
	}
	// Another one can't take its place meanwhile.
	c.offer(newBroker(t).poolKeys(t), "enr_bbbbbbbbbbbbbbbbbbbbbbbbbb", workspace, app)
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	fails.Store(false)
	c.offer(keys, enrolment, workspace, app)
	ref := c.binding().GetStore()
	if enrolled.Load() != 1 {
		t.Fatal("missed committed enrolment")
	}
	c.catchUp(ref)

	second, app := p.want(t, true)
	c.wanted(second)
	fails.Store(true)
	ref = c.offer(newBroker(t).poolKeys(t), "enr_cccccccccccccccccccccccccc", second, app)
	c.refused(brokerv1.StoreRefusal_CODE_UNAVAILABLE)
	fails.Store(false)
	if got := c.binding().GetStore(); got.GetEnrolmentId() != ref.GetEnrolmentId() { // unasked
		t.Errorf("bound %v, want %v", got, ref)
	}
	if n := strings.Count(strings.Join(storetest.OutboxEvents(t, p.db), " "), brokerpools.EventStore); n != 2 {
		t.Errorf("%d stores are in the log, want 2", n)
	}
}

// A workspace that is being deleted gets no store any more. One that it has, or was to get, can still be ordered away.
func TestNoStoreForAWorkspaceBeingDeleted(t *testing.T) {
	p := newPoolWorld(t, quick)
	c := p.connectPool(p.joinPool())
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	late := storetest.NewWorkspace(t, p.db, p.st, "late", p.km.Provision).ID
	for _, wsp := range []ids.WorkspaceID{ids.WorkspaceID(workspace), late} {
		if err := p.idn.BeginRemoval(p.ctx, wsp, 1, 0, 0, "test", nil, store.HomeEntry{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.hub.WantStore(p.ctx, late, core.BrokerID(p.pool)); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("a closed workspace: %v, want a conflict", err)
	}
	// A deletion orders the store away before it seals the workspace. This is what happens if one ever doesn't.
	fix := team.New(t, p.db)
	fix.Exec(`UPDATE `+fix.Ident("workspace_removals")+` SET state = 'sealed', sealed_at = now() WHERE workspace_id = $1`, workspace)
	c.offer(newBroker(t).poolKeys(t), enrolment, workspace, app)
	c.refused(brokerv1.StoreRefusal_CODE_UNAVAILABLE)
	if st, err := p.pools().Store(p.ctx, core.WorkspaceID(workspace)); err != nil || st == nil || st.State != brokerpools.StoreWanted || st.EnrolmentID != nil {
		t.Errorf("%+v %v, want it without a store", st, err)
	}
	if err := p.hub.EndStore(p.ctx, core.WorkspaceID(workspace)); err != nil {
		t.Errorf("a store can't be ordered away any more: %v", err)
	}
	c.offer(newBroker(t).poolKeys(t), enrolment, workspace, app)
	c.refused(brokerv1.StoreRefusal_CODE_REMOVED)
}

// What the pool can't do for the moment is asked again. What it refuses for good is not, before it connects again.
func TestAskingThePoolAgain(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool := p.joinPool()
	c := p.connectPool(pool)
	workspace, _ := p.want(t, true)
	c.wanted(workspace)
	no := func(code brokerv1.StoreRefusal_Code) {
		c.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Refusal{Refusal: &brokerv1.StoreRefusal{Store: &brokerv1.StoreRef{Workspace: workspace}, Code: code}}})
	}
	for _, code := range []brokerv1.StoreRefusal_Code{brokerv1.StoreRefusal_CODE_POOL_FULL, brokerv1.StoreRefusal_CODE_UNAVAILABLE} {
		no(code)
		c.wanted(workspace)
	}
	no(brokerv1.StoreRefusal_CODE_NOT_ALLOWED)
	select {
	case f := <-c.frames:
		t.Errorf("%v, want no other wish", f)
	case <-time.After(500 * time.Millisecond):
	}
	p.connectPool(pool).wanted(workspace)
}

// A gateway that takes no pools refuses them everywhere, also the stores that it was asked for before.
func TestAGatewayWithoutPools(t *testing.T) {
	p := newPoolWorld(t)
	pool, store := p.joinPool(), newBroker(t)
	c := p.connectPool(pool)
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	ref := c.offer(store.poolKeys(t), enrolment, workspace, app)
	store.cert = c.binding().GetCertificate()
	permit := c.catchUp(ref)
	token := p.token(t, true)
	p.start()
	if _, err := p.hub.NewPoolToken(p.ctx, p.wsp, time.Hour); err == nil {
		t.Error("it makes a token")
	}
	if _, err := p.registerPool(newBroker(t), token); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a pool joins: %v", err)
	}
	if _, err := p.storeTunnel(store, permit); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a store connects: %v", err)
	}
	s := p.poolClient(pool).Connect(p.ctx)
	_ = s.Send(&brokerv1.PoolFrame{}) // a refusal shows when it reads
	if _, err := s.Receive(); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a pool connects: %v", err)
	}
}

// A wake before the workspace-side broker commit would leave activation waiting for periodic recovery again.
func TestStoreEnrolmentNotifiesAfterBrokerCommit(t *testing.T) {
	var notified atomic.Int32
	p := newPoolWorld(t, quick, func(c *tunnelhub.Config) {
		c.StoreEnrolled = func(ctx context.Context, wsp core.WorkspaceID) error {
			st, err := brokerpools.New(c.Locators.(*store.Identity)).Store(ctx, wsp)
			if err != nil {
				return err
			}
			if st == nil || st.BrokerID == nil {
				return errors.New("store not committed")
			}
			err = c.Tx(ctx, wsp, func(q *store.Queries) error {
				rows, err := q.BrokerGet(ctx, string(wsp), *st.BrokerID)
				if err != nil {
					return err
				}
				if len(rows) != 1 || rows[0].Status != "active" {
					return errors.New("broker not committed")
				}
				return nil
			})
			if err == nil {
				notified.Add(1)
			}
			return err
		}
	})
	p.storeInUse("run_a")
	if notified.Load() == 0 {
		t.Fatal("enrolment did not wake activation")
	}
}
