package tunnelhub_test

import (
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/poolwire"
)

// newPausedPools is a gateway with pools whose clock the test moves.
func newPausedPools(t *testing.T) (*poolWorld, *fakes.Clock) {
	t.Helper()
	clock := fakes.NewClock(time.Now())
	return newPoolWorld(t, quick, func(c *tunnelhub.Config) { c.Clock = clock }), clock
}

func (p *poolWorld) renewPool(b *fakeBroker, csr []byte) ([]byte, error) {
	p.t.Helper()
	res, err := p.poolClient(b).RenewCertificate(p.ctx, connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: csr}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetCertificate(), nil
}

// logged counts the entries of an event that wait for the audit log.
func (p *poolWorld) logged(event string) (n int) {
	p.t.Helper()
	for _, e := range storetest.OutboxEvents(p.t, p.db) {
		if e == event {
			n++
		}
	}
	return n
}

// poolRefusal checks that the gateway tells a revoked pool so.
func poolRefusal(t *testing.T, what string, err error) {
	t.Helper()
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodePermissionDenied || ce.Message() != tunnelhub.RevokedMessage {
		t.Errorf("%s: %v, want it told that it was revoked", what, err)
	}
}

// A pool that was without its gateway for longer than its certificate lives comes back by itself, with every store: what they hold
// can't be reached in any other way.
func TestAPoolComesBackAfterItsCertificateExpired(t *testing.T) {
	for name, pause := range map[string]time.Duration{"a weekend": 62 * time.Hour, "40 days": 40 * 24 * time.Hour, "13 months": 396 * 24 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			p, clock := newPausedPools(t)
			pool, held := p.joinPool(), newBroker(t)
			c := p.connectPool(pool)
			workspace, app := p.want(t, true)
			c.wanted(workspace)
			ref := c.offer(held.poolKeys(t), enrolment, workspace, app)
			held.cert = c.binding().GetCertificate()
			c.catchUp(ref)
			clock.Advance(pause)

			// Its connection ends too, if the pool didn't renew the certificate meanwhile.
			c.ended(connect.CodeUnauthenticated)
			old := *pool
			outside := func(when string) {
				t.Helper()
				s := p.poolClient(&old).Connect(p.ctx)
				_ = s.Send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Hello{Hello: &brokerv1.PoolHello{PoolId: string(old.id), Version: "1.0.0",
					Protocol: poolwire.Protocol, Run: rand.Text()}}}) // a refusal shows when it reads
				if f, err := s.Receive(); connect.CodeOf(err) != connect.CodeUnauthenticated { // no welcome either
					t.Errorf("a connection with the expired certificate %s: %v %v", when, f, err)
				}
			}
			outside("before the renewal")
			if _, err := p.renewPool(pool, newBroker(t).csr(t)); err == nil {
				t.Error("a certificate for another key")
			}
			der, err := p.renewPool(pool, pool.csr(t))
			if err != nil {
				t.Fatalf("the renewal: %v", err)
			}
			pool.cert = der
			outside("after it")
			c = p.connectPool(pool)
			if _, err := p.renewPool(&old, old.csr(t)); err != nil { // the answer was lost
				t.Errorf("the renewal again: %v", err)
			}
			r, err := p.client(held.tlsCert()).RenewCertificate(p.ctx, connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: held.csr(t)}))
			if err != nil {
				t.Fatalf("the store's renewal: %v", err)
			}
			held.cert = r.Msg.GetCertificate()
			if _, err := p.storeTunnel(held, c.catchUp(ref)); err != nil {
				t.Errorf("the store: %v", err)
			}
			if _, err := p.renewPool(pool, pool.csr(t)); err != nil { // in time, so no news
				t.Fatal(err)
			}
			if n := p.logged(brokerpools.EventRenewedLate); n != 1 {
				t.Errorf("%d late renewals in the log, want 1", n)
			}
		})
	}
	t.Run("not a revoked one", func(t *testing.T) {
		p, clock := newPausedPools(t)
		pool := p.joinPool()
		if err := p.pools().Revoke(p.ctx, pool.id, time.Now()); err != nil {
			t.Fatal(err)
		}
		clock.Advance(62 * time.Hour)
		_, err := p.renewPool(pool, pool.csr(t))
		poolRefusal(t, "the renewal", err)
	})
}

// Somebody starts an old copy of a pool's folder beside the pool, which renews in time. That is what the entry is for: nothing else
// shows the copy.
func TestAnOldCopyOfAPoolIsAudited(t *testing.T) {
	p, clock := newPausedPools(t)
	pool := p.joinPool()
	old := *pool
	for range 3 { // the pool's record has a new date each time
		clock.Advance(12 * time.Hour)
		der, err := p.renewPool(pool, pool.csr(t))
		if err != nil {
			t.Fatal(err)
		}
		pool.cert = der
	}
	if n := p.logged(brokerpools.EventRenewedLate); n != 0 {
		t.Fatalf("%d late renewals in the log before the copy", n)
	}
	for range 2 { // it asks again if it can't take the answer
		if _, err := p.renewPool(&old, old.csr(t)); err != nil {
			t.Fatal(err)
		}
	}
	if n := p.logged(brokerpools.EventRenewedLate); n != 1 {
		t.Errorf("%d late renewals in the log, want the copy's", n)
	}
}

// The answer with a pool's first certificate can be lost, and the token is used then. With a new one and the same keys the pool is
// in again: the operator approved those.
func TestAPoolJoinsAgain(t *testing.T) {
	p := newPoolWorld(t, quick)
	pool := p.joinPool() // its answer is the one that was lost
	otherSealing := *pool
	otherSealing.sealing = newBroker(t).sealing
	next := p.token(t, true)
	noKey := pool.registerRequest(t, next)
	noKey.Pool, noKey.Csr = true, newBroker(t).csr(t)
	if _, err := p.client(nil).Register(p.ctx, connect.NewRequest(noKey)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("without its key: %v", err)
	}
	if _, err := p.registerPool(&otherSealing, next); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("with another sealing key: %v", err)
	}
	res, err := p.registerPool(pool, next)
	if err != nil || res.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		t.Fatalf("with a new token: %v %v", res, err)
	}
	c := p.connectPool(pool.asPool(res.GetCertificate()))
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	c.catchUp(func() *brokerv1.StoreRef {
		defer c.binding()
		return c.offer(newBroker(t).poolKeys(t), enrolment, workspace, app)
	}())
	if _, err := p.registerPool(pool, next); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the token counts twice: %v", err)
	}
	if n := p.logged(brokerpools.EventRejoined); n != 1 {
		t.Errorf("%d joins again in the log, want 1", n)
	}

	// The pool of another home isn't this one's to let in.
	there := &poolWorld{world: p.second()}
	if _, err := p.registerPool(pool, there.token(t, true)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("with another home's token: %v", err)
	}
	// One that waits stays with the token that its approval is for.
	waits := newBroker(t)
	if _, err := p.registerPool(waits, p.token(t, true)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.registerPool(waits, p.token(t, true)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a waiting pool with a second token: %v", err)
	}
	if err := p.pools().Revoke(p.ctx, pool.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, err = p.registerPool(pool, p.token(t, true))
	poolRefusal(t, "a revoked pool with a new token", err)
}

// A store's row among the brokers names its enrolment. A broker's token must not take that place: the store would then be let in
// without a permit.
func TestAStoreNeverJoinsAsABroker(t *testing.T) {
	p := newPoolWorld(t)
	c := p.connectPool(p.joinPool())
	held := newBroker(t)
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	c.offer(held.poolKeys(t), enrolment, workspace, app)
	held.cert = c.binding().GetCertificate()
	in := *p.world
	in.wsp = core.WorkspaceID(workspace)
	if _, err := in.client(nil).Register(p.ctx, connect.NewRequest(held.registerRequest(t, (&poolWorld{world: &in}).token(t, false)))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a store joins with a broker's token: %v", err)
	}
	if _, err := p.storeTunnel(held, nil); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the store gets in without its permit: %v", err)
	}
}

// Policy takes the assurance that a group requires for that of its brokers. Nobody attested a store, so it is in a group that
// requires nothing.
func TestAStoreGroupRequiresNoAssurance(t *testing.T) {
	p := newPoolWorld(t)
	c := p.connectPool(p.joinPool())
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	p.st.WithWorkspace(p.ctx, core.WorkspaceID(workspace), func(q *store.Queries) error { //nolint:errcheck // below
		for _, name := range []string{"default", "broker-pool"} {
			if _, err := q.BrokerGroupInsert(p.ctx, store.BrokerGroupInsertParams{WorkspaceID: workspace, ID: ids.New(ids.PrefixBrokerGroup), Name: name,
				Labels: []byte(`{}`), RequiredAssurance: "platform-attested", Now: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	})
	k := newBroker(t).poolKeys(t)
	c.offer(k, enrolment, workspace, app)
	group := groupOf(t, c.binding().GetGroupConfig())
	if err := p.st.WithWorkspace(p.ctx, core.WorkspaceID(workspace), func(q *store.Queries) error {
		gs, err := q.BrokerGroupGet(p.ctx, workspace, group)
		if err != nil || len(gs) != 1 || gs[0].RequiredAssurance != "none" {
			t.Errorf("the store's group: %+v %v, want one that requires nothing", gs, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	c.offer(k, enrolment, workspace, app) // again: the same group
	if again := groupOf(t, c.binding().GetGroupConfig()); again != group {
		t.Errorf("group %s, was %s", again, group)
	}
}

// An admin may revoke a workspace's store like any broker. That is final, so nothing may look as if it still worked.
func TestARevokedStoreStaysSo(t *testing.T) {
	p := newPoolWorld(t)
	c := p.connectPool(p.joinPool())
	k := newBroker(t).poolKeys(t)
	workspace, app := p.want(t, true)
	c.wanted(workspace)
	c.offer(k, enrolment, workspace, app)
	c.binding()
	if err := p.st.WithWorkspace(p.ctx, core.WorkspaceID(workspace), func(q *store.Queries) error {
		return q.BrokerRevoke(p.ctx, workspace, k.ID)
	}); err != nil {
		t.Fatal(err)
	}
	c.offer(k, enrolment, workspace, app)
	c.refused(brokerv1.StoreRefusal_CODE_CONFLICT)
	if err := p.hub.WantStore(p.ctx, core.WorkspaceID(workspace), core.BrokerID(p.pool)); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("asked for again: %v, want a conflict", err)
	}
}

// An invitation that nobody used can be taken back by the token's id. A pool can only be revoked.
func TestWithdrawingAnInvitation(t *testing.T) {
	p := newPoolWorld(t)
	token := p.token(t, true)
	tok, _ := tunnelhub.ParseJoinToken(token)
	if err := p.pools().Withdraw(p.ctx, "join_unknown", time.Now()); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("an unknown one: %v", err)
	}
	for range 2 {
		if err := p.pools().Withdraw(p.ctx, tok.ID, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if n := p.logged(brokerpools.EventWithdrawn); n != 1 {
		t.Errorf("%d withdrawals in the log, want 1", n)
	}
	if _, err := p.registerPool(newBroker(t), token); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a pool joins with it: %v", err)
	}

	pool := p.joinPool()
	pools, err := p.pools().List(p.ctx)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(pools, func(b brokerpools.Pool) bool { return b.ID != nil && *b.ID == string(pool.id) })
	if err := p.pools().Withdraw(p.ctx, pools[i].JoinTokenID, time.Now()); kelso.CodeOf(err) != problem.InvalidInput {
		t.Errorf("the token of a pool: %v", err)
	}
	p.connectPool(pool)
}
