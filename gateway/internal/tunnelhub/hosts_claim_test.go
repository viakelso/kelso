package tunnelhub_test

import (
	"crypto/ed25519"
	"crypto/rand"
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

// newHostPoolWorld is a gateway that takes browser hosts and pools.
func newHostPoolWorld(t *testing.T) *poolWorld {
	t.Helper()
	p := newPoolWorld(t)
	p.link = true
	p.start(func(c *tunnelhub.Config) { c.Pools = brokerpools.New(p.idn) })
	return p
}

// hold locks the row of a workspace table with this id until release, as a registration that is under way would.
func (w *world) hold(table, id string) (release func()) {
	w.t.Helper()
	return storetest.HoldWorkspaceRow(w.t, w.db, table, id)
}

// waitFor returns once n statements that name table wait for a lock, one if n is left out.
func (w *world) waitFor(table string, n ...int) {
	w.t.Helper()
	want := 1
	if len(n) != 0 {
		want = n[0]
	}
	for end := time.Now().Add(20 * time.Second); storetest.Waiting(w.t, w.db, table) < want; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			w.t.Fatalf("nothing waits for %s", table)
		}
	}
}

func tokenID(t *testing.T, token string) string {
	t.Helper()
	parsed, ok := tunnelhub.ParseJoinToken(token)
	if !ok {
		t.Fatal("not a join token")
	}
	return parsed.ID
}

// refusedAsPool checks that b's key is no pool's: it doesn't register as one, and neither the Pool nor its renewal takes
// b's certificate.
func (p *poolWorld) refusedAsPool(t *testing.T, b *fakeBroker) {
	t.Helper()
	if _, err := p.registerPool(b, p.token(t, true)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("it registers as a pool: %v", err)
	}
	if pool, err := p.pools().Get(p.ctx, b.id); err != nil || pool != nil {
		t.Errorf("a pool record: %+v, %v", pool, err)
	}
	if len(b.cert) == 0 {
		return
	}
	s := p.poolClient(b).Connect(p.ctx)
	_ = s.Send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Hello{Hello: &brokerv1.PoolHello{PoolId: string(b.id), Version: "1.0.0",
		Protocol: poolwire.Protocol, Run: rand.Text()}}})
	if _, err := s.Receive(); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("its certificate opens the Pool: %v", err)
	}
	if _, err := p.poolClient(b).RenewCertificate(p.ctx, connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: b.csr(t)})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("it renews as a pool: %v", err)
	}
}

// A browser host's key never becomes a pool's, whatever the host's status, and the host it is goes on as it was.
func TestAHostsKeyIsNoPools(t *testing.T) {
	p := newHostPoolWorld(t)
	keys := map[string]*fakeBroker{}
	keys[tunnelhub.HostPending] = newBroker(t)
	if r, err := p.registerHost(keys[tunnelhub.HostPending], p.hostToken(tunnelhub.HostToken{Name: "waits"})); err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING {
		t.Fatalf("a waiting host: %v, %v", r, err)
	}
	for _, status := range []string{tunnelhub.HostActive, tunnelhub.HostPaused, tunnelhub.HostRemoved, tunnelhub.HostGone} {
		b := newBroker(t)
		keys[status] = b
		id := p.enrolHost(b, status)
		var err error
		switch status {
		case tunnelhub.HostPaused:
			_, err = p.hub.PauseHost(p.ctx, p.wsp, id, true, p.owner)
		case tunnelhub.HostRemoved:
			_, err = p.hub.WithdrawHost(p.ctx, p.wsp, id, p.owner)
		case tunnelhub.HostGone:
			_, err = p.hub.GiveUpHost(p.ctx, p.wsp, id, p.owner, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		if h := p.host(id); h.Status != status {
			t.Fatalf("host %s is %s", status, h.Status)
		}
	}
	for status, b := range keys {
		t.Run(status, func(t *testing.T) { p.refusedAsPool(t, b) })
	}
	if _, err := p.in(keys[tunnelhub.HostActive].tlsCert()); err != nil {
		t.Errorf("the active host after its key tried the Pool: %v", err)
	}
}

// A pool's key, waiting or approved, never becomes a browser host's, and its certificate opens nothing of the Link.
func TestAPoolsKeyIsNoHosts(t *testing.T) {
	p := newHostPoolWorld(t)
	waiting := newBroker(t)
	if _, err := p.registerPool(waiting, p.token(t, true)); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*fakeBroker{"waiting": waiting, "approved": p.joinPool()} {
		t.Run(name, func(t *testing.T) {
			if _, err := p.registerHost(b, p.hostToken(tunnelhub.HostToken{Name: name, Local: name, Key: b.id})); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Errorf("it registers as a host: %v", err)
			}
			if len(b.cert) == 0 {
				return
			}
			if _, err := p.in(b.tlsCert()); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Errorf("its certificate on the Link: %v", err)
			}
			if _, err := p.renewHost(b.tlsCert(), b.csr(t)); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Errorf("it renews on the Link: %v", err)
			}
		})
	}
}

// Two registrations of one key in two roles at the same time: the one that claims the key first has it, and the other
// is refused, though each looked before and found the key free. Each case holds the second one's token, so that it has
// looked and waits, while the first registers.
func TestAKeyRegisteredInTwoRolesAtOnce(t *testing.T) {
	t.Run("a broker waits while a host registers", func(t *testing.T) {
		p := newHostPoolWorld(t)
		b := newBroker(t)
		jt, err := p.hub.NewJoinToken(p.ctx, p.wsp, "default", p.owner, time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		req := b.registerRequest(t, jt.Token)
		release := p.hold("broker_join_tokens", tokenID(t, jt.Token))
		done := make(chan error, 1)
		go func() { _, err := p.client(nil).Register(p.ctx, connect.NewRequest(req)); done <- err }()
		p.waitFor("broker_join_tokens")
		id := p.enrolHost(b, "den")
		release()
		if err := <-done; connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("the broker: %v", err)
		}
		p.q(func(q *store.Queries) error {
			if bs, err := q.BrokerGet(p.ctx, string(p.wsp), string(b.id)); err != nil || len(bs) != 0 {
				t.Errorf("a broker record: %v, %v", bs, err)
			}
			return nil
		})
		if got, err := p.in(b.tlsCert()); err != nil || got != id {
			t.Errorf("the host: %q, %v", got, err)
		}
	})
	t.Run("a host waits while a broker registers", func(t *testing.T) {
		p := newHostPoolWorld(t)
		b := newBroker(t)
		tok := p.hostToken(tunnelhub.HostToken{Name: "den", Local: "den", Key: b.id})
		req := b.hostRequest(t, tok)
		release := p.hold("broker_join_tokens", tokenID(t, tok))
		done := make(chan error, 1)
		go func() { _, err := p.client(nil).Register(p.ctx, connect.NewRequest(req)); done <- err }()
		p.waitFor("broker_join_tokens")
		p.join(b)
		release()
		if err := <-done; connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("the host: %v", err)
		}
	})
	t.Run("a pool waits while a host registers", func(t *testing.T) {
		p := newHostPoolWorld(t)
		b := newBroker(t)
		token := p.token(t, true)
		req := b.registerRequest(t, token)
		req.Pool = true
		release := storetest.HoldRow(t, p.db, "broker_pools", "join_token_id", tokenID(t, token))
		done := make(chan error, 1)
		go func() { _, err := p.client(nil).Register(p.ctx, connect.NewRequest(req)); done <- err }()
		p.waitFor("broker_pools")
		id := p.enrolHost(b, "den")
		release()
		if err := <-done; connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("the pool: %v", err)
		}
		if pool, err := p.pools().Get(p.ctx, b.id); err != nil || pool != nil {
			t.Errorf("a pool record: %+v, %v", pool, err)
		}
		if got, err := p.in(b.tlsCert()); err != nil || got != id {
			t.Errorf("the host: %q, %v", got, err)
		}
	})
	t.Run("a host waits while a pool registers", func(t *testing.T) {
		p := newHostPoolWorld(t)
		b := newBroker(t)
		tok := p.hostToken(tunnelhub.HostToken{Name: "den", Local: "den", Key: b.id})
		req := b.hostRequest(t, tok)
		release := p.hold("broker_join_tokens", tokenID(t, tok))
		done := make(chan error, 1)
		go func() { _, err := p.client(nil).Register(p.ctx, connect.NewRequest(req)); done <- err }()
		p.waitFor("broker_join_tokens")
		if _, err := p.registerPool(b, p.token(t, true)); err != nil {
			t.Fatal(err)
		}
		release()
		if err := <-done; connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("the host: %v", err)
		}
		p.q(func(q *store.Queries) error {
			if hs, err := q.BrowserHostByKey(p.ctx, string(p.wsp), string(b.id)); err != nil || len(hs) != 0 {
				t.Errorf("a host record: %v, %v", hs, err)
			}
			return nil
		})
	})
}

// A host's key that its record no longer has stays that host's: it opens nothing, and makes no new host either.
func TestAnOlderKeyOfAHost(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	id := w.enrolHost(b, "den")
	newer := newBroker(t)
	if err := storetest.Exec(t, w.db, `UPDATE browser_hosts SET key_id = $1, identity_pub = $2 WHERE id = $3`,
		string(newer.id), []byte(newer.idKey.Public().(ed25519.PublicKey)), id); err != nil {
		t.Fatal(err)
	}
	if _, err := w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "attic", Local: "attic", Key: b.id})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the older key as a new host: %v", err)
	}
	if _, err := w.in(b.tlsCert()); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the older key on the Link: %v", err)
	}
}

// The approval is of the code that was compared: a host that came with another token since shows another one, and the
// first code doesn't approve it.
func TestApprovingTheComparedCode(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	r, err := w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "office"}))
	if err != nil {
		t.Fatal(err)
	}
	id, compared := r.GetBrowserHostId(), r.GetSas()
	r, err = w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "attic", Owner: core.UserID(w.owner)}))
	if err != nil || r.GetSas() == compared {
		t.Fatalf("with a new token: %v, %v", r, err)
	}
	if _, err := w.hub.ApproveHost(w.ctx, w.wsp, id, compared, w.owner); kelso.CodeOf(err) != problem.InvalidInput {
		t.Errorf("approved with the code before: %v", err)
	}
	if h := w.host(id); h.Status != tunnelhub.HostPending {
		t.Errorf("status %s", h.Status)
	}
	if _, err := w.hub.ApproveHost(w.ctx, w.wsp, id, r.GetSas(), w.owner); err != nil {
		t.Errorf("approved with its code: %v", err)
	}
}

// profile puts a profile on host and returns its id.
func (w *world) profile(host *string, scope string, owner *string) string {
	w.t.Helper()
	id := ids.New(ids.PrefixConnection)
	w.q(func(q *store.Queries) error {
		_, err := q.ConnectionInsert(w.ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: id, Label: "shop " + id,
			Connector: core.ConnectorBrowser, ConnectorMajor: 1, Scope: scope, OwnerUserID: owner, BrowserHostID: host,
			Config: []byte(`{}`), Status: "active", Health: "unknown", Origin: "tunnel", Now: time.Now()})
		return err
	})
	return id
}

// Whose a host is doesn't change while it holds a profile: not with a new token, not in the database, and not while a
// profile is put on it at the same moment.
func TestWhoseAHostIsStaysWhileItHoldsProfiles(t *testing.T) {
	w := newHostWorld(t)
	other := w.member("other")
	owner := string(w.owner)

	shared := newBroker(t)
	den := w.enrolHost(shared, "den")
	w.profile(&den, "shared", nil)
	if _, err := w.registerHost(shared, w.hostToken(tunnelhub.HostToken{Name: "den", Owner: core.UserID(w.owner), Local: "den", Key: shared.id})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("a personal token for a shared host with a profile: %v", err)
	}
	if h := w.host(den); h.Scope != "shared" || h.OwnerUserID != nil {
		t.Errorf("record: %s, %v", h.Scope, h.OwnerUserID)
	}

	personal := newBroker(t)
	r, err := w.registerHost(personal, w.hostToken(tunnelhub.HostToken{Name: "mine", Owner: core.UserID(w.owner), Local: "laptop", Key: personal.id}))
	if err != nil {
		t.Fatal(err)
	}
	mine := r.GetBrowserHostId()
	w.profile(&mine, "personal", &owner)
	if err := storetest.Exec(t, w.db, `UPDATE browser_hosts SET owner_user_id = $1 WHERE id = $2`, other, mine); !store.IsCheckViolation(err) {
		t.Errorf("another owner in the database: %v", err)
	}

	t.Run("a profile is put on it first", func(t *testing.T) {
		empty, spare := w.enrolHostOf(owner, "desk"), w.enrolHostOf(owner, "spare")
		profile := w.profile(&spare, "personal", &owner)
		tx := storetest.Uncommitted(t, w.db, `UPDATE connections SET browser_host_id = $1 WHERE id = $2`, empty, profile)
		done := make(chan error, 1)
		go func() {
			done <- storetest.Exec(t, w.db, `UPDATE browser_hosts SET owner_user_id = $1 WHERE id = $2`, other, empty)
		}()
		w.waitFor("browser_hosts")
		tx.Commit()
		if err := <-done; !store.IsCheckViolation(err) {
			t.Errorf("the change of owner: %v", err)
		}
	})
	t.Run("whose it is changes first", func(t *testing.T) {
		empty, spare := w.enrolHostOf("", "attic"), w.enrolHostOf("", "spare2")
		profile := w.profile(&spare, "shared", nil)
		tx := storetest.Uncommitted(t, w.db, `UPDATE browser_hosts SET scope = 'personal', owner_user_id = $1 WHERE id = $2`, other, empty)
		done := make(chan error, 1)
		go func() {
			done <- storetest.Exec(t, w.db, `UPDATE connections SET browser_host_id = $1 WHERE id = $2`, empty, profile)
		}()
		w.waitFor("connections")
		tx.Commit()
		if err := <-done; !store.IsCheckViolation(err) {
			t.Errorf("the shared profile on the host that became personal: %v", err)
		}
	})
}

// enrolHostOf enrols a new host of owner, or a shared one, and returns its id.
func (w *world) enrolHostOf(owner, name string) string {
	w.t.Helper()
	b := newBroker(w.t)
	r, err := w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: name, Owner: core.UserID(owner), Local: name, Key: b.id}))
	if err != nil {
		w.t.Fatal(err)
	}
	return r.GetBrowserHostId()
}

// An active host whose answer was lost takes a new token: a local one gives it its certificate at once, any other puts
// it back to wait for its new code. Its record stays the same.
func TestAnActiveHostWithANewToken(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	first := w.hostToken(tunnelhub.HostToken{Name: "den", Local: "den", Key: b.id})
	r, err := w.registerHost(b, first)
	if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		t.Fatalf("%v, %v", r, err)
	}
	id := r.GetBrowserHostId()
	b.cert = nil // the answer never came
	if _, err := w.registerHost(b, first); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the used token again: %v", err)
	}
	r, err = w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "den", Local: "den", Key: b.id}))
	if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE || r.GetBrowserHostId() != id || len(r.GetCertificate()) == 0 {
		t.Fatalf("with a new local token: %v, %v", r, err)
	}
	if got, err := w.in(b.tlsCert()); err != nil || got != id {
		t.Errorf("the Link lets in %q, %v", got, err)
	}
	r, err = w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "den"}))
	if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING || r.GetBrowserHostId() != id || len(r.GetCertificate()) != 0 {
		t.Fatalf("with a token to paste: %v, %v", r, err)
	}
	if h := w.host(id); h.Status != tunnelhub.HostPending || h.Sas != r.GetSas() {
		t.Errorf("record: %s, code %q", h.Status, h.Sas)
	}
}

// Of two registrations that come for the certificate with one token at the same time, one gets it. The first waits
// for the host's row, which a registration locks before it checks the host, and the second for the token's.
func TestATokenGivesOneCertificate(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	tok := w.hostToken(tunnelhub.HostToken{Name: "den"})
	r, err := w.registerHost(b, tok)
	if err != nil {
		t.Fatal(err)
	}
	id := r.GetBrowserHostId()
	if _, err := w.hub.ApproveHost(w.ctx, w.wsp, id, r.GetSas(), w.owner); err != nil {
		t.Fatal(err)
	}
	req := b.hostRequest(t, tok)
	release := w.hold("browser_hosts", id)
	type answer struct {
		r   *brokerv1.RegisterResult
		err error
	}
	answers := make(chan answer, 2)
	for range 2 {
		go func() {
			r, err := w.client(nil).Register(w.ctx, connect.NewRequest(req))
			if err != nil {
				answers <- answer{nil, err}
				return
			}
			answers <- answer{r.Msg, nil}
		}()
	}
	w.waitFor("browser_hosts")
	w.waitFor("broker_join_tokens")
	release()
	certs := 0
	for range 2 {
		a := <-answers
		switch {
		case a.err == nil && len(a.r.GetCertificate()) != 0:
			certs++
		case a.err != nil && connect.CodeOf(a.err) != connect.CodePermissionDenied:
			t.Errorf("the other one: %v", a.err)
		}
	}
	if certs != 1 {
		t.Errorf("%d certificates", certs)
	}
}

// A registration with a token of the other kind is refused before the key is claimed: the right one with the same
// token works after it.
func TestAWrongTokenClaimsNothing(t *testing.T) {
	t.Run("a host's token as a broker", func(t *testing.T) {
		w := newHostWorld(t)
		b := newBroker(t)
		tok := w.hostToken(tunnelhub.HostToken{Name: "den", Local: "den", Key: b.id})
		if _, err := w.client(nil).Register(w.ctx, connect.NewRequest(b.registerRequest(t, tok))); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("as a broker: %v", err)
		}
		if role, ok := storetest.KeyRoles(t, w.db)[string(b.id)]; ok {
			t.Errorf("the key is claimed as a %s", role)
		}
		if r, err := w.registerHost(b, tok); err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
			t.Errorf("as a host after that: %v, %v", r, err)
		}
	})
	t.Run("a broker's token as a host", func(t *testing.T) {
		w := newHostWorld(t)
		b := newBroker(t)
		jt, err := w.hub.NewJoinToken(w.ctx, w.wsp, "default", w.owner, time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.registerHost(b, jt.Token); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("as a host: %v", err)
		}
		if role, ok := storetest.KeyRoles(t, w.db)[string(b.id)]; ok {
			t.Errorf("the key is claimed as a %s", role)
		}
		if r, err := w.client(nil).Register(w.ctx, connect.NewRequest(b.registerRequest(t, jt.Token))); err != nil || r.Msg.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING {
			t.Errorf("as a broker after that: %v, %v", r, err)
		}
	})
}

// A token that is bound to a key, or made for one, claims no other key, however many try.
func TestATokenOfAnotherKeyClaimsNothing(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	bound := w.hostToken(tunnelhub.HostToken{Name: "office"})
	if _, err := w.registerHost(b, bound); err != nil {
		t.Fatal(err)
	}
	other := newBroker(t)
	local := w.hostToken(tunnelhub.HostToken{Name: "den", Local: "den", Key: other.id})
	var strangers []*fakeBroker
	for range 3 {
		s := newBroker(t)
		strangers = append(strangers, s)
		for _, tok := range []string{bound, local} {
			if _, err := w.registerHost(s, tok); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Errorf("a stranger's key: %v", err)
			}
		}
	}
	roles := storetest.KeyRoles(t, w.db)
	for _, s := range strangers {
		if role, ok := roles[string(s.id)]; ok {
			t.Errorf("a stranger's key is claimed as a %s", role)
		}
	}
	if len(roles) != 1 || roles[string(b.id)] != store.KeyBrowserHost {
		t.Errorf("claims %v", roles)
	}
}

// Two keys that come at once with one token: one binds it and is claimed, the other is refused and isn't.
func TestTwoKeysWithOneTokenAtOnce(t *testing.T) {
	w := newHostWorld(t)
	tok := w.hostToken(tunnelhub.HostToken{Name: "office"})
	keys := []*fakeBroker{newBroker(t), newBroker(t)}
	release := w.hold("broker_join_tokens", tokenID(t, tok))
	done := make(chan error, 2)
	for _, b := range keys {
		req := b.hostRequest(t, tok)
		go func() { _, err := w.client(nil).Register(w.ctx, connect.NewRequest(req)); done <- err }()
	}
	w.waitFor("broker_join_tokens", 2)
	release()
	refused := 0
	for range keys {
		switch err := <-done; {
		case connect.CodeOf(err) == connect.CodePermissionDenied:
			refused++
		case err != nil:
			t.Error(err)
		}
	}
	if roles := storetest.KeyRoles(t, w.db); refused != 1 || len(roles) != 1 {
		t.Errorf("%d refused, claims %v", refused, roles)
	}
}

// A local token refused because its name is taken stays bound to its key, with no record that waits. After its ten
// minutes it lets that key in no more, also once the name is free.
func TestARefusedLocalTokenEndsOnTime(t *testing.T) {
	clock := fakes.NewClock(time.Now())
	w := newHostWorld(t, func(c *tunnelhub.Config) { c.Clock = clock })
	first := w.enrolHostOf("", "den")
	b := newBroker(t)
	tok := w.hostToken(tunnelhub.HostToken{Name: "den", Local: "den", Key: b.id})
	if _, err := w.registerHost(b, tok); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("with the name taken: %v", err)
	}
	clock.Advance(tunnelhub.MaxHostTokenTTL + time.Second)
	if _, err := w.hub.GiveUpHost(w.ctx, w.wsp, first, w.owner, nil); err != nil {
		t.Fatal(err)
	}
	if r, err := w.registerHost(b, tok); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the token after its end: %s, %v", r.GetStatus(), err)
	}
}
