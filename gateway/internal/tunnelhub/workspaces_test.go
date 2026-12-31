package tunnelhub_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/passkey"
	"viakelso.com/kelso/pkg/passkey/passkeytest"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// fastRecheck makes a session's admission checks frequent enough to wait for.
func fastRecheck(c *tunnelhub.Config) { c.Recheck = 20 * time.Millisecond }

// sql runs a statement as the database owner: what another process, or a damaged row, would leave.
func (w *world) sql(q string, args ...any) { w.t.Helper(); team.New(w.t, w.db).Exec(q, args...) }

func (w *world) locators() string { return team.New(w.t, w.db).Ident("credential_locators") }

// relocate makes a locator name another workspace. The database lets no row move, so it is a new one.
func (w *world) relocate(kind, id string, to core.WorkspaceID) {
	w.t.Helper()
	w.sql(`DELETE FROM `+w.locators()+` WHERE kind = $1 AND public_id = $2`, kind, id)
	w.sql(`INSERT INTO `+w.locators()+` (kind, public_id, workspace_id) VALUES ($1, $2, $3)`, kind, id, string(to))
}

func (w *world) ca() *x509.Certificate {
	w.t.Helper()
	ca, err := w.hub.CA(w.ctx, w.wsp)
	if err != nil {
		w.t.Fatal(err)
	}
	return ca
}

// removeCA deletes the workspace's CA on both sides.
func (w *world) removeCA() {
	w.t.Helper()
	w.sql(`DELETE FROM `+w.locators()+` WHERE kind = 'broker_ca' AND workspace_id = $1`, string(w.wsp))
	w.sql(`DELETE FROM broker_cas WHERE workspace_id = $1`, string(w.wsp))
}

// dial completes a TLS handshake with the certificate, or without one, and reads what the server sends first: in TLS 1.3
// a refusal arrives only then.
func (w *world) dial(cert *tls.Certificate, cache tls.ClientSessionCache) (resumed bool, err error) {
	w.t.Helper()
	cfg := w.srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.NextProtos, cfg.ClientSessionCache, cfg.ServerName = []string{"h2"}, cache, "example.com"
	if cert != nil {
		present(cfg, cert)
	}
	c, err := (&tls.Dialer{Config: cfg}).DialContext(w.ctx, "tcp", w.srv.Listener.Addr().String())
	if err != nil {
		return false, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err = c.Read(make([]byte, 64))
	return c.(*tls.Conn).ConnectionState().DidResume, err
}

// forge signs a broker certificate with a CA of the test's own, which copies ca's key id. edit changes the certificate.
func forge(t *testing.T, b *fakeBroker, keyID []byte, edit func(*x509.Certificate)) *tls.Certificate {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "forged"}, SubjectKeyId: keyID,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	if ca, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: string(b.id)},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if edit != nil {
		edit(leaf)
	}
	if der, err = x509.CreateCertificate(rand.Reader, leaf, ca, b.idKey.Public(), priv); err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: b.idKey}
}

// One broker identity in two workspaces has a session in each: neither replaces, lists or ends the other's. The second
// workspace's CA is made while the server runs, and its broker gets that workspace's approvers.
func TestSessionsOfTwoWorkspacesAreApart(t *testing.T) {
	w := newWorld(t)
	o := w.second()
	key := passkeytest.New(t, passkey.AlgES256, "gw.test", "https://gw.test")
	owner := map[core.WorkspaceID]string{w.wsp: string(w.owner), o.wsp: string(o.owner)}
	w.hub.SetApprovers(func(_ context.Context, wsp core.WorkspaceID) (brokerlocal.ApproverSet, error) {
		return brokerlocal.ApproverSet{V: 1, RPID: "gw.test", Origin: "https://gw.test", Approvers: []brokerlocal.Approver{
			{User: owner[wsp], Cred: key.CredentialID(), Key: key.COSEKey()}}}, nil
	})
	inA := newBroker(t)
	inB := *inA
	w.join(inA)
	o.join(&inB)
	a, b := w.hello(inA), o.hello(&inB)
	for _, s := range []struct {
		wsp core.WorkspaceID
		stream
	}{{w.wsp, a}, {o.wsp, b}} {
		f, err := s.Receive()
		if err != nil || !strings.Contains(string(f.GetWelcome().GetApprovers()), owner[s.wsp]) {
			t.Fatalf("%s: welcome %v %v", s.wsp, f, err)
		}
	}
	both := func() bool {
		return slices.Equal(w.hub.Connected(w.wsp), []core.BrokerID{inA.id}) && slices.Equal(w.hub.Connected(o.wsp), []core.BrokerID{inA.id})
	}
	eventually(t, 10*time.Second, both)
	w.hub.Disconnect(w.wsp, inA.id)
	_ = ends(t, a, 10*time.Second)
	w.gone()
	if len(w.hub.Connected(o.wsp)) != 1 {
		t.Fatal("ending A's session ended B's")
	}
	if _, ok := w.hub.Management(w.wsp, inA.id); ok {
		t.Fatal("B's session answers for A")
	}
}

// A join token registers a broker in its own workspace only. One whose locator is gone or names another workspace is
// refused as an unknown one is, and stays usable where it belongs.
func TestJoinTokenOfAnotherWorkspace(t *testing.T) {
	w := newWorld(t)
	o := w.second()
	b := newBroker(t)
	jt, err := w.hub.NewJoinToken(w.ctx, o.wsp, "default", o.owner, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c := w.client(nil)
	register := func(token string) error {
		_, err := c.Register(w.ctx, connect.NewRequest(b.registerRequest(t, token)))
		return err
	}
	rows := func(wsp core.WorkspaceID) int64 {
		return team.New(t, w.db).Scalar(`SELECT count(*) FROM brokers WHERE workspace_id = $1`, string(wsp)).(int64)
	}
	unknown := register(jt.Token + "0")
	if connect.CodeOf(unknown) != connect.CodePermissionDenied {
		t.Fatalf("wrong secret: %v", unknown)
	}
	move := func(to core.WorkspaceID) { w.relocate("join_token", jt.ID, to) }
	move(w.wsp)
	if err := register(jt.Token); err == nil || err.Error() != unknown.Error() {
		t.Fatalf("B's token looked up in A: %v, want %v", err, unknown)
	}
	if rows(w.wsp) != 0 || rows(o.wsp) != 0 {
		t.Fatal("a refused token registered a broker")
	}
	move(o.wsp)
	if err := register(jt.Token); err != nil {
		t.Fatalf("B's token in B: %v", err)
	}
	if rows(w.wsp) != 0 || rows(o.wsp) != 1 {
		t.Fatalf("brokers: A %d, B %d", rows(w.wsp), rows(o.wsp))
	}
	w.sql(`DELETE FROM `+w.locators()+` WHERE kind = 'join_token' AND public_id = $1`, jt.ID)
	if err := register(jt.Token); err == nil || err.Error() != unknown.Error() {
		t.Fatalf("a token without a locator: %v, want %v", err, unknown)
	}
}

// A certificate of A's CA is A's, whatever the request says: B's broker id in the Hello, B's workspace in a header, or a
// broker that is active in B only.
func TestCertificateOfAnotherWorkspace(t *testing.T) {
	w := newWorld(t)
	o := w.second()
	inA, inB := newBroker(t), newBroker(t)
	w.join(inA)
	o.join(inB)

	s := w.client(inA.tlsCert()).Connect(w.ctx)
	t.Cleanup(func() { _ = s.CloseRequest(); _ = s.CloseResponse() })
	s.RequestHeader().Set("Kelso-Workspace", string(o.wsp))
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{
		BrokerId: string(inB.id), Version: "1.0.0", ProtocolVersions: []uint32{1}, Run: "start", MaxInflight: 8}}}); err != nil {
		t.Fatal(err)
	}
	if err := ends(t, s, 10*time.Second); connect.CodeOf(err) == connect.CodeCanceled {
		t.Fatalf("A's certificate with B's broker id: %v", err)
	}
	if n := len(w.hub.Connected(w.wsp)) + len(w.hub.Connected(o.wsp)); n != 0 {
		t.Fatalf("%d sessions", n)
	}

	req := connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: inA.csr(t)})
	req.Header().Set("Kelso-Workspace", string(o.wsp))
	r, err := w.client(inA.tlsCert()).RenewCertificate(w.ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(r.Msg.GetCertificate())
	if err != nil || leaf.CheckSignatureFrom(w.ca()) != nil || leaf.CheckSignatureFrom(o.ca()) == nil {
		t.Fatalf("A's broker renewed at another CA: %v", err)
	}

	// The same identity joined both and is revoked in A.
	twice := newBroker(t)
	again := *twice
	w.join(twice)
	o.join(&again)
	w.q(func(q *store.Queries) error { return q.BrokerRevoke(w.ctx, string(w.wsp), string(twice.id)) })
	if _, err := w.client(twice.tlsCert()).RenewCertificate(w.ctx,
		connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: twice.csr(t)})); connect.CodeOf(err) != connect.CodePermissionDenied &&
		connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("A's certificate of a broker active in B only: %v", err)
	}
	if err := ends(t, w.hello(twice), 10*time.Second); err == nil {
		t.Fatal("it got a session")
	}
	if n := len(w.hub.Connected(o.wsp)); n != 0 {
		t.Fatalf("it got %d sessions in B", n)
	}
	o.session(&again)
}

// lookups counts what a handshake asks of the store, and can fail it or hold it up.
type lookups struct {
	tunnelhub.Locators
	n    atomic.Int64
	fail atomic.Bool
	hold atomic.Pointer[func(id string) bool] // the lookups that wait until their time is up
	held atomic.Int64                         // how many do now
	most atomic.Int64                         // and did at once
}

func (l *lookups) use(c *tunnelhub.Config) { l.Locators, c.Locators = c.Locators, l }

func (l *lookups) Locate(ctx context.Context, kind store.LocatorKind, id string) (ids.WorkspaceID, error) {
	l.n.Add(1)
	if l.fail.Load() {
		return "", errors.New("store unavailable")
	}
	if hold := l.hold.Load(); hold != nil && (*hold)(id) {
		if n := l.held.Add(1); n > l.most.Load() {
			l.most.Store(n)
		}
		defer l.held.Add(-1)
		<-ctx.Done()
		return "", ctx.Err()
	}
	return l.Locators.Locate(ctx, kind, id)
}

// The handshake refuses every certificate that isn't a broker's of a registered CA, with one and the same alert, and a
// stranger's costs at most one lookup. Without a certificate it goes on, but only to join.
func TestHandshakeRefusals(t *testing.T) {
	var l lookups
	var txs atomic.Int64
	w := newWorld(t, l.use, func(c *tunnelhub.Config) {
		tx := c.Tx
		c.Tx = func(ctx context.Context, wsp core.WorkspaceID, fn func(*store.Queries) error) error {
			txs.Add(1)
			return tx(ctx, wsp, fn)
		}
	})
	o := w.second()
	b, gone := newBroker(t), newBroker(t)
	w.join(b)
	o.join(gone)
	if _, err := w.dial(b.tlsCert(), nil); err != nil {
		t.Fatalf("a broker's certificate: %v", err)
	}
	if _, err := w.dial(gone.tlsCert(), nil); err != nil {
		t.Fatalf("the other workspace's: %v", err)
	}
	removed := o.ca().SubjectKeyId
	o.removeCA()
	keyID := w.ca().SubjectKeyId
	stranger := []byte(strings.Repeat("s", 20))
	long := b.tlsCert()
	long.Certificate = append(long.Certificate, w.ca().Raw, w.ca().Raw)
	for _, c := range []struct {
		name         string
		cert         *tls.Certificate
		lookups, txs int64 // at most
	}{
		{"the key id of a real CA, another signature", forge(t, b, keyID, nil), 0, 0},
		{"an unknown CA", forge(t, b, stranger, nil), 1, 0},
		{"a removed CA", gone.tlsCert(), 1, 0},
		{"a removed CA, another signature", forge(t, b, removed, nil), 1, 0},
		{"an oversized key id", forge(t, b, []byte(strings.Repeat("s", 4000)), nil), 0, 0},
		{"another broker's name", forge(t, b, stranger, func(c *x509.Certificate) { c.Subject.CommonName = string(gone.id) }), 0, 0},
		{"no broker's name", forge(t, b, stranger, func(c *x509.Certificate) { c.Subject.CommonName = "admin" }), 0, 0},
		{"a long chain", long, 0, 0},
		{"a large certificate", forge(t, b, stranger, func(c *x509.Certificate) { c.DNSNames = []string{strings.Repeat("a", 9000)} }), 0, 0},
	} {
		l.n.Store(0)
		txs.Store(0)
		_, err := w.dial(c.cert, nil)
		if err == nil || !strings.HasSuffix(err.Error(), "remote error: tls: bad certificate") {
			t.Errorf("%s: %v", c.name, err)
		}
		if n, x := l.n.Load(), txs.Load(); n > c.lookups || x > c.txs {
			t.Errorf("%s: %d lookups and %d transactions", c.name, n, x)
		}
	}
	if _, err := w.dial(nil, nil); err != nil {
		t.Fatalf("no certificate: %v", err)
	}
	c := w.client(nil)
	if _, err := c.RenewCertificate(w.ctx, connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: b.csr(t)})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("renewal without a certificate: %v", err)
	}
	s := c.Connect(w.ctx)
	_ = s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{BrokerId: string(b.id),
		Version: "1.0.0", ProtocolVersions: []uint32{1}, Run: "start"}}})
	if err := ends(t, s, 10*time.Second); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a session without a certificate: %v", err)
	}
}

// A certificate must be in date, also when the right CA signed it. The handshake doesn't know what is asked for, and an
// expired certificate still renews itself (TestABrokerComesBackAfterItsCertificateExpired), so the session refuses it.
func TestCertificateOutOfDate(t *testing.T) {
	clock := &movable{}
	w := newWorld(t, func(c *tunnelhub.Config) { c.Clock = clock })
	b := newBroker(t)
	w.join(b)
	if _, err := w.dial(b.tlsCert(), nil); err != nil {
		t.Fatal(err)
	}
	clock.add(tunnelhub.CertLife + time.Minute)
	if err := ends(t, w.hello(b), 10*time.Second); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a session with an expired certificate: %v", err)
	}
}

type movable struct{ d atomic.Int64 }

func (m *movable) add(d time.Duration) { m.d.Add(int64(d)) }
func (m *movable) Now() time.Time      { return time.Now().Add(time.Duration(m.d.Load())) }

// A resumed TLS session sends no certificate again; its broker is verified all the same.
func TestResumedHandshakeIsVerified(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	cache := tls.NewLRUClientSessionCache(1)
	if _, err := w.dial(b.tlsCert(), cache); err != nil {
		t.Fatal(err)
	}
	if resumed, err := w.dial(b.tlsCert(), cache); err != nil || !resumed {
		t.Fatalf("resumed %v, %v", resumed, err)
	}
	w.removeCA()
	if _, err := w.dial(b.tlsCert(), cache); err == nil {
		t.Fatal("a resumed session outlived its CA")
	}
}

// Removing a CA, on either side, ends its sessions, and refuses its brokers on a connection they already have. The
// other workspace's go on. The next CA of the workspace works at once, and the old certificates stay refused.
func TestRemovedCAEndsItsSessions(t *testing.T) {
	for name, remove := range map[string]func(o *world){
		"record": func(o *world) { o.sql(`DELETE FROM broker_cas WHERE workspace_id = $1`, string(o.wsp)) },
		"registration": func(o *world) {
			o.sql(`DELETE FROM `+o.locators()+` WHERE kind = 'broker_ca' AND workspace_id = $1`, string(o.wsp))
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, fastRecheck)
			o := w.second()
			inA, inB := newBroker(t), newBroker(t)
			w.join(inA)
			o.join(inB)
			w.session(inA)
			s := o.session(inB)
			c := o.client(inB.tlsCert())
			renew := func(c brokerv1connect.TunnelClient) error {
				_, err := c.RenewCertificate(w.ctx, connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: inB.csr(t)}))
				return err
			}
			if err := renew(c); err != nil {
				t.Fatal(err)
			}
			remove(o)
			if err := ends(t, s, 10*time.Second); connect.CodeOf(err) != connect.CodeUnauthenticated {
				t.Fatalf("ended with %v", err)
			}
			o.gone()
			if err := renew(c); connect.CodeOf(err) != connect.CodeUnauthenticated {
				t.Fatalf("renewal on an open connection: %v", err)
			}
			if len(w.hub.Connected(w.wsp)) != 1 {
				t.Fatal("the other workspace's session ended")
			}
			o.removeCA()
			again := newBroker(t)
			o.join(again)
			o.session(again)
			if _, err := o.dial(inB.tlsCert(), nil); err == nil {
				t.Fatal("the removed CA's certificate was accepted")
			}
		})
	}
}

// admitted waits until the first check of b's session is over. The session is in the hub before that check, and a store
// that fails then ends it; frames are read only after it.
func (w *world) admitted(b *fakeBroker, s *connect.BidiStreamForClient[brokerv1.BrokerFrame, brokerv1.GatewayFrame]) {
	w.t.Helper()
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
		ManagementMode: "local"}}}); err != nil {
		w.t.Fatal(err)
	}
	eventually(w.t, 10*time.Second, func() bool { m, _ := w.hub.Management(w.wsp, b.id); return m.Mode == "local" })
}

// What a broker reports of its mode is what the gateway goes by, and it changes with the next report.
func TestReportedInstallMode(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	for _, mode := range []appuse.Mode{appuse.Hosted, appuse.Standalone} {
		if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
			InstallMode: string(mode)}}}); err != nil {
			t.Fatal(err)
		}
		eventually(t, 10*time.Second, func() bool { return w.hub.InstallMode(w.wsp, b.id) == mode })
	}
}

// A store that can't be read ends no session: the next check that can be made decides.
func TestStoreFailureKeepsSessions(t *testing.T) {
	var l lookups
	w := newWorld(t, fastRecheck, l.use)
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	w.admitted(b, s)
	l.fail.Store(true)
	from := l.n.Load()
	eventually(t, 10*time.Second, func() bool { return l.n.Load() >= from+3 })
	if len(w.hub.Connected(w.wsp)) != 1 {
		t.Fatal("a store failure ended the session")
	}
	w.removeCA()
	l.fail.Store(false)
	if err := ends(t, s, 10*time.Second); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("ended with %v", err)
	}
}

// A store that can't be read doesn't hold up what a session does, and ends the session once its admission couldn't be
// confirmed for RecheckLimit, even when the store never answers.
func TestUnconfirmedSessionEnds(t *testing.T) {
	var l lookups
	w := newWorld(t, fastRecheck, l.use, func(c *tunnelhub.Config) { c.RecheckLimit = 3 * time.Second })
	b := newBroker(t)
	w.join(b)
	s := w.session(b)
	w.admitted(b, s)
	hold := func(string) bool { return true }
	l.hold.Store(&hold)
	eventually(t, 10*time.Second, func() bool { return l.held.Load() > 0 })
	from := time.Now()
	ctx, cancel := context.WithTimeout(w.ctx, 20*time.Second)
	defer cancel()
	go func() {
		_, _ = w.hub.Execute(ctx, core.ExecRequest{Workspace: w.wsp, Broker: b.id, Exec: &brokerv1.ExecRequest{ExecId: "now"}})
	}()
	if f, err := s.Receive(); err != nil || f.GetExec().GetExecId() != "now" || time.Since(from) > 2*time.Second {
		t.Fatalf("an execution while the check waits: %v %v after %v", f, err, time.Since(from))
	}
	if err := ends(t, s, 10*time.Second); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("ended with %v", err)
	}
	w.gone()
}

// A broker that doesn't read its frames can't keep its session past its admission: the session ends while a frame still
// waits to be written.
func TestRemovedCAEndsASessionThatDoesntRead(t *testing.T) {
	w := newWorld(t, fastRecheck, func(c *tunnelhub.Config) { c.SendTimeout = 10 * time.Minute })
	b := newBroker(t)
	w.join(b)
	s := w.hello(b)
	if _, err := s.Receive(); err != nil { // the Welcome; nothing after it
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, func() bool { return len(w.hub.Connected(w.wsp)) == 1 })
	body := make([]byte, tunnelwire.DefaultMaxRequest)
	_, _ = rand.Read(body) // frames are compressed: random bytes fill the window
	done := make(chan *brokerv1.ExecResult, 1)
	go func() {
		r, _ := w.hub.Execute(w.ctx, core.ExecRequest{Workspace: w.wsp, Broker: b.id,
			Exec: &brokerv1.ExecRequest{ExecId: "big", Action: &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{
				Method: "POST", Url: "https://api.github.com/x", BodySize: tunnelwire.DefaultMaxRequest}}}, Body: body})
		done <- r.Result
	}()
	time.Sleep(500 * time.Millisecond) // the window is full
	w.removeCA()
	w.gone()
	if r := <-done; r.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME {
		t.Fatalf("the execution: %v", r)
	}
}

// Strangers with made-up certificates, more than may wait, take one lookup at a time, and nobody else's place: brokers of
// known CAs behind the same address connect meanwhile, also right after a restart.
func TestStrangersDontShutOutBrokers(t *testing.T) {
	var l lookups
	w := newWorld(t)
	o := w.second()
	a, b := newBroker(t), newBroker(t)
	w.join(a)
	o.join(b)
	real := map[string]bool{hex.EncodeToString(w.ca().SubjectKeyId): true, hex.EncodeToString(o.ca().SubjectKeyId): true}
	hold := func(id string) bool { return !real[id] }
	l.hold.Store(&hold)
	w.start(l.use)
	o.hub, o.srv = w.hub, w.srv

	const strangers, wait = 100, 65 // 64 in line and the one that runs
	refused := make(chan error, strangers)
	for i := range strangers {
		cert := forge(t, a, []byte(strings.Repeat("s", 19)+string(rune(i))), nil)
		go func() {
			_, err := w.dial(cert, nil)
			refused <- err
		}()
	}
	eventually(t, 10*time.Second, func() bool { return len(refused) >= strangers-wait && l.held.Load() == 1 })
	from := time.Now()
	w.session(a)
	o.session(b)
	if d := time.Since(from); d > 3*time.Second {
		t.Fatalf("the brokers waited %v", d)
	}
	if n := l.most.Load(); n != 1 {
		t.Fatalf("%d lookups of strangers at once", n)
	}
	for range strangers {
		if err := <-refused; err == nil || !strings.HasSuffix(err.Error(), "remote error: tls: bad certificate") {
			t.Fatalf("a stranger: %v", err)
		}
	}
}

// Made-up join tokens wait in the same line, and their brokers get no more places than the certificates.
func TestStrangersJoinTokensWaitInLine(t *testing.T) {
	var l lookups
	w := newWorld(t, l.use)
	b := newBroker(t)
	w.join(b)
	hold := func(id string) bool { return strings.HasPrefix(id, "join_") }
	l.hold.Store(&hold)
	const strangers = 80
	req := newBroker(t)
	refused := make(chan error, strangers)
	for range strangers {
		token := "kelso_join_" + strings.TrimPrefix(ids.New(ids.PrefixJoinToken), "join_") + "_x"
		go func() {
			_, err := w.client(nil).Register(w.ctx, connect.NewRequest(req.registerRequest(t, token)))
			refused <- err
		}()
	}
	eventually(t, 10*time.Second, func() bool { return len(refused) >= strangers-65 && l.held.Load() == 1 })
	from := time.Now()
	w.session(b)
	if d := time.Since(from); d > 3*time.Second {
		t.Fatalf("a known broker waited %v", d)
	}
	for range strangers {
		if err := <-refused; connect.CodeOf(err) != connect.CodeUnavailable {
			t.Fatalf("a stranger: %v", err)
		}
	}
	if n := l.most.Load(); n != 1 {
		t.Fatalf("%d lookups of join tokens at once", n)
	}
}

// A store that answers again before the limit keeps the session, also when only the last check before it can succeed.
func TestStoreBackBeforeTheLimitKeepsTheSession(t *testing.T) {
	var l lookups
	w := newWorld(t, l.use, func(c *tunnelhub.Config) { c.Recheck, c.RecheckLimit = 2*time.Second, 4*time.Second })
	b := newBroker(t)
	w.join(b)
	w.admitted(b, w.session(b))
	l.fail.Store(true)
	n := l.n.Load()
	eventually(t, 10*time.Second, func() bool { return l.n.Load() > n }) // the check at 2 s; the next one would be at 4 s
	l.fail.Store(false)
	time.Sleep(4 * time.Second)
	if len(w.hub.Connected(w.wsp)) != 1 {
		t.Fatal("the session ended although the store was back in time")
	}
}

// together holds lookups of join tokens without a locator until two callers have found none.
type together struct {
	tunnelhub.Locators
	n    atomic.Int64
	both chan struct{}
}

func (b *together) Locate(ctx context.Context, kind store.LocatorKind, id string) (ids.WorkspaceID, error) {
	wsp, err := b.Locators.Locate(ctx, kind, id)
	if kind == store.LocatorJoinToken && errors.Is(err, store.ErrNoLocator) {
		if b.n.Add(1) == 2 {
			close(b.both)
		}
		select {
		case <-b.both:
		case <-ctx.Done():
		}
	}
	return wsp, err
}

// Two gateways that start at once on an installation with join tokens from before locators both start.
func TestTwoStartsAtOnce(t *testing.T) {
	w := newWorld(t)
	jt, err := w.hub.NewJoinToken(w.ctx, w.wsp, "default", w.owner, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	w.sql(`DELETE FROM ` + w.locators() + ` WHERE kind = 'join_token'`)
	b := &together{Locators: w.idn, both: make(chan struct{})}
	started := make(chan error, 2)
	for range 2 {
		h, err := tunnelhub.New(tunnelhub.Config{Tx: w.st.WithWorkspace, Locators: b, Data: w.km, Grant: w.km, GID: w.gid})
		if err != nil {
			t.Fatal(err)
		}
		go func() { started <- h.Prepare(w.ctx, w.wsp) }()
	}
	for range 2 {
		if err := <-started; err != nil {
			t.Fatalf("a start: %v", err)
		}
	}
	if wsp, err := w.idn.Locate(w.ctx, store.LocatorJoinToken, jt.ID); err != nil || wsp != w.wsp {
		t.Fatalf("the token's workspace: %v %v", wsp, err)
	}
}

// A broker that waits for its approval while the gateway is updated from a version without locators joins afterwards,
// although its token has expired since: a bound token lives until the approval.
func TestUpdateInTheMiddleOfAJoin(t *testing.T) {
	w := newWorld(t)
	token := func() tunnelhub.IssuedJoinToken {
		t.Helper()
		jt, err := w.hub.NewJoinToken(w.ctx, w.wsp, "default", w.owner, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return jt
	}
	waiting, unused, expired := token(), token(), token()
	b := newBroker(t)
	register := func(b *fakeBroker, token string) (brokerv1.RegisterResult_Status, error) {
		r, err := w.client(nil).Register(w.ctx, connect.NewRequest(b.registerRequest(t, token)))
		if err != nil {
			return 0, err
		}
		return r.Msg.GetStatus(), nil
	}
	if _, err := register(b, waiting.Token); err != nil {
		t.Fatal(err)
	}
	w.sql(`UPDATE broker_join_tokens SET expires_at = now() - interval '3 days' WHERE id IN ($1, $2)`, waiting.ID, expired.ID)
	w.sql(`DELETE FROM ` + w.locators() + ` WHERE kind = 'join_token'`)
	w.start()
	if _, err := w.idn.SweepLocators(w.ctx, time.Now()); err != nil { // before the broker asks again
		t.Fatal(err)
	}
	if st, err := register(b, waiting.Token); err != nil || st != brokerv1.RegisterResult_STATUS_PENDING {
		t.Fatalf("after the update: %v %v", st, err)
	}
	w.q(func(q *store.Queries) error {
		return q.BrokerApprove(w.ctx, "usr_test", time.Now(), string(w.wsp), string(b.id))
	})
	w.start() // a second start finds the locators there
	if st, err := register(b, waiting.Token); err != nil || st != brokerv1.RegisterResult_STATUS_ACTIVE {
		t.Fatalf("approved: %v %v", st, err)
	}
	if _, err := register(newBroker(t), unused.Token); err != nil {
		t.Fatalf("a token nobody used yet: %v", err)
	}
	if _, err := register(newBroker(t), expired.Token); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("an expired token: %v", err)
	}
}

// A renewal whose CA is removed after the certificate was checked is refused. It must not sign with the workspace's next
// CA, nor make one: the removal would then not lock the broker out.
func TestRenewalWhileItsCAIsRemoved(t *testing.T) {
	var left atomic.Int64
	var remove func()
	w := newWorld(t, func(c *tunnelhub.Config) {
		tx := c.Tx
		c.Tx = func(ctx context.Context, wsp core.WorkspaceID, fn func(*store.Queries) error) error {
			if left.Add(-1) == 0 {
				remove()
			}
			return tx(ctx, wsp, fn)
		}
	})
	for name, f := range map[string]func(){"gone": w.removeCA, "replaced": func() {
		w.removeCA()
		h, err := tunnelhub.New(tunnelhub.Config{Tx: w.st.WithWorkspace, Locators: w.idn, Data: w.km, Grant: w.km, GID: w.gid})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.CA(w.ctx, w.wsp); err != nil {
			t.Fatal(err)
		}
	}} {
		remove = f
		b := newBroker(t)
		w.join(b)
		c := w.client(b.tlsCert())
		renew := func() error {
			_, err := c.RenewCertificate(w.ctx, connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: b.csr(t)}))
			return err
		}
		if err := renew(); err != nil { // the connection is open: no handshake from here on
			t.Fatal(err)
		}
		left.Store(3) // the CA, the broker, then the CA to sign with
		if err := renew(); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("%s: %v", name, err)
		}
		if n := team.New(t, w.db).Count(`SELECT count(*) FROM broker_cas`); name == "gone" && n != 0 {
			t.Fatal("the renewal made a CA")
		}
	}
}

// A CA from before CAs were registered is registered when the gateway starts, so its brokers reconnect. One that is
// registered for another workspace stays there and serves neither.
func TestRegistrationOfAnExistingCA(t *testing.T) {
	w := newWorld(t)
	o := w.second()
	b := newBroker(t)
	w.join(b)
	id := hex.EncodeToString(w.ca().SubjectKeyId)
	restart := func() error {
		h, err := tunnelhub.New(tunnelhub.Config{Tx: w.st.WithWorkspace, Locators: w.idn, Data: w.km, Grant: w.km, GID: w.gid})
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.CA(w.ctx, w.wsp)
		return err
	}
	w.sql(`DELETE FROM `+w.locators()+` WHERE kind = 'broker_ca' AND public_id = $1`, id)
	if _, err := w.dial(b.tlsCert(), nil); err == nil {
		t.Fatal("a CA without a registration was accepted")
	}
	if err := restart(); err != nil {
		t.Fatal(err)
	}
	w.session(b)

	w.relocate("broker_ca", id, o.wsp)
	if _, err := w.dial(b.tlsCert(), nil); err == nil {
		t.Fatal("A's CA registered for B was accepted")
	}
	if err := restart(); err == nil {
		t.Fatal("a CA was registered for a second workspace")
	}
}
