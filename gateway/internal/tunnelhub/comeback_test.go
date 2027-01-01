package tunnelhub_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// newPauseWorld is a world whose clock the test moves, with the audit log of its hub.
func newPauseWorld(t *testing.T) (*world, *fakes.Clock, *fakes.AuditLog) {
	t.Helper()
	clock, log := fakes.NewClock(time.Now()), &fakes.AuditLog{}
	return newWorld(t, func(c *tunnelhub.Config) { c.Clock, c.Audit = clock, log }), clock, log
}

// renew asks for a new certificate with cert, for the key of csr.
func (w *world) renew(cert *tls.Certificate, csr []byte) ([]byte, error) {
	w.t.Helper()
	r, err := w.client(cert).RenewCertificate(w.ctx, connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: csr}))
	if err != nil {
		return nil, err
	}
	return r.Msg.GetCertificate(), nil
}

// events are the broker events of the hub's audit log with their fields.
func events(l *fakes.AuditLog, name string) (out []map[string]any) {
	for _, e := range l.Entries() {
		if e.Event == name {
			out = append(out, e.Fields)
		}
	}
	return out
}

// groupOf is the group a Register answer puts the broker in.
func groupOf(t *testing.T, config []byte) string {
	t.Helper()
	var c struct {
		V     uint   `cbor:"v"`
		Group string `cbor:"group"`
	}
	if err := dcbor.Unmarshal(config, &c); err != nil {
		t.Fatal(err)
	}
	return c.Group
}

// The hub refuses a certificate without waiting for the Hello. The refusal has its reason also when it comes first, and the
// Hello can't be written any more.
func TestTheRefusalOfACertificateComesBeforeTheHello(t *testing.T) {
	w, clock, _ := newPauseWorld(t)
	b := newBroker(t)
	w.join(b)
	clock.Advance(62 * time.Hour)

	s := w.client(b.tlsCert()).Connect(w.ctx)
	defer func() { _ = s.CloseRequest(); _ = s.CloseResponse() }()
	if err := s.Send(nil); err != nil { // opens the stream, without a Hello
		t.Fatal(err)
	}
	hello := &brokerv1.Hello{BrokerId: string(b.id), Version: "1.0.0", ProtocolVersions: []uint32{1}, Run: "start", MaxInflight: 8}
	eventually(t, 10*time.Second, func() bool {
		return errors.Is(s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: hello}}), io.EOF)
	})
	sayHello(t, s, hello)
	if f, err := receive(t, s, "the refusal"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("%v %v, want the refusal of the certificate", f, err)
	}
}

// A broker that was off for longer than its certificate lives comes back by itself: the expired certificate gets it a new
// one, and nothing else.
func TestABrokerComesBackAfterItsCertificateExpired(t *testing.T) {
	for name, pause := range map[string]time.Duration{
		"a weekend": 62 * time.Hour, "40 days": 40 * 24 * time.Hour, "13 months": 396 * 24 * time.Hour,
	} {
		t.Run(name, func(t *testing.T) {
			w, clock, log := newPauseWorld(t)
			b := newBroker(t)
			w.join(b)
			clock.Advance(pause)
			expired := b.tlsCert().Leaf.NotAfter

			if err := ends(t, w.hello(b), 10*time.Second); connect.CodeOf(err) != connect.CodeUnauthenticated {
				t.Fatalf("a session with the expired certificate: %v", err)
			}
			der, err := w.renew(b.tlsCert(), b.csr(t))
			if err != nil {
				t.Fatalf("the renewal: %v", err)
			}
			old := *b
			b.cert = der
			w.session(b)
			// The broker's record has the new date now. A copy with the old certificate gets no Welcome all the same.
			if f, err := receive(t, w.hello(&old), "the refusal of the old certificate"); connect.CodeOf(err) != connect.CodeUnauthenticated {
				t.Errorf("a session with the old certificate after the renewal: %v %v", f, err)
			}

			got := events(log, tunnelhub.EventBrokerRenewedLate)
			if len(got) != 1 || got[0]["broker"] != string(b.id) || got[0]["expired_at"] != expired.UTC().Format(time.RFC3339) {
				t.Errorf("audited: %v; want one entry with the broker and when its certificate expired", got)
			}
			// A renewal in time is no news.
			if _, err := w.renew(b.tlsCert(), b.csr(t)); err != nil {
				t.Fatal(err)
			}
			if n := len(events(log, tunnelhub.EventBrokerRenewedLate)); n != 1 {
				t.Errorf("%d entries after a renewal in time", n)
			}
		})
	}
}

// What an expired certificate doesn't do.
func TestAnExpiredCertificateIsNoWayPastTheOtherChecks(t *testing.T) {
	refused := func(t *testing.T, log *fakes.AuditLog, der []byte, err error) {
		t.Helper()
		if err == nil || der != nil {
			t.Error("it got a certificate")
		}
		if n := len(events(log, tunnelhub.EventBrokerRenewedLate)); n != 0 {
			t.Errorf("%d renewals audited", n)
		}
	}
	setup := func(t *testing.T) (*world, *fakeBroker, *fakes.AuditLog) {
		w, clock, log := newPauseWorld(t)
		b := newBroker(t)
		w.join(b)
		clock.Advance(62 * time.Hour)
		return w, b, log
	}
	t.Run("a revoked broker", func(t *testing.T) {
		w, b, log := setup(t)
		w.q(func(q *store.Queries) error { return q.BrokerRevoke(w.ctx, string(w.wsp), string(b.id)) })
		der, err := w.renew(b.tlsCert(), b.csr(t))
		refused(t, log, der, err)
		var ce *connect.Error
		if !errors.As(err, &ce) || ce.Code() != connect.CodePermissionDenied || ce.Message() != tunnelhub.RevokedMessage {
			t.Errorf("the refusal doesn't say that it was revoked: %v", err)
		}
	})
	t.Run("a copy of the certificate without its key", func(t *testing.T) {
		w, b, log := setup(t)
		c := b.tlsCert()
		c.PrivateKey = newBroker(t).idKey
		der, err := w.renew(c, b.csr(t))
		refused(t, log, der, err)
	})
	t.Run("for another key", func(t *testing.T) {
		w, b, log := setup(t)
		der, err := w.renew(b.tlsCert(), newBroker(t).csr(t))
		refused(t, log, der, err)
	})
	t.Run("of a CA that was replaced", func(t *testing.T) {
		w, b, log := setup(t)
		w.removeCA()
		w.ca()
		der, err := w.renew(b.tlsCert(), b.csr(t))
		refused(t, log, der, err)
	})
	t.Run("once the CA itself has expired", func(t *testing.T) {
		w, clock, log := newPauseWorld(t)
		b := newBroker(t)
		w.join(b)
		clock.Advance(w.ca().NotAfter.Sub(clock.Now()) + time.Hour)
		der, err := w.renew(b.tlsCert(), b.csr(t))
		refused(t, log, der, err)
	})
}

// A host that started with a clock ahead has a certificate that begins at that date. Once the clock is right the
// certificate gets the broker a new one, and nothing else.
func TestABrokerComesBackAfterAClockThatWasAhead(t *testing.T) {
	w, clock, log := newPauseWorld(t)
	b := newBroker(t)
	w.join(b)
	const ahead = 40 * 24 * time.Hour
	clock.Advance(ahead)
	der, err := w.renew(b.tlsCert(), b.csr(t))
	if err != nil {
		t.Fatal(err)
	}
	b.cert = der
	clock.Advance(-ahead)
	noted := len(events(log, tunnelhub.EventBrokerRenewedLate))

	if f, err := receive(t, w.hello(b), "the refusal of the certificate"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a session with a certificate that isn't valid yet: %v %v", f, err)
	}
	if der, err = w.renew(b.tlsCert(), b.csr(t)); err != nil {
		t.Fatalf("the renewal: %v", err)
	}
	b.cert = der
	w.session(b)
	if n := len(events(log, tunnelhub.EventBrokerRenewedLate)); n != noted {
		t.Errorf("%d entries say that an expired certificate was renewed", n-noted)
	}
}

// A broker that can't take the new certificate asks again and again. The audit log says once that it came back.
func TestABrokerThatKeepsAskingIsAuditedOnce(t *testing.T) {
	w, clock, log := newPauseWorld(t)
	b := newBroker(t)
	w.join(b)
	clock.Advance(62 * time.Hour)
	for range 3 {
		if _, err := w.renew(b.tlsCert(), b.csr(t)); err != nil {
			t.Fatal(err)
		}
		clock.Advance(time.Minute)
	}
	if n := len(events(log, tunnelhub.EventBrokerRenewedLate)); n != 1 {
		t.Errorf("%d entries for one return", n)
	}
	// The next pause is another one, also when the answers above were all lost.
	clock.Advance(62 * time.Hour)
	if _, err := w.renew(b.tlsCert(), b.csr(t)); err != nil {
		t.Fatal(err)
	}
	if n := len(events(log, tunnelhub.EventBrokerRenewedLate)); n != 2 {
		t.Errorf("%d entries after the second pause", n)
	}
}

// Somebody starts an old copy of a broker's folder beside the broker, which renews in time. That is what the entry is for: nothing
// else shows the admin that two hosts have one identity.
func TestAnOldCopyOfABrokerIsAudited(t *testing.T) {
	w, clock, log := newPauseWorld(t)
	b := newBroker(t)
	w.join(b)
	first, second := *b, *b // of the broker's folder, on two days
	for day := range 4 {
		clock.Advance(12 * time.Hour)
		der, err := w.renew(b.tlsCert(), b.csr(t))
		if err != nil {
			t.Fatal(err)
		}
		if b.cert = der; day == 0 {
			second.cert = der
		}
	}
	w.session(b)
	for i, old := range []*fakeBroker{&first, &second} {
		if _, err := w.renew(old.tlsCert(), old.csr(t)); err != nil {
			t.Fatal(err)
		}
		got := events(log, tunnelhub.EventBrokerRenewedLate)
		if want := old.tlsCert().Leaf.NotAfter.UTC().Format(time.RFC3339); len(got) != i+1 || got[i]["expired_at"] != want {
			t.Errorf("copy %d: audited %v, want one more, expired at %s", i+1, got, want)
		}
	}
}

// A revoked broker whose certificate is in date hears it at its next session, not only at its next renewal.
func TestARevokedBrokerIsToldAtItsNextSession(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	w.q(func(q *store.Queries) error { return q.BrokerRevoke(w.ctx, string(w.wsp), string(b.id)) })
	_, err := receive(t, w.hello(b), "the refusal")
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodePermissionDenied || ce.Message() != tunnelhub.RevokedMessage {
		t.Errorf("the refusal doesn't say that it was revoked: %v", err)
	}
}

// An active broker joins again with a new token and keeps its id: after the last answer of its join was lost, or on its
// operator's word (kelso-broker join --rejoin).
func TestAnActiveBrokerJoinsAgain(t *testing.T) {
	w, _, log := newPauseWorld(t)
	b := newBroker(t)
	w.join(b) // its answer is the one that was lost
	// The token is of another group than the broker is in.
	other := ids.New(ids.PrefixBrokerGroup)
	w.q(func(q *store.Queries) error {
		_, err := q.BrokerGroupInsert(w.ctx, store.BrokerGroupInsertParams{WorkspaceID: string(w.wsp), ID: other,
			Name: "other", Labels: []byte(`{}`), RequiredAssurance: "none", Now: time.Now()})
		return err
	})
	token := func(group string) tunnelhub.IssuedJoinToken {
		t.Helper()
		jt, err := w.hub.NewJoinToken(w.ctx, w.wsp, group, w.owner, time.Hour, nil)
		if err != nil {
			t.Fatal(err)
		}
		return jt
	}
	row := func() (r store.Broker) {
		t.Helper()
		w.q(func(q *store.Queries) error {
			rows, err := q.BrokerGet(w.ctx, string(w.wsp), string(b.id))
			if err == nil && len(rows) == 1 {
				r = rows[0]
			}
			return err
		})
		return r
	}
	before, next := row(), token("other")
	register := func(req *brokerv1.RegisterRequest) (*brokerv1.RegisterResult, error) {
		r, err := w.client(nil).Register(w.ctx, connect.NewRequest(req))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}

	// Whoever has a token and what everybody may know of the broker gets nothing, and changes nothing.
	noKey := b.registerRequest(t, next.Token)
	noKey.Csr = newBroker(t).csr(t)
	otherSealing := *b
	otherSealing.sealing = newBroker(t).sealing
	for name, req := range map[string]*brokerv1.RegisterRequest{"without its key": noKey,
		"with another sealing key": otherSealing.registerRequest(t, next.Token)} {
		if _, err := register(req); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s: %v", name, err)
		}
	}
	if now := row(); now.JoinTokenID != before.JoinTokenID || now.Sas != before.Sas {
		t.Error("a refused join changed the broker")
	}

	res, err := register(b.registerRequest(t, next.Token))
	if err != nil || res.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		t.Fatalf("with a new token: %v %v", res, err)
	}
	b.cert = res.GetCertificate()
	w.session(b)
	// Its credentials are sealed for its group, which a token doesn't change.
	if g := groupOf(t, res.GetGroupConfig()); g != before.GroupID {
		t.Errorf("joined into group %s, was in %s", g, before.GroupID)
	}
	// The short code its host printed this time is the one the command line computes now.
	if now := row(); now.JoinTokenID != next.ID || now.Sas != res.GetSas() || now.Sas == before.Sas || now.GroupID != before.GroupID {
		t.Errorf("the record after the join: token %s, code %s, group %s", now.JoinTokenID, now.Sas, now.GroupID)
	}
	if got := events(log, tunnelhub.EventBrokerRejoined); len(got) != 1 || got[0]["broker"] != string(b.id) || got[0]["join_token"] != next.ID {
		t.Errorf("audited: %v", got)
	}
	// The token is spent, for the broker too.
	if _, err := register(b.registerRequest(t, next.Token)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the token again: %v", err)
	}

	w.q(func(q *store.Queries) error { return q.BrokerRevoke(w.ctx, string(w.wsp), string(b.id)) })
	var ce *connect.Error
	if _, err := register(b.registerRequest(t, token("default").Token)); !errors.As(err, &ce) || ce.Message() != tunnelhub.RevokedMessage {
		t.Errorf("a revoked broker with a new token: %v", err)
	}
}

// A broker whose clock is behind takes the gateway's identity binding for as long as gatewayid.ClockSkew. The certificate it
// gets has begun for it too, and so has the CA of a workspace that was just made: otherwise it trusts the gateway and
// still can't connect.
func TestACertificateHasBegunForABrokerThatIsBehind(t *testing.T) {
	w := newWorld(t)
	b := newBroker(t)
	w.join(b)
	ca, err := w.hub.CA(w.ctx, w.wsp)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	renewed, err := w.renew(b.tlsCert(), b.csr(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, der := range map[string][]byte{"joining": b.cert, "renewing": renewed} {
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: time.Now().Add(-gatewayid.ClockSkew),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			t.Errorf("the certificate from %s, for a clock %s behind: %v", name, gatewayid.ClockSkew, err)
		}
	}
}

// A broker checks the chain at its certificate's own beginning when it loads it, so a certificate mustn't begin before the CA. Here
// the CA begins a minute ago, as those did that a gateway made before certificates began 5 minutes early.
func TestACertificateDoesNotBeginBeforeItsCA(t *testing.T) {
	w, clock, _ := newPauseWorld(t)
	ca, err := w.hub.CA(w.ctx, w.wsp)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Minute - gatewayid.ClockSkew)
	b := newBroker(t)
	w.join(b)
	leaf, err := x509.ParseCertificate(b.cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: leaf.NotBefore.Add(time.Second),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("a broker can't load its certificate from %s of a CA from %s: %v", leaf.NotBefore, ca.NotBefore, err)
	}
}
